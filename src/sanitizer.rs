use crate::analyzer::{analyze_file, compute_file_sha256, decode_text_smart, detect_magic_format, ScanOptions};
use crate::models::{
    FileAnalysisReport, LedgerActionState, QuarantineEntry, ReplaceOutcome, SanitizeOutcome,
    SignatureStatus, ThreatVerdict,
};
use crate::platform::{
    clear_hidden_system_readonly_attributes, is_hidden_or_system, is_trusted_local_donor,
    list_alternate_data_streams, remove_alternate_data_stream, trusted_local_donor_dirs,
    verify_authenticode,
};
use chrono::Utc;
use goblin::pe::PE;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;
use std::sync::Mutex;
use uuid::Uuid;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;

pub struct VaultManager {
    pub data_dir: PathBuf,
    pub vault_dir: PathBuf,
    pub staging_dir: PathBuf,
    pub ledger_path: PathBuf,
    pub entries: Mutex<Vec<QuarantineEntry>>,
}

impl VaultManager {
    pub fn new(data_dir: PathBuf) -> Result<Self, String> {
        let vault_dir = data_dir.join("vault");
        let staging_dir = data_dir.join("staging");
        let ledger_path = data_dir.join("quarantine_ledger.json");

        fs::create_dir_all(&vault_dir)
            .map_err(|e| format!("Impossible de créer le dossier coffre: {e}"))?;
        fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("Impossible de créer le dossier staging: {e}"))?;

        let entries = if ledger_path.is_file() {
            let content = fs::read_to_string(&ledger_path).unwrap_or_default();
            serde_json::from_str::<Vec<QuarantineEntry>>(&content).unwrap_or_default()
        } else {
            Vec::new()
        };

        Ok(Self {
            data_dir,
            vault_dir,
            staging_dir,
            ledger_path,
            entries: Mutex::new(entries),
        })
    }

    pub fn save_ledger(&self) -> Result<(), String> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| "Erreur verrouillage du registre".to_string())?;
        let json = serde_json::to_string_pretty(&*entries)
            .map_err(|e| format!("Erreur sérialisation JSON: {e}"))?;
        fs::write(&self.ledger_path, json)
            .map_err(|e| format!("Impossible d'enregistrer le registre: {e}"))
    }

    pub fn list_entries(&self) -> Vec<QuarantineEntry> {
        self.entries
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    pub fn get_entry(&self, id: &str) -> Option<QuarantineEntry> {
        self.entries
            .lock()
            .ok()?
            .iter()
            .find(|e| e.id == id)
            .cloned()
    }

    fn generate_xor_key(id: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(id.as_bytes());
        hasher.update(Utc::now().timestamp_nanos_opt().unwrap_or(0).to_le_bytes());
        hasher.update(b"USB_FORTRESS_VAULT_KEY_V1");
        let digest = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest[..32]);
        key
    }

    fn xor_copy_stream(src: &Path, dst: &Path, key: &[u8]) -> Result<u64, String> {
        let mut in_f =
            File::open(src).map_err(|e| format!("Ouverture impossible ({}) : {e}", src.display()))?;
        let mut out_f = File::create(dst)
            .map_err(|e| format!("Création coffre impossible ({}) : {e}", dst.display()))?;

        let mut buf = vec![0u8; 256 * 1024];
        let mut offset = 0usize;
        let mut total = 0u64;

        loop {
            let n = in_f
                .read(&mut buf)
                .map_err(|e| format!("Erreur lecture flux: {e}"))?;
            if n == 0 {
                break;
            }
            for i in 0..n {
                buf[i] ^= key[(offset + i) % key.len()];
            }
            out_f
                .write_all(&buf[..n])
                .map_err(|e| format!("Erreur écriture coffre: {e}"))?;
            offset = (offset + n) % key.len();
            total += n as u64;
        }
        out_f
            .flush()
            .map_err(|e| format!("Erreur validation disque coffre: {e}"))?;
        Ok(total)
    }

    /// Places a file into the XOR-armored quarantine vault and optionally deletes the original from disk.
    pub fn quarantine_from_report(
        &self,
        report: &FileAnalysisReport,
        remove_original: bool,
        state: LedgerActionState,
        action_notes_fr: String,
    ) -> Result<QuarantineEntry, String> {
        let src_path = Path::new(&report.path);
        if !src_path.is_file() {
            return Err(format!("Le fichier n'existe plus : {}", report.path));
        }

        let id = Uuid::new_v4().to_string();
        let key = Self::generate_xor_key(&id);
        let vault_fname = format!("{id}.quar");
        let vault_full_path = self.vault_dir.join(&vault_fname);

        let copied_size = Self::xor_copy_stream(src_path, &vault_full_path, &key)?;
        let sha256 = report
            .sha256
            .clone()
            .or_else(|| compute_file_sha256(src_path))
            .unwrap_or_else(|| "inconnu".to_string());

        if remove_original {
            let _ = clear_hidden_system_readonly_attributes(src_path);
            fs::remove_file(src_path).map_err(|e| {
                format!(
                    "Sauvegardé en coffre mais impossible de supprimer l'original ({}) : {e}",
                    src_path.display()
                )
            })?;
        }

        let primary_reason_fr = report
            .defender_threat_name
            .as_ref()
            .map(|t| format!("Menace détectée : {t}"))
            .or_else(|| report.findings.first().map(|f| f.title.clone()))
            .unwrap_or_else(|| format!("Verdict : {}", report.verdict.label_fr()));

        let now = Utc::now();
        let entry = QuarantineEntry {
            id,
            original_path: report.path.clone(),
            file_name: report.file_name.clone(),
            size_bytes: copied_size,
            sha256,
            vault_file_name: Some(vault_fname),
            xor_key_hex: Some(hex::encode(key)),
            verdict: report.verdict,
            risk_score: report.risk_score,
            primary_reason_fr,
            findings: report.findings.clone(),
            software_info: report.software_info.clone(),
            state,
            action_notes_fr,
            replacement_path: None,
            created_at: now,
            updated_at: now,
        };

        if let Ok(mut list) = self.entries.lock() {
            list.insert(0, entry.clone());
        }
        self.save_ledger()?;
        Ok(entry)
    }

    /// Permanently deletes the XOR payload from the vault while keeping the historical audit record
    /// so the user always retains the inventory of deleted files, their purpose, and how to replace them!
    pub fn delete_vault_payload_permanently(&self, entry_id: &str) -> Result<QuarantineEntry, String> {
        let updated_entry;
        {
            let mut list = self
                .entries
                .lock()
                .map_err(|_| "Erreur verrouillage du registre".to_string())?;
            let item = list
                .iter_mut()
                .find(|e| e.id == entry_id)
                .ok_or_else(|| format!("Entrée introuvable : {entry_id}"))?;

            if let Some(vf) = &item.vault_file_name {
                let p = self.vault_dir.join(vf);
                if p.exists() {
                    fs::remove_file(&p)
                        .map_err(|e| format!("Erreur suppression du fichier coffre: {e}"))?;
                }
            }
            item.vault_file_name = None;
            item.xor_key_hex = None;
            item.state = LedgerActionState::PermanentlyDeleted;
            item.action_notes_fr =
                "Fichier malveillant supprimé définitivement du coffre (trace conservée dans l'inventaire pour faciliter son remplacement).".to_string();
            item.updated_at = Utc::now();
            updated_entry = Some(item.clone());
        }
        self.save_ledger()?;
        updated_entry.ok_or_else(|| "Erreur mise à jour".to_string())
    }

    /// Restores a quarantined file from the XOR vault back to a chosen path (or its original path).
    pub fn restore_from_vault(
        &self,
        entry_id: &str,
        override_dest: Option<&Path>,
    ) -> Result<PathBuf, String> {
        let entry = self
            .get_entry(entry_id)
            .ok_or_else(|| format!("Entrée introuvable : {entry_id}"))?;
        let vf = entry
            .vault_file_name
            .ok_or_else(|| "La copie en coffre a déjà été purgée définitivement.".to_string())?;
        let key_hex = entry
            .xor_key_hex
            .ok_or_else(|| "Clé XOR manquante pour cette entrée.".to_string())?;
        let key = hex::decode(key_hex).map_err(|e| format!("Clé XOR invalide: {e}"))?;

        let vault_file = self.vault_dir.join(vf);
        if !vault_file.is_file() {
            return Err("Fichier .quar absent du disque.".to_string());
        }

        let dest = override_dest
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(&entry.original_path));
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }

        Self::xor_copy_stream(&vault_file, &dest, &key)?;

        if let Ok(mut list) = self.entries.lock() {
            if let Some(item) = list.iter_mut().find(|e| e.id == entry_id) {
                item.state = LedgerActionState::RestoredToDisk;
                item.action_notes_fr = format!("Restauré vers {}", dest.display());
                item.updated_at = Utc::now();
            }
        }
        self.save_ledger()?;
        Ok(dest)
    }

    pub fn mark_entry_replaced(
        &self,
        entry_id: &str,
        clean_dest: &Path,
        note: &str,
    ) -> Result<(), String> {
        if let Ok(mut list) = self.entries.lock() {
            if let Some(item) = list.iter_mut().find(|e| e.id == entry_id) {
                item.state = LedgerActionState::ReplacedWithCleanCopy;
                item.replacement_path = Some(clean_dest.display().to_string());
                item.action_notes_fr = note.to_string();
                item.updated_at = Utc::now();
            }
        }
        self.save_ledger()
    }
}

/// Surgically sanitizes ("Assainir") a file in place after backing up the original in the XOR vault!
/// Handles:
/// 1. `.lnk` shortcut worms + restores hidden/system user folders
/// 2. `.zip` archives with mixed clean + infected files (rebuilds clean `.zip` without threats!)
/// 3. `.reg` / `.bat` / `.cmd` / `.ps1` / `.vbs` / `autorun.inf` (comments out dangerous injections!)
/// 4. NTFS Alternate Data Streams (`:evil.exe`) & deceptive double-extensions on genuine media/docs
/// 5. PE Executables with unauthenticated parasitic MZ overlays (or quarantines code-infected PEs and recommends Clean Replacement).
pub fn sanitize_file(path: &Path, vault: &VaultManager) -> SanitizeOutcome {
    let orig_str = path.display().to_string();
    if !path.is_file() {
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: None,
            summary_fr: "Fichier introuvable sur le disque.".to_string(),
            details_fr: vec![],
            recommends_clean_replacement: false,
        };
    }

    let report = analyze_file(
        path,
        ScanOptions {
            use_defender_cli: false,
            compute_hashes_for_all: true,
            inspect_zip_contents: true,
        },
    );

    let mut details = Vec::new();

    // Step A: Strip any malicious NTFS Alternate Data Streams first
    for (stream_name, len) in list_alternate_data_streams(path) {
        let lower_s = stream_name.to_ascii_lowercase();
        if !lower_s.starts_with(":zone.identifier")
            && !lower_s.starts_with(":encryptable")
            && len > 0
            && remove_alternate_data_stream(path, &stream_name)
        {
            details.push(format!(
                "Flux caché NTFS « {stream_name} » ({len} octets) supprimé chirurgicalement."
            ));
        }
    }

    // Case 1: Malicious .LNK shortcut worm -> quarantine .lnk & unhide real sibling folder!
    if report.extension == "lnk"
        && report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("USB_LNK_"))
    {
        let mut unhidden_target = None;
        if let (Some(parent), Some(stem)) = (path.parent(), path.file_stem()) {
            let sibling = parent.join(stem);
            if sibling.exists() && is_hidden_or_system(&sibling) {
                if clear_hidden_system_readonly_attributes(&sibling) {
                    unhidden_target = Some(sibling.display().to_string());
                    details.push(format!(
                        "Vrai dossier/fichier utilisateur « {} » rendu à nouveau visible (attributs Hidden/System retirés) !",
                        sibling.display()
                    ));
                }
            }
        }

        match vault.quarantine_from_report(
            &report,
            true,
            LedgerActionState::SanitizedInPlace,
            "Raccourci ver .lnk neutralisé et vrai dossier restauré.".to_string(),
        ) {
            Ok(entry) => {
                details.push(
                    "Raccourci piégé .lnk isolé dans le coffre XOR et retiré du support.".to_string(),
                );
                return SanitizeOutcome {
                    success: true,
                    original_path: orig_str,
                    output_path: unhidden_target,
                    ledger_entry_id: Some(entry.id),
                    summary_fr: "Ver de raccourci neutralisé avec succès et dossier réel restauré."
                        .to_string(),
                    details_fr: details,
                    recommends_clean_replacement: false,
                };
            }
            Err(e) => {
                return SanitizeOutcome {
                    success: false,
                    original_path: orig_str,
                    output_path: None,
                    ledger_entry_id: None,
                    summary_fr: format!("Échec de mise en coffre du raccourci : {e}"),
                    details_fr: details,
                    recommends_clean_replacement: false,
                };
            }
        }
    }

    // Case 2: Double-extension trap on a genuine non-executable document/media (e.g. `photo.jpg.exe` that actually starts with JPEG magic!)
    if report
        .findings
        .iter()
        .any(|f| f.rule_id == "DOUBLE_EXTENSION_TRAP")
        && !report.detected_magic.starts_with("PE_EXECUTABLE")
        && matches!(
            report.detected_magic.as_str(),
            "PDF_DOCUMENT" | "JPEG_IMAGE" | "PNG_IMAGE" | "MP4_MOV_MEDIA" | "MATROSKA_MKV_WEBM"
        )
    {
        // Strip the trailing fake executable extension!
        let stem_path = path.with_extension("");
        if let Ok(entry) = vault.quarantine_from_report(
            &report,
            false,
            LedgerActionState::SanitizedInPlace,
            format!("Double extension corrigée vers {}", stem_path.display()),
        ) {
            if fs::rename(path, &stem_path).is_ok() {
                details.push(format!(
                    "Extension trompeuse retirée : renommé proprement en « {} ».",
                    stem_path.display()
                ));
                return SanitizeOutcome {
                    success: true,
                    original_path: orig_str,
                    output_path: Some(stem_path.display().to_string()),
                    ledger_entry_id: Some(entry.id),
                    summary_fr: "Double extension corrigée sur le document authentique.".to_string(),
                    details_fr: details,
                    recommends_clean_replacement: false,
                };
            }
        }
    }

    // Case 3: Surgical .ZIP Rebuild (keeps 100% of clean files, strips infected/crack members!)
    if report.extension == "zip"
        && report
            .findings
            .iter()
            .any(|f| f.rule_id == "ZIP_EMBEDDED_THREATS")
    {
        return sanitize_zip_archive(path, &report, vault, details);
    }

    // Case 4: Script / Shell / .desktop / .REG / autorun.inf Surgical Disinfection
    if matches!(
        report.extension.as_str(),
        "reg" | "bat" | "cmd" | "ps1" | "psm1" | "vbs" | "js" | "inf" | "sh" | "bash" | "zsh" | "desktop"
    ) && !report.findings.is_empty()
    {
        return sanitize_script_or_reg_file(path, &report, vault, details);
    }

    // Case 5: PE Executable Disinfection
    if report.detected_magic.starts_with("PE_EXECUTABLE") {
        // Subcase 5a: Unauthenticated embedded MZ overlay appended at tail, while core sections aren't broken-digest
        let has_core_code_infection = report.signature == SignatureStatus::BrokenDigest
            || report.findings.iter().any(|f| {
                matches!(
                    f.rule_id.as_str(),
                    "PE_FLOXIF_APPINIT_INDICATOR"
                        | "PE_ABNORMAL_ENTRYPOINT"
                        | "PE_WX_SECTION"
                        | "DEFENDER_MALWARE_DETECTION"
                )
            });

        if report.has_unauthenticated_overlay && !has_core_code_infection {
            return sanitize_pe_overlay(path, &report, vault, details);
        }

        // Subcase 5b: Core executable sections are mutated/infected (e.g. Floxif mutated .text / EntryPoint / broke Authenticode)
        if report.verdict != ThreatVerdict::Clean {
            match vault.quarantine_from_report(
                &report,
                true,
                LedgerActionState::QuarantinedInVault,
                "Exécutable infecté dans ses sections de code (type Floxif) : mis en quarantaine sécurisée en vue d'un remplacement par un fichier sain officiel.".to_string(),
            ) {
                Ok(entry) => {
                    details.push("Les sections de code binaire de cet exécutable ont été altérées (signature brisée / point d'entrée détourné).".to_string());
                    details.push("Pour éviter tout crash ou code viral résiduel, l'exécutable corrompu a été isolé dans le coffre XOR.".to_string());
                    details.push("Utilisez immédiatement « Remplacer par une version saine » pour déposer un binaire authentique signé à sa place !".to_string());
                    return SanitizeOutcome {
                        success: true,
                        original_path: orig_str,
                        output_path: None,
                        ledger_entry_id: Some(entry.id),
                        summary_fr: "Exécutable corrompu isolé en sécurité — prêt pour remplacement automatique par un fichier sain !".to_string(),
                        details_fr: details,
                        recommends_clean_replacement: true,
                    };
                }
                Err(e) => {
                    return SanitizeOutcome {
                        success: false,
                        original_path: orig_str,
                        output_path: None,
                        ledger_entry_id: None,
                        summary_fr: format!("Erreur lors de l'isolation de l'exécutable : {e}"),
                        details_fr: details,
                        recommends_clean_replacement: true,
                    };
                }
            }
        }
    }

    if !details.is_empty() {
        return SanitizeOutcome {
            success: true,
            original_path: orig_str.clone(),
            output_path: Some(orig_str),
            ledger_entry_id: None,
            summary_fr: "Assainissement des attributs / flux cachés effectué avec succès."
                .to_string(),
            details_fr: details,
            recommends_clean_replacement: false,
        };
    }

    SanitizeOutcome {
        success: report.verdict == ThreatVerdict::Clean,
        original_path: orig_str.clone(),
        output_path: Some(orig_str),
        ledger_entry_id: None,
        summary_fr: if report.verdict == ThreatVerdict::Clean {
            "Le fichier est déjà sain, aucune modification nécessaire.".to_string()
        } else {
            "Ce format ne supporte pas la modification interne directe : utilisez la mise en quarantaine ou le remplacement par un fichier sain.".to_string()
        },
        details_fr: details,
        recommends_clean_replacement: report.verdict != ThreatVerdict::Clean,
    }
}

fn sanitize_zip_archive(
    zip_path: &Path,
    report: &FileAnalysisReport,
    vault: &VaultManager,
    mut details: Vec<String>,
) -> SanitizeOutcome {
    let orig_str = zip_path.display().to_string();
    let raw = match fs::read(zip_path) {
        Ok(b) => b,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!("Impossible de lire l'archive .zip : {e}"),
                details_fr: details,
                recommends_clean_replacement: false,
            }
        }
    };

    // Backup untouched original .zip into XOR Vault (keep file until rebuild succeeds)
    let entry = match vault.quarantine_from_report(
        report,
        false,
        LedgerActionState::SanitizedInPlace,
        "Archive .zip assainie chirurgicalement (éléments malveillants retirés, fichiers sains conservés).".to_string(),
    ) {
        Ok(e) => e,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!("Échec de sauvegarde préventive en coffre : {e}"),
                details_fr: details,
                recommends_clean_replacement: false,
            }
        }
    };

    let reader = Cursor::new(raw);
    let mut archive = match zip::ZipArchive::new(reader) {
        Ok(a) => a,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: Some(entry.id),
                summary_fr: format!("Structure ZIP invalide : {e}"),
                details_fr: details,
                recommends_clean_replacement: false,
            }
        }
    };

    let tmp_clean = zip_path.with_extension("zip.fortress_clean_tmp");
    let out_file = match File::create(&tmp_clean) {
        Ok(f) => f,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: Some(entry.id),
                summary_fr: format!("Impossible de créer l'archive temporaire : {e}"),
                details_fr: details,
                recommends_clean_replacement: false,
            }
        }
    };

    let mut writer = zip::ZipWriter::new(out_file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut kept_count = 0usize;
    let mut removed_names = Vec::new();

    for i in 0..archive.len() {
        let mut item = match archive.by_index(i) {
            Ok(it) => it,
            Err(_) => continue,
        };
        let name = item.name().to_string();
        if item.is_dir() {
            let _ = writer.add_directory(&name, opts);
            continue;
        }

        let mut buf = Vec::new();
        if item.read_to_end(&mut buf).is_err() {
            continue;
        }

        let lower = name.to_ascii_lowercase();
        let magic = detect_magic_format(&buf);
        let ext = Path::new(&name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let mut remove_member = lower.contains("keygen")
            || lower.contains("crack")
            || lower.contains("patch.exe")
            || lower.contains("defendercontrol")
            || lower.contains("aact")
            || lower.contains("kmspico")
            || lower.contains("symsrv.dll");

        if !remove_member && magic.starts_with("PE_EXECUTABLE") {
            if !matches!(ext.as_str(), "exe" | "dll" | "sys" | "scr" | "ocx") {
                remove_member = true;
            } else {
                let s = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                if s.contains("appinit_dlls") || s.contains("disablerealtimemonitoring") {
                    remove_member = true;
                }
            }
        }
        if !remove_member && matches!(ext.as_str(), "bat" | "cmd" | "ps1" | "vbs" | "reg") {
            let text = decode_text_smart(&buf).to_ascii_lowercase();
            if text.contains("appinit_dlls")
                || text.contains("disablerealtimemonitoring")
                || text.contains("disableantispyware")
                || text.contains("-encodedcommand")
            {
                remove_member = true;
            }
        }

        if remove_member {
            removed_names.push(name);
        } else if writer.start_file(&name, opts).is_ok() && writer.write_all(&buf).is_ok() {
            kept_count += 1;
        }
    }

    if let Err(e) = writer.finish() {
        let _ = fs::remove_file(&tmp_clean);
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: Some(entry.id),
            summary_fr: format!("Erreur finalisation archive propre : {e}"),
            details_fr: details,
            recommends_clean_replacement: false,
        };
    }

    let _ = clear_hidden_system_readonly_attributes(zip_path);
    let _ = fs::remove_file(zip_path);
    if let Err(e) = fs::rename(&tmp_clean, zip_path) {
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: Some(entry.id),
            summary_fr: format!("Erreur remplacement archive : {e}"),
            details_fr: details,
            recommends_clean_replacement: false,
        };
    }

    details.push(format!(
        "{} fichier(s) malveillant(s) retiré(s) : {}",
        removed_names.len(),
        removed_names.join(", ")
    ));
    details.push(format!(
        "{kept_count} fichier(s) sain(s) préservé(s) dans l'archive reconstruite."
    ));

    SanitizeOutcome {
        success: true,
        original_path: orig_str.clone(),
        output_path: Some(orig_str),
        ledger_entry_id: Some(entry.id),
        summary_fr: format!(
            "Archive .ZIP assainie avec succès ({} menace(s) purgée(s), {kept_count} fichier(s) sain(s) conservé(s)).",
            removed_names.len()
        ),
        details_fr: details,
        recommends_clean_replacement: false,
    }
}

fn sanitize_script_or_reg_file(
    path: &Path,
    report: &FileAnalysisReport,
    vault: &VaultManager,
    mut details: Vec<String>,
) -> SanitizeOutcome {
    let orig_str = path.display().to_string();
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!("Impossible de lire le script : {e}"),
                details_fr: details,
                recommends_clean_replacement: false,
            }
        }
    };

    let entry = match vault.quarantine_from_report(
        report,
        false,
        LedgerActionState::SanitizedInPlace,
        "Script / fichier Registre assaini ligne par ligne.".to_string(),
    ) {
        Ok(e) => e,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!("Erreur sauvegarde coffre : {e}"),
                details_fr: details,
                recommends_clean_replacement: false,
            }
        }
    };

    let decoded = decode_text_smart(&raw);
    let comment_prefix = match report.extension.as_str() {
        "reg" | "inf" => "; [ASSAINI PAR USB FORTRESS] ",
        "bat" | "cmd" => "REM [ASSAINI PAR USB FORTRESS] ",
        "vbs" | "vbe" => "' [ASSAINI PAR USB FORTRESS] ",
        "js" | "jse" => "// [ASSAINI PAR USB FORTRESS] ",
        _ => "# [ASSAINI PAR USB FORTRESS] ",
    };

    let dangerous_tokens = [
        "appinit_dlls",
        "loadappinit_dlls",
        "disablerealtimemonitoring",
        "disableantispyware",
        "disablebehaviormonitoring",
        "-encodedcommand",
        "frombase64string",
        "invoke-expression",
        "urldownloadtofile",
        "currentversion\\run",
        "image file execution options",
        "vssadmin delete shadows",
        "open=",
        "shellexecute=",
        "ld_preload=",
        "/etc/ld.so.preload",
        "/dev/shm/",
        "base64 -d",
        "exec=sh -c",
        "exec=bash -c",
        "exec=/bin/sh -c",
    ];

    let mut sanitized_lines = Vec::new();
    let mut neutralized_count = 0usize;
    let mut in_dangerous_reg_section = false;

    for line in decoded.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();

        if report.extension == "reg" && trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_dangerous_reg_section = lower.contains("currentversion\\windows")
                || lower.contains("currentversion\\run")
                || lower.contains("windows defender")
                || lower.contains("image file execution options")
                || lower.contains("image-line");
        }

        let is_curl_pipe = (lower.contains("curl ") || lower.contains("wget "))
            && (lower.contains("| sh")
                || lower.contains("| bash")
                || lower.contains("|sh")
                || lower.contains("|bash"));

        let is_bad_line = (in_dangerous_reg_section && !trimmed.is_empty())
            || is_curl_pipe
            || dangerous_tokens.iter().any(|tok| lower.contains(tok));

        if is_bad_line && !trimmed.starts_with(';') && !lower.starts_with("rem ") && !trimmed.starts_with('#') {
            neutralized_count += 1;
            sanitized_lines.push(format!("{comment_prefix}{line}"));
        } else {
            sanitized_lines.push(line.to_string());
        }
    }

    let final_text = if matches!(report.extension.as_str(), "sh" | "bash" | "zsh" | "desktop") {
        sanitized_lines.join("\n") + "\n"
    } else {
        sanitized_lines.join("\r\n") + "\r\n"
    };
    let _ = clear_hidden_system_readonly_attributes(path);
    if let Err(e) = fs::write(path, final_text.as_bytes()) {
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: Some(entry.id),
            summary_fr: format!("Impossible d'écrire le fichier assaini : {e}"),
            details_fr: details,
            recommends_clean_replacement: false,
        };
    }

    details.push(format!(
        "{neutralized_count} ligne(s) ou clé(s) dangereuse(s) neutralisée(s) tout en préservant le reste du fichier."
    ));

    SanitizeOutcome {
        success: true,
        original_path: orig_str.clone(),
        output_path: Some(orig_str),
        ledger_entry_id: Some(entry.id),
        summary_fr: format!(
            "Fichier .{} assaini chirurgicalement ({neutralized_count} instruction(s) dangereuse(s) neutralisée(s)).",
            report.extension
        ),
        details_fr: details,
        recommends_clean_replacement: false,
    }
}

fn sanitize_pe_overlay(
    path: &Path,
    report: &FileAnalysisReport,
    vault: &VaultManager,
    mut details: Vec<String>,
) -> SanitizeOutcome {
    let orig_str = path.display().to_string();
    let data = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!("Erreur lecture PE : {e}"),
                details_fr: details,
                recommends_clean_replacement: true,
            }
        }
    };

    let structural_end = {
        let pe = match PE::parse(&data) {
            Ok(p) => p,
            Err(e) => {
                return SanitizeOutcome {
                    success: false,
                    original_path: orig_str,
                    output_path: None,
                    ledger_entry_id: None,
                    summary_fr: format!("En-tête PE invalide : {e}"),
                    details_fr: details,
                    recommends_clean_replacement: true,
                }
            }
        };
        let mut max_end = 0usize;
        for sec in &pe.sections {
            let end = (sec.pointer_to_raw_data as usize).saturating_add(sec.size_of_raw_data as usize);
            if end > max_end {
                max_end = end;
            }
        }
        if let Some(opt) = &pe.header.optional_header {
            if let Some(cert) = opt.data_directories.get_certificate_table() {
                let c_end = (cert.virtual_address as usize).saturating_add(cert.size as usize);
                if c_end > max_end {
                    max_end = c_end;
                }
            }
        }
        max_end
    };

    if structural_end == 0 || structural_end >= data.len() {
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: None,
            summary_fr: "Aucune charge parasite de fin de fichier à tronquer.".to_string(),
            details_fr: details,
            recommends_clean_replacement: true,
        };
    }

    let entry = match vault.quarantine_from_report(
        report,
        false,
        LedgerActionState::SanitizedInPlace,
        format!(
            "Overlay exécutable parasite de {} octets retiré de la fin du fichier PE.",
            data.len() - structural_end
        ),
    ) {
        Ok(e) => e,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!("Erreur sauvegarde coffre : {e}"),
                details_fr: details,
                recommends_clean_replacement: true,
            }
        }
    };

    let stripped_len = data.len() - structural_end;
    let _ = clear_hidden_system_readonly_attributes(path);
    if let Err(e) = fs::write(path, &data[..structural_end]) {
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: Some(entry.id),
            summary_fr: format!("Erreur écriture PE tronqué : {e}"),
            details_fr: details,
            recommends_clean_replacement: true,
        };
    }

    details.push(format!(
        "Charge parasite de {stripped_len} octets greffée en fin d'exécutable supprimée avec succès (taille restaurée à {structural_end} octets)."
    ));

    SanitizeOutcome {
        success: true,
        original_path: orig_str.clone(),
        output_path: Some(orig_str),
        ledger_entry_id: Some(entry.id),
        summary_fr: "Charge parasite en fin d'exécutable retirée chirurgicalement.".to_string(),
        details_fr: details,
        recommends_clean_replacement: false,
    }
}

/// Finds a cryptographically verified clean replacement binary/installer and replaces the corrupted file!
/// Strategy order:
/// 1. User-supplied explicit clean donor file (verified clean + signed/safe first!)
/// 2. Local trusted installation search (`C:\Program Files`, `C:\Program Files (x86)`) requiring `ValidSigned` Authenticode!
/// 3. Official verified package fetch via `winget download --id <PackageId>`!
pub fn replace_with_clean_file(
    target_path_or_entry_id: &str,
    vault: &VaultManager,
    custom_donor_source: Option<&Path>,
) -> ReplaceOutcome {
    // Check if caller passed a ledger entry ID or a direct filesystem path
    let existing_entry = vault.get_entry(target_path_or_entry_id);
    let (target_path, software_info, infected_sha256, mut entry_id_opt) =
        if let Some(entry) = existing_entry {
            (
                PathBuf::from(&entry.original_path),
                entry.software_info.clone(),
                Some(entry.sha256.clone()),
                Some(entry.id.clone()),
            )
        } else {
            let p = PathBuf::from(target_path_or_entry_id);
            if !p.exists() {
                return ReplaceOutcome {
                    success: false,
                    target_path: target_path_or_entry_id.to_string(),
                    new_clean_path: None,
                    source_used_fr: "Aucune".to_string(),
                    clean_sha256: None,
                    signature_status: None,
                    ledger_entry_id: None,
                    summary_fr: format!("Cible introuvable : {target_path_or_entry_id}"),
                };
            }
            let rep = analyze_file(
                &p,
                ScanOptions {
                    use_defender_cli: false,
                    compute_hashes_for_all: true,
                    inspect_zip_contents: false,
                },
            );
            let sha = rep.sha256.clone();
            let sw = rep.software_info.clone();
            // Quarantine the corrupted file first before placing the clean replacement!
            let eid = vault
                .quarantine_from_report(
                    &rep,
                    true,
                    LedgerActionState::QuarantinedInVault,
                    "Mis en coffre avant remplacement par une version saine vérifiée.".to_string(),
                )
                .ok()
                .map(|e| e.id);
            (p, sw, sha, eid)
        };

    let target_parent = target_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let _ = fs::create_dir_all(&target_parent);

    // Strategy 1: Custom clean file explicitly supplied
    if let Some(donor) = custom_donor_source {
        if donor.is_file() {
            let check = analyze_file(
                donor,
                ScanOptions {
                    use_defender_cli: false,
                    compute_hashes_for_all: true,
                    inspect_zip_contents: true,
                },
            );
            if check.verdict == ThreatVerdict::Clean {
                let same_ext = target_path
                    .extension()
                    .and_then(|a| donor.extension().map(|b| a.eq_ignore_ascii_case(b)))
                    .unwrap_or(false);
                let dest = if same_ext {
                    target_path.clone()
                } else {
                    target_parent.join(
                        donor
                            .file_name()
                            .unwrap_or_else(|| target_path.file_name().unwrap_or_default()),
                    )
                };
                if fs::copy(donor, &dest).is_ok() {
                    let note = format!(
                        "Remplacé par le fichier sain fourni ({})",
                        donor.display()
                    );
                    if let Some(ref eid) = entry_id_opt {
                        let _ = vault.mark_entry_replaced(eid, &dest, &note);
                    }
                    return ReplaceOutcome {
                        success: true,
                        target_path: target_path.display().to_string(),
                        new_clean_path: Some(dest.display().to_string()),
                        source_used_fr: format!("Fichier sain vérifié ({})", donor.display()),
                        clean_sha256: check.sha256,
                        signature_status: Some(check.signature),
                        ledger_entry_id: entry_id_opt,
                        summary_fr: "Remplacement réussi par le fichier sain vérifié.".to_string(),
                    };
                }
            } else {
                return ReplaceOutcome {
                    success: false,
                    target_path: target_path.display().to_string(),
                    new_clean_path: None,
                    source_used_fr: donor.display().to_string(),
                    clean_sha256: check.sha256,
                    signature_status: Some(check.signature),
                    ledger_entry_id: entry_id_opt,
                    summary_fr: format!(
                        "Refus de sécurité : le fichier de remplacement proposé n'est pas sain ({}) !",
                        check.verdict.label_fr()
                    ),
                };
            }
        }
    }

    // Strategy 2: Search local trusted directories (`C:\Program Files`, `C:\Program Files (x86)`) for a ValidSigned donor!
    if !software_info.local_donor_filenames.is_empty() {
        if let Some(clean_local) = find_verified_local_signed_donor(
            &software_info.local_donor_filenames,
            infected_sha256.as_deref(),
        ) {
            let dest = if target_path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("dll"))
                .unwrap_or(false)
            {
                target_path.clone()
            } else {
                target_parent.join(clean_local.file_name().unwrap_or_default())
            };

            if fs::copy(&clean_local, &dest).is_ok() {
                let sha = compute_file_sha256(&dest);
                let sig = verify_authenticode(&dest);
                let note = format!(
                    "Remplacé automatiquement par le binaire local signé Authenticode trouvé dans {}",
                    clean_local.display()
                );
                if let Some(ref eid) = entry_id_opt {
                    let _ = vault.mark_entry_replaced(eid, &dest, &note);
                }
                return ReplaceOutcome {
                    success: true,
                    target_path: target_path.display().to_string(),
                    new_clean_path: Some(dest.display().to_string()),
                    source_used_fr: format!(
                        "Copie locale saine signée Authenticode ({})",
                        clean_local.display()
                    ),
                    clean_sha256: sha,
                    signature_status: Some(sig),
                    ledger_entry_id: entry_id_opt.take(),
                    summary_fr: format!(
                        "Fichier corrompu remplacé avec succès par une copie locale saine et signée numériquement ({}) !",
                        dest.display()
                    ),
                };
            }
        }
    }

    // Strategy 3: Official Verified Package Download via Microsoft WinGet (`winget download --id ...`)
    #[cfg(target_os = "windows")]
    if let Some(ref winget_id) = software_info.winget_id {
        let dl_folder = vault
            .staging_dir
            .join(format!("winget_{}", Uuid::new_v4()));
        let _ = fs::create_dir_all(&dl_folder);

        let out = Command::new("winget")
            .args([
                "download",
                "--id",
                winget_id,
                "--exact",
                "--download-directory",
                &dl_folder.to_string_lossy(),
                "--accept-source-agreements",
                "--accept-package-agreements",
                "--disable-interactivity",
            ])
            .output();

        if let Ok(res) = out {
            // Find downloaded installer (.exe, .msi, .msix, .zip) inside dl_folder
            let downloaded_installer = fs::read_dir(&dl_folder)
                .ok()
                .and_then(|rd| {
                    rd.filter_map(|e| e.ok().map(|x| x.path()))
                        .find(|p| {
                            let ext = p
                                .extension()
                                .and_then(|x| x.to_str())
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            p.is_file() && !matches!(ext.as_str(), "yaml" | "yml" | "json" | "txt")
                        })
                });

            if let Some(installer_path) = downloaded_installer {
                let sig = verify_authenticode(&installer_path);
                let sha = compute_file_sha256(&installer_path);
                let dest = target_parent.join(
                    installer_path
                        .file_name()
                        .unwrap_or_else(|| std::ffi::OsStr::new("Official_Clean_Installer.exe")),
                );

                if fs::copy(&installer_path, &dest).is_ok() {
                    let _ = fs::remove_dir_all(&dl_folder);
                    let note = format!(
                        "Téléchargé officiellement et vérifié via Microsoft WinGet ({winget_id}) -> {}",
                        dest.display()
                    );
                    if let Some(ref eid) = entry_id_opt {
                        let _ = vault.mark_entry_replaced(eid, &dest, &note);
                    }
                    return ReplaceOutcome {
                        success: true,
                        target_path: target_path.display().to_string(),
                        new_clean_path: Some(dest.display().to_string()),
                        source_used_fr: format!("Dépôt officiel Microsoft WinGet ({winget_id})"),
                        clean_sha256: sha,
                        signature_status: Some(sig),
                        ledger_entry_id: entry_id_opt,
                        summary_fr: format!(
                            "Installateur officiel sain téléchargé et vérifié via WinGet ({winget_id}) déposé dans {} !",
                            dest.display()
                        ),
                    };
                }
            } else {
                let stderr = String::from_utf8_lossy(&res.stderr);
                let _ = fs::remove_dir_all(&dl_folder);
                return ReplaceOutcome {
                    success: false,
                    target_path: target_path.display().to_string(),
                    new_clean_path: None,
                    source_used_fr: format!("Tentative WinGet ({winget_id})"),
                    clean_sha256: None,
                    signature_status: None,
                    ledger_entry_id: entry_id_opt,
                    summary_fr: format!(
                        "Aucun binaire local signé trouvé et le téléchargement WinGet ({winget_id}) n'a pas retourné d'installateur ({}). Conseil : {}",
                        stderr.trim(),
                        software_info.replacement_advice_fr
                    ),
                };
            }
        }
        let _ = fs::remove_dir_all(&dl_folder);
    }

    ReplaceOutcome {
        success: false,
        target_path: target_path.display().to_string(),
        new_clean_path: None,
        source_used_fr: "Aucune source automatique trouvée".to_string(),
        clean_sha256: None,
        signature_status: None,
        ledger_entry_id: entry_id_opt,
        summary_fr: format!(
            "Aucune copie saine signée locale ni paquet WinGet direct disponible pour « {} ». Conseil : {}",
            software_info.display_name, software_info.replacement_advice_fr
        ),
    }
}

/// Searches trusted system directories for an exact filename match
/// verified via Authenticode (`ValidSigned`) on Windows or root-owned non-world-writable permissions on Linux.
pub fn find_verified_local_signed_donor(
    candidate_filenames: &[String],
    avoid_sha256: Option<&str>,
) -> Option<PathBuf> {
    let roots = trusted_local_donor_dirs();
    let lower_targets: Vec<String> = candidate_filenames
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    for root in roots {
        let root_path = Path::new(root);
        if !root_path.is_dir() {
            continue;
        }
        for entry in WalkDir::new(root_path)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !lower_targets.contains(&fname) {
                continue;
            }

            let candidate = entry.path();
            if !is_trusted_local_donor(candidate) {
                continue;
            }
            if let Some(bad_sha) = avoid_sha256 {
                if let Some(cand_sha) = compute_file_sha256(candidate) {
                    if cand_sha.eq_ignore_ascii_case(bad_sha) {
                        continue;
                    }
                }
            }
            return Some(candidate.to_path_buf());
        }
    }
    None
}
