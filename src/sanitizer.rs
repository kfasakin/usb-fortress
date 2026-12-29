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
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use chrono::Utc;
use goblin::pe::PE;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;
use std::sync::Mutex;
use uuid::Uuid;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;

use crate::platform::atomic_replace_file;

const VAULT_CIPHER_V1_XOR: &str = "xor-v1";
const VAULT_CIPHER_V2_AEAD: &str = "chacha20poly1305-v2";
const VAULT_V2_MAGIC: &[u8; 8] = b"USBFV2\0\0";
const VAULT_V2_CHUNK_SIZE: usize = 256 * 1024;
const VAULT_V2_MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;
const AEAD_TAG_LEN: usize = 16;

fn sibling_temp_path(target: &Path, tag: &str) -> PathBuf {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    parent.join(format!(".{fname}.{}.{tag}", Uuid::new_v4()))
}

/// Replaces `target` with `tmp_source` in a single atomic OS operation
/// (`MoveFileExW` on Windows, `rename(2)` + parent dir fsync on Linux).
/// Never removes or renames `target` aside beforehand.
pub(crate) fn replace_file_atomically(target: &Path, tmp_source: &Path) -> Result<(), String> {
    if target.is_dir() {
        let _ = fs::remove_file(tmp_source);
        return Err(format!(
            "La cible est un répertoire, remplacement impossible : {}",
            target.display()
        ));
    }

    if let Err(e) = atomic_replace_file(tmp_source, target) {
        let _ = fs::remove_file(tmp_source);
        return Err(format!(
            "Échec du remplacement atomique de {} (fichier d'origine non déplacé) : {e}",
            target.display()
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum AtomicMirrorError {
    /// Failed before modifying primary, or primary was rolled back cleanly.
    RolledBack(String),
    /// Primary was updated, mirror `.bak` failed, AND rolling back primary ALSO failed:
    /// primary on disk still contains the new bytes (caller must NOT delete newly written `.quar`).
    PrimaryRemainsCommitted(String),
}

impl AtomicMirrorError {
    pub(crate) fn into_message(self) -> String {
        match self {
            AtomicMirrorError::RolledBack(msg) | AtomicMirrorError::PrimaryRemainsCommitted(msg) => {
                msg
            }
        }
    }
}

/// Writes `data` to a synced sibling temporary file and atomically replaces `target`.
/// When `keep_backup` is true, stages BOTH `target` and `<target>.bak` with the exact same `data`
/// before swapping, then updates both via `replacer` with explicit rollback distinction.
fn write_file_atomic_with_replacer<F>(
    target: &Path,
    data: &[u8],
    keep_backup: bool,
    mut replacer: F,
) -> Result<(), AtomicMirrorError>
where
    F: FnMut(&Path, &Path) -> Result<(), String>,
{
    if target.is_dir() {
        return Err(AtomicMirrorError::RolledBack(format!(
            "La cible est un répertoire, écriture impossible : {}",
            target.display()
        )));
    }

    if !keep_backup {
        let tmp = write_temp_file_synced(target, data, "fortress_tmp")
            .map_err(AtomicMirrorError::RolledBack)?;
        return replacer(target, &tmp).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            AtomicMirrorError::RolledBack(e)
        });
    }

    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let bak = target.with_file_name(format!("{fname}.bak"));
    if bak.is_dir() {
        return Err(AtomicMirrorError::RolledBack(format!(
            "Le miroir .bak est un répertoire, écriture refusée : {}",
            bak.display()
        )));
    }

    let tmp_primary = write_temp_file_synced(target, data, "fortress_tmp")
        .map_err(AtomicMirrorError::RolledBack)?;
    let tmp_bak = match write_temp_file_synced(&bak, data, "fortress_bak_tmp") {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_file(&tmp_primary);
            return Err(AtomicMirrorError::RolledBack(format!(
                "Impossible de préparer le miroir .bak : {e}"
            )));
        }
    };

    // Step A: Atomically commit primary ledger.
    if let Err(e) = replacer(target, &tmp_primary) {
        let _ = fs::remove_file(&tmp_primary);
        let _ = fs::remove_file(&tmp_bak);
        return Err(AtomicMirrorError::RolledBack(e));
    }

    // Step B: Atomically commit synchronized .bak mirror with the exact same bytes.
    if let Err(step_b_err) = replacer(&bak, &tmp_bak) {
        let _ = fs::remove_file(&tmp_bak);
        if bak.is_file() {
            let rollback_res = copy_to_temp_synced(&bak, target, "fortress_rollback_tmp").and_then(
                |rb_tmp| {
                    replacer(target, &rb_tmp).map_err(|e| {
                        let _ = fs::remove_file(&rb_tmp);
                        e
                    })
                },
            );
            return match rollback_res {
                Ok(()) => Err(AtomicMirrorError::RolledBack(format!(
                    "Échec synchronisation miroir .bak (registre principal restauré à l'état antérieur) : {step_b_err}"
                ))),
                Err(rb_err) => Err(AtomicMirrorError::PrimaryRemainsCommitted(format!(
                    "Échec synchronisation miroir .bak ({step_b_err}) ET échec du retour arrière du registre principal ({rb_err})"
                ))),
            };
        } else {
            return match fs::remove_file(target) {
                Ok(()) => Err(AtomicMirrorError::RolledBack(format!(
                    "Échec synchronisation miroir .bak initial (registre principal retiré) : {step_b_err}"
                ))),
                Err(rb_err) => Err(AtomicMirrorError::PrimaryRemainsCommitted(format!(
                    "Échec synchronisation miroir .bak initial ({step_b_err}) ET impossible de retirer le registre principal ({rb_err})"
                ))),
            };
        }
    }
    Ok(())
}

fn write_file_atomic(target: &Path, data: &[u8], keep_backup: bool) -> Result<(), String> {
    write_file_atomic_with_replacer(target, data, keep_backup, replace_file_atomically)
        .map_err(AtomicMirrorError::into_message)
}

fn read_up_to(reader: &mut impl Read, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let mut out = vec![0u8; max_bytes];
    let mut filled = 0usize;
    while filled < max_bytes {
        match reader.read(&mut out[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    out.truncate(filled);
    Ok(out)
}

fn build_v2_nonce(base_nonce: &[u8; 8], chunk_index: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(base_nonce);
    nonce[8..12].copy_from_slice(&chunk_index.to_le_bytes());
    nonce
}

fn build_v2_aad(chunk_index: u32, is_final: u8, plaintext_len: u32) -> [u8; 15] {
    let mut aad = [0u8; 15];
    aad[..6].copy_from_slice(b"USBFV2");
    aad[6..10].copy_from_slice(&chunk_index.to_le_bytes());
    aad[10] = is_final;
    aad[11..15].copy_from_slice(&plaintext_len.to_le_bytes());
    aad
}

fn write_temp_file_synced(target: &Path, data: &[u8], tag: &str) -> Result<PathBuf, String> {
    let tmp = sibling_temp_path(target, tag);
    let mut f = File::create(&tmp)
        .map_err(|e| format!("Création fichier temporaire impossible ({}) : {e}", tmp.display()))?;
    if let Err(e) = f.write_all(data).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("Erreur écriture/sync fichier temporaire : {e}"));
    }
    Ok(tmp)
}

fn copy_to_temp_synced(src: &Path, dest: &Path, tag: &str) -> Result<PathBuf, String> {
    let tmp = sibling_temp_path(dest, tag);
    let copy_res = (|| -> std::io::Result<()> {
        let mut in_f = File::open(src)?;
        let mut out_f = File::create(&tmp)?;
        std::io::copy(&mut in_f, &mut out_f)?;
        out_f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Impossible de préparer la copie vérifiée ({}) : {e}",
            src.display()
        ));
    }
    Ok(tmp)
}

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

        let backup_path = data_dir.join("quarantine_ledger.json.bak");

        let entries = if ledger_path.exists() {
            let content = fs::read_to_string(&ledger_path).map_err(|e| {
                format!(
                    "Impossible de lire le registre de quarantaine ({}) : {e}",
                    ledger_path.display()
                )
            })?;
            let parsed = serde_json::from_str::<Vec<QuarantineEntry>>(&content).map_err(|e| {
                format!(
                    "Registre de quarantaine corrompu ({}) : {e}. Opération interrompue pour éviter d'écraser l'inventaire.",
                    ledger_path.display()
                )
            })?;
            // Heal missing or lagging .bak mirror (e.g. interruption between Step A and Step B).
            let mirror_matches = backup_path.is_file()
                && fs::read(&backup_path).ok().as_deref() == Some(content.as_bytes());
            if !mirror_matches {
                write_file_atomic(&backup_path, content.as_bytes(), false).map_err(|e| {
                    format!(
                        "Échec de resynchronisation du miroir .bak ({}) : {e}",
                        backup_path.display()
                    )
                })?;
            }
            parsed
        } else if backup_path.exists() {
            let bak_content = fs::read_to_string(&backup_path).map_err(|e| {
                format!(
                    "Registre principal absent et sauvegarde .bak illisible ({}) : {e}",
                    backup_path.display()
                )
            })?;
            let recovered =
                serde_json::from_str::<Vec<QuarantineEntry>>(&bak_content).map_err(|e| {
                    format!(
                        "Registre principal absent et sauvegarde .bak corrompue ({}) : {e}",
                        backup_path.display()
                    )
                })?;
            write_file_atomic(&ledger_path, bak_content.as_bytes(), false).map_err(|e| {
                format!(
                    "Échec restauration du registre depuis .bak ({}) : {e}",
                    ledger_path.display()
                )
            })?;
            recovered
        } else {
            let has_quar_blobs = fs::read_dir(&vault_dir)
                .ok()
                .map(|rd| {
                    rd.filter_map(|e| e.ok()).any(|e| {
                        e.path()
                            .extension()
                            .and_then(|x| x.to_str())
                            .map(|x| x.eq_ignore_ascii_case("quar"))
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false);
            let has_ledger_tmp = fs::read_dir(&data_dir)
                .ok()
                .map(|rd| {
                    rd.filter_map(|e| e.ok()).any(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        name.starts_with(".quarantine_ledger.json.")
                            && name.contains(".fortress_")
                    })
                })
                .unwrap_or(false);
            if has_quar_blobs || has_ledger_tmp {
                return Err(
                    "Registre de quarantaine absent alors que des fichiers chiffrés (.quar) ou un fichier temporaire de registre existent : démarrage refusé pour éviter de masquer l'inventaire."
                        .to_string(),
                );
            }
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

    pub(crate) fn save_ledger_with_replacer<F>(&self, replacer: F) -> Result<(), AtomicMirrorError>
    where
        F: FnMut(&Path, &Path) -> Result<(), String>,
    {
        let entries = self
            .entries
            .lock()
            .map_err(|_| AtomicMirrorError::RolledBack("Erreur verrouillage du registre".to_string()))?;
        let json = serde_json::to_string_pretty(&*entries)
            .map_err(|e| AtomicMirrorError::RolledBack(format!("Erreur sérialisation JSON: {e}")))?;
        write_file_atomic_with_replacer(&self.ledger_path, json.as_bytes(), true, replacer)
    }

    pub fn save_ledger(&self) -> Result<(), String> {
        self.save_ledger_with_replacer(replace_file_atomically)
            .map_err(|e| format!("Impossible d'enregistrer le registre: {}", e.into_message()))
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

    fn generate_csprng_key() -> Result<[u8; 32], String> {
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key)
            .map_err(|e| format!("Échec génération clé CSPRNG du coffre : {e}"))?;
        Ok(key)
    }

    fn aead_encrypt_file_v2(src: &Path, dst: &Path, key_bytes: &[u8; 32]) -> Result<u64, String> {
        let mut base_nonce = [0u8; 8];
        getrandom::getrandom(&mut base_nonce)
            .map_err(|e| format!("Échec génération nonce CSPRNG : {e}"))?;

        let mut in_f =
            File::open(src).map_err(|e| format!("Ouverture impossible ({}) : {e}", src.display()))?;
        let mut out_f = File::create(dst)
            .map_err(|e| format!("Création coffre impossible ({}) : {e}", dst.display()))?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));

        let result = (|| -> Result<u64, String> {
            out_f
                .write_all(VAULT_V2_MAGIC)
                .and_then(|_| out_f.write_all(&base_nonce))
                .and_then(|_| out_f.write_all(&(VAULT_V2_CHUNK_SIZE as u32).to_le_bytes()))
                .map_err(|e| format!("Erreur écriture en-tête coffre AEAD : {e}"))?;

            let mut current = read_up_to(&mut in_f, VAULT_V2_CHUNK_SIZE)
                .map_err(|e| format!("Erreur lecture flux source : {e}"))?;
            let mut chunk_index: u32 = 0;
            let mut total: u64 = 0;

            loop {
                let next = read_up_to(&mut in_f, VAULT_V2_CHUNK_SIZE)
                    .map_err(|e| format!("Erreur lecture flux source : {e}"))?;
                let is_final: u8 = if next.is_empty() { 1 } else { 0 };
                let nonce = build_v2_nonce(&base_nonce, chunk_index);
                let aad = build_v2_aad(chunk_index, is_final, current.len() as u32);
                let ct = cipher
                    .encrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &current,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| "Erreur chiffrement ChaCha20-Poly1305".to_string())?;
                let ct_len = u32::try_from(ct.len())
                    .map_err(|_| "Bloc chiffré trop volumineux".to_string())?;

                out_f
                    .write_all(&[is_final])
                    .and_then(|_| out_f.write_all(&ct_len.to_le_bytes()))
                    .and_then(|_| out_f.write_all(&ct))
                    .map_err(|e| format!("Erreur écriture bloc coffre AEAD : {e}"))?;

                total = total.saturating_add(current.len() as u64);
                if is_final == 1 {
                    break;
                }
                chunk_index = chunk_index
                    .checked_add(1)
                    .ok_or_else(|| "Fichier trop volumineux (limite d'index AEAD)".to_string())?;
                current = next;
            }

            out_f
                .flush()
                .map_err(|e| format!("Erreur validation flux coffre: {e}"))?;
            out_f
                .sync_all()
                .map_err(|e| format!("Erreur synchronisation disque coffre: {e}"))?;
            Ok(total)
        })();

        if result.is_err() {
            drop(out_f);
            let _ = fs::remove_file(dst);
        }
        result
    }

    fn aead_decrypt_file_v2(src: &Path, dst: &Path, key_bytes: &[u8; 32]) -> Result<u64, String> {
        let mut in_f =
            File::open(src).map_err(|e| format!("Ouverture coffre impossible ({}) : {e}", src.display()))?;
        let mut out_f = File::create(dst)
            .map_err(|e| format!("Création fichier restauré impossible ({}) : {e}", dst.display()))?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));

        let result = (|| -> Result<u64, String> {
            let mut header = [0u8; 20];
            in_f.read_exact(&mut header)
                .map_err(|e| format!("En-tête coffre AEAD invalide ou tronqué : {e}"))?;

            if &header[..8] != VAULT_V2_MAGIC {
                return Err("Signature d'en-tête coffre AEAD invalide (USBFV2 attendu).".to_string());
            }
            let mut base_nonce = [0u8; 8];
            base_nonce.copy_from_slice(&header[8..16]);
            let chunk_size = u32::from_le_bytes([header[16], header[17], header[18], header[19]]) as usize;
            if chunk_size == 0 || chunk_size > VAULT_V2_MAX_CHUNK_SIZE {
                return Err("Taille de bloc coffre AEAD invalide.".to_string());
            }

            let mut chunk_index: u32 = 0;
            let mut total: u64 = 0;

            loop {
                let mut frame_hdr = [0u8; 5];
                in_f.read_exact(&mut frame_hdr).map_err(|e| {
                    format!("Coffre AEAD tronqué avant le bloc final (bloc #{chunk_index}) : {e}")
                })?;
                let is_final = frame_hdr[0];
                if is_final > 1 {
                    return Err("Drapeau de fin invalide dans le coffre AEAD.".to_string());
                }
                let ct_len = u32::from_le_bytes([
                    frame_hdr[1],
                    frame_hdr[2],
                    frame_hdr[3],
                    frame_hdr[4],
                ]) as usize;
                if ct_len < AEAD_TAG_LEN || ct_len > chunk_size + AEAD_TAG_LEN {
                    return Err(format!(
                        "Longueur de bloc AEAD invalide ({ct_len} octets, bloc #{chunk_index})."
                    ));
                }

                let mut ct = vec![0u8; ct_len];
                in_f.read_exact(&mut ct)
                    .map_err(|e| format!("Bloc AEAD tronqué (#{chunk_index}) : {e}"))?;

                let plaintext_len = (ct_len - AEAD_TAG_LEN) as u32;
                let nonce = build_v2_nonce(&base_nonce, chunk_index);
                let aad = build_v2_aad(chunk_index, is_final, plaintext_len);
                let pt = cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &ct,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| {
                        format!(
                            "Authentification AEAD ChaCha20-Poly1305 échouée (bloc #{chunk_index}) — fichier .quar altéré ou clé invalide."
                        )
                    })?;

                out_f
                    .write_all(&pt)
                    .map_err(|e| format!("Erreur écriture fichier restauré : {e}"))?;
                total = total.saturating_add(pt.len() as u64);

                if is_final == 1 {
                    let mut extra = [0u8; 1];
                    let extra_read = in_f
                        .read(&mut extra)
                        .map_err(|e| format!("Erreur contrôle fin de coffre AEAD : {e}"))?;
                    if extra_read > 0 {
                        return Err(
                            "Données superflues détectées après le bloc final du coffre AEAD."
                                .to_string(),
                        );
                    }
                    break;
                }
                chunk_index = chunk_index
                    .checked_add(1)
                    .ok_or_else(|| "Débordement d'index de bloc AEAD.".to_string())?;
            }

            out_f
                .flush()
                .map_err(|e| format!("Erreur validation flux restauré : {e}"))?;
            out_f
                .sync_all()
                .map_err(|e| format!("Erreur synchronisation fichier restauré : {e}"))?;
            Ok(total)
        })();

        if result.is_err() {
            drop(out_f);
            let _ = fs::remove_file(dst);
        }
        result
    }

    /// Legacy v1 XOR stream decryptor kept exclusively for backwards compatibility.
    fn xor_copy_stream(src: &Path, dst: &Path, key: &[u8]) -> Result<u64, String> {
        let mut in_f =
            File::open(src).map_err(|e| format!("Ouverture impossible ({}) : {e}", src.display()))?;
        let mut out_f = File::create(dst)
            .map_err(|e| format!("Création coffre impossible ({}) : {e}", dst.display()))?;

        let result = (|| -> Result<u64, String> {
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
                .map_err(|e| format!("Erreur validation flux coffre: {e}"))?;
            out_f
                .sync_all()
                .map_err(|e| format!("Erreur synchronisation disque coffre: {e}"))?;
            Ok(total)
        })();

        if result.is_err() {
            drop(out_f);
            let _ = fs::remove_file(dst);
        }
        result
    }

    /// Two-phase quarantine with injectable replacer & remover for fault-injection tests.
    /// Phase 1 persists the entry as `BackedUpOriginalStillPresent` when `remove_original` is true.
    /// Only after Phase 2 confirms original deletion does the state transition to `target_state`.
    pub(crate) fn quarantine_from_report_with_hooks<R, D>(
        &self,
        report: &FileAnalysisReport,
        remove_original: bool,
        target_state: LedgerActionState,
        action_notes_fr: String,
        mut replacer: R,
        mut remove_fn: D,
    ) -> Result<QuarantineEntry, String>
    where
        R: FnMut(&Path, &Path) -> Result<(), String>,
        D: FnMut(&Path) -> std::io::Result<()>,
    {
        let src_path = Path::new(&report.path);
        if !src_path.is_file() {
            return Err(format!("Le fichier n'existe plus : {}", report.path));
        }

        let sha256 = report
            .sha256
            .clone()
            .or_else(|| compute_file_sha256(src_path))
            .unwrap_or_else(|| "inconnu".to_string());

        let id = Uuid::new_v4().to_string();
        let key = Self::generate_csprng_key()?;
        let vault_fname = format!("{id}.quar");
        let vault_full_path = self.vault_dir.join(&vault_fname);

        let copied_size = Self::aead_encrypt_file_v2(src_path, &vault_full_path, &key)?;

        let primary_reason_fr = report
            .defender_threat_name
            .as_ref()
            .map(|t| format!("Menace détectée : {t}"))
            .or_else(|| report.findings.first().map(|f| f.title.clone()))
            .unwrap_or_else(|| format!("Verdict : {}", report.verdict.label_fr()));

        let initial_state = if remove_original {
            LedgerActionState::BackedUpOriginalStillPresent
        } else {
            target_state.clone()
        };

        let now = Utc::now();
        let mut entry = QuarantineEntry {
            id: id.clone(),
            original_path: report.path.clone(),
            file_name: report.file_name.clone(),
            size_bytes: copied_size,
            sha256,
            vault_file_name: Some(vault_fname),
            vault_key_hex: Some(hex::encode(key)),
            vault_cipher: VAULT_CIPHER_V2_AEAD.to_string(),
            verdict: report.verdict,
            risk_score: report.risk_score,
            primary_reason_fr,
            findings: report.findings.clone(),
            software_info: report.software_info.clone(),
            state: initial_state,
            action_notes_fr,
            replacement_path: None,
            created_at: now,
            updated_at: now,
        };

        {
            let mut list = self.entries.lock().map_err(|_| {
                let _ = fs::remove_file(&vault_full_path);
                "Erreur verrouillage du registre".to_string()
            })?;
            list.insert(0, entry.clone());
        }

        // Phase 1: persist entry + AEAD key to both primary ledger and .bak mirror.
        match self.save_ledger_with_replacer(&mut replacer) {
            Ok(()) => {}
            Err(AtomicMirrorError::RolledBack(e)) => {
                if let Ok(mut list) = self.entries.lock() {
                    list.retain(|item| item.id != id);
                }
                let _ = fs::remove_file(&vault_full_path);
                return Err(format!(
                    "Échec enregistrement du registre (original préservé intact) : {e}"
                ));
            }
            Err(AtomicMirrorError::PrimaryRemainsCommitted(e)) => {
                // Keep BOTH the in-memory entry and the `.quar` blob so primary stays consistent
                // and no key/reference is orphaned.
                if let Ok(mut list) = self.entries.lock() {
                    if let Some(item) = list.iter_mut().find(|item| item.id == id) {
                        item.state = LedgerActionState::BackedUpOriginalStillPresent;
                        item.action_notes_fr = format!(
                            "{} (Attention : miroir .bak non synchronisé et retour arrière échoué — copie coffre conservée, original intact)",
                            item.action_notes_fr
                        );
                        item.updated_at = Utc::now();
                    }
                }
                return Err(format!(
                    "Registre principal écrit mais miroir .bak et retour arrière échoués — copie coffre conservée, original intact : {e}"
                ));
            }
        }

        // Phase 2: remove original ONLY after Phase 1 succeeded, then promote ledger state.
        if remove_original {
            let _ = clear_hidden_system_readonly_attributes(src_path);
            if let Err(e) = remove_fn(src_path) {
                if let Ok(mut list) = self.entries.lock() {
                    if let Some(item) = list.iter_mut().find(|item| item.id == id) {
                        item.state = LedgerActionState::BackedUpOriginalStillPresent;
                        item.action_notes_fr = format!(
                            "{} (Attention : original non supprimé du support : {e})",
                            item.action_notes_fr
                        );
                        item.updated_at = Utc::now();
                    }
                }
                let _ = self.save_ledger_with_replacer(&mut replacer);
                return Err(format!(
                    "Sauvegardé en coffre mais impossible de supprimer l'original ({}) — statut conservé en 'original toujours présent' : {e}",
                    src_path.display()
                ));
            }

            {
                let mut list = self
                    .entries
                    .lock()
                    .map_err(|_| "Erreur verrouillage du registre".to_string())?;
                if let Some(item) = list.iter_mut().find(|item| item.id == id) {
                    item.state = target_state;
                    item.updated_at = Utc::now();
                    entry = item.clone();
                }
            }
            if let Err(e) = self.save_ledger_with_replacer(&mut replacer) {
                return Err(format!(
                    "Original supprimé et clé présente en coffre/miroir, mais mise à jour finale du statut échouée : {}",
                    e.into_message()
                ));
            }
        }

        Ok(entry)
    }

    /// Places a file into the ChaCha20-Poly1305 AEAD quarantine vault, atomically persists the ledger FIRST,
    /// and only then optionally removes the original from disk.
    pub fn quarantine_from_report(
        &self,
        report: &FileAnalysisReport,
        remove_original: bool,
        state: LedgerActionState,
        action_notes_fr: String,
    ) -> Result<QuarantineEntry, String> {
        self.quarantine_from_report_with_hooks(
            report,
            remove_original,
            state,
            action_notes_fr,
            replace_file_atomically,
            |p| fs::remove_file(p),
        )
    }

    /// Permanently deletes the encrypted payload from the vault while keeping the historical audit record
    /// so the user always retains the inventory of deleted files, their purpose, and how to replace them.
    /// Persists the updated ledger FIRST; reverts on failure so `.quar` is never orphaned or lost early.
    pub fn delete_vault_payload_permanently(&self, entry_id: &str) -> Result<QuarantineEntry, String> {
        let prev_snapshot: QuarantineEntry;
        let updated_entry: QuarantineEntry;
        let blob_path: Option<PathBuf>;

        {
            let mut list = self
                .entries
                .lock()
                .map_err(|_| "Erreur verrouillage du registre".to_string())?;
            let item = list
                .iter_mut()
                .find(|e| e.id == entry_id)
                .ok_or_else(|| format!("Entrée introuvable : {entry_id}"))?;

            prev_snapshot = item.clone();
            blob_path = item.vault_file_name.as_ref().map(|vf| self.vault_dir.join(vf));

            item.vault_file_name = None;
            item.vault_key_hex = None;
            item.state = LedgerActionState::PermanentlyDeleted;
            item.action_notes_fr =
                "Fichier malveillant supprimé définitivement du coffre (trace conservée dans l'inventaire pour faciliter son remplacement).".to_string();
            item.updated_at = Utc::now();
            updated_entry = item.clone();
        }

        match self.save_ledger_with_replacer(replace_file_atomically) {
            Ok(()) => {}
            Err(AtomicMirrorError::RolledBack(e)) => {
                if let Ok(mut list) = self.entries.lock() {
                    if let Some(item) = list.iter_mut().find(|e| e.id == entry_id) {
                        *item = prev_snapshot;
                    }
                }
                return Err(format!(
                    "Échec mise à jour du registre (fichier .quar préservé) : {e}"
                ));
            }
            Err(AtomicMirrorError::PrimaryRemainsCommitted(e)) => {
                return Err(format!(
                    "Registre principal mis à jour mais miroir .bak et retour arrière échoués (fichier .quar non supprimé) : {e}"
                ));
            }
        }

        if let Some(p) = blob_path {
            if p.exists() {
                fs::remove_file(&p)
                    .map_err(|e| format!("Registre mis à jour mais erreur suppression du fichier coffre: {e}"))?;
            }
        }
        Ok(updated_entry)
    }

    /// Restores a quarantined file from the encrypted vault (AEAD v2 or legacy XOR v1)
    /// back to a chosen path (or its original path) after authenticating and verifying SHA-256.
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
            .vault_key_hex
            .ok_or_else(|| "Clé de déchiffrement manquante pour cette entrée.".to_string())?;
        let key = hex::decode(key_hex).map_err(|e| format!("Clé de coffre invalide: {e}"))?;

        let vault_file = self.vault_dir.join(vf);
        if !vault_file.is_file() {
            return Err("Fichier .quar absent du disque.".to_string());
        }

        let dest = override_dest
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(&entry.original_path));
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Impossible de créer le dossier de restauration ({}) : {e}",
                        parent.display()
                    )
                })?;
            }
        }

        let tmp_dest = sibling_temp_path(&dest, "fortress_restore_tmp");
        match entry.vault_cipher.as_str() {
            VAULT_CIPHER_V2_AEAD => {
                let key_arr: [u8; 32] = key.try_into().map_err(|_| {
                    "Longueur de clé AEAD invalide (32 octets attendus).".to_string()
                })?;
                Self::aead_decrypt_file_v2(&vault_file, &tmp_dest, &key_arr)?;
            }
            VAULT_CIPHER_V1_XOR => {
                if key.is_empty() {
                    return Err("Clé XOR v1 vide.".to_string());
                }
                Self::xor_copy_stream(&vault_file, &tmp_dest, &key)?;
            }
            other => {
                return Err(format!("Format de chiffrement coffre non reconnu : {other}"));
            }
        }

        if entry.sha256 != "inconnu" {
            let restored_sha = compute_file_sha256(&tmp_dest);
            let matches = restored_sha
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case(&entry.sha256))
                .unwrap_or(false);
            if !matches {
                let _ = fs::remove_file(&tmp_dest);
                return Err(format!(
                    "Contrôle d'intégrité SHA-256 échoué pour « {} » (fichier .quar altéré ou corrompu). Restauration annulée.",
                    entry.file_name
                ));
            }
        }

        replace_file_atomically(&dest, &tmp_dest)?;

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

    pub fn update_entry_state(
        &self,
        entry_id: &str,
        new_state: LedgerActionState,
        note: Option<String>,
    ) -> Result<(), String> {
        if let Ok(mut list) = self.entries.lock() {
            if let Some(item) = list.iter_mut().find(|e| e.id == entry_id) {
                item.state = new_state;
                if let Some(n) = note {
                    item.action_notes_fr = n;
                }
                item.updated_at = Utc::now();
            }
        }
        self.save_ledger()
    }
}

/// Surgically sanitizes ("Assainir") a file in place after backing up the original in the encrypted vault!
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
                    "Raccourci piégé .lnk isolé dans le coffre chiffré et retiré du support.".to_string(),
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
            LedgerActionState::BackedUpOriginalStillPresent,
            format!("Double extension corrigée vers {}", stem_path.display()),
        ) {
            if fs::rename(path, &stem_path).is_ok() {
                let _ = vault.update_entry_state(
                    &entry.id,
                    LedgerActionState::SanitizedInPlace,
                    None,
                );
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
                    details.push("Pour éviter tout crash ou code viral résiduel, l'exécutable corrompu a été isolé dans le coffre chiffré.".to_string());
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

    let reader = Cursor::new(raw);
    let mut archive = match zip::ZipArchive::new(reader) {
        Ok(a) => a,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!("Structure ZIP invalide (archive d'origine intacte) : {e}"),
                details_fr: details,
                recommends_clean_replacement: false,
            }
        }
    };

    let tmp_clean = sibling_temp_path(zip_path, "fortress_clean_tmp");
    let out_file = match File::create(&tmp_clean) {
        Ok(f) => f,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!(
                    "Impossible de créer l'archive temporaire (archive d'origine intacte) : {e}"
                ),
                details_fr: details,
                recommends_clean_replacement: false,
            }
        }
    };

    let mut writer = zip::ZipWriter::new(out_file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut kept_count = 0usize;
    let mut removed_names = Vec::new();

    // Fail-closed: ANY read, decryption, unsupported compression, or write error aborts
    // immediately without touching the original archive.
    for i in 0..archive.len() {
        let mut item = match archive.by_index(i) {
            Ok(it) => it,
            Err(e) => {
                drop(writer);
                let _ = fs::remove_file(&tmp_clean);
                return SanitizeOutcome {
                    success: false,
                    original_path: orig_str,
                    output_path: None,
                    ledger_entry_id: None,
                    summary_fr: format!(
                        "Assainissement ZIP annulé (entrée #{i} illisible, chiffrée ou non supportée — archive d'origine intacte) : {e}"
                    ),
                    details_fr: details,
                    recommends_clean_replacement: false,
                };
            }
        };
        let name = item.name().to_string();
        if item.is_dir() {
            if let Err(e) = writer.add_directory(&name, opts) {
                drop(item);
                drop(writer);
                let _ = fs::remove_file(&tmp_clean);
                return SanitizeOutcome {
                    success: false,
                    original_path: orig_str,
                    output_path: None,
                    ledger_entry_id: None,
                    summary_fr: format!(
                        "Assainissement ZIP annulé (erreur création dossier « {name} » — archive d'origine intacte) : {e}"
                    ),
                    details_fr: details,
                    recommends_clean_replacement: false,
                };
            }
            continue;
        }

        let mut buf = Vec::new();
        if let Err(e) = item.read_to_end(&mut buf) {
            drop(item);
            drop(writer);
            let _ = fs::remove_file(&tmp_clean);
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!(
                    "Assainissement ZIP annulé (erreur de lecture/CRC sur « {name} » — archive d'origine intacte) : {e}"
                ),
                details_fr: details,
                recommends_clean_replacement: false,
            };
        }
        drop(item);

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
        } else {
            if let Err(e) = writer
                .start_file(&name, opts)
                .and_then(|_| writer.write_all(&buf).map_err(zip::result::ZipError::Io))
            {
                drop(writer);
                let _ = fs::remove_file(&tmp_clean);
                return SanitizeOutcome {
                    success: false,
                    original_path: orig_str,
                    output_path: None,
                    ledger_entry_id: None,
                    summary_fr: format!(
                        "Assainissement ZIP annulé (erreur d'écriture sur « {name} » — archive d'origine intacte) : {e}"
                    ),
                    details_fr: details,
                    recommends_clean_replacement: false,
                };
            }
            kept_count += 1;
        }
    }

    let finished_file = match writer.finish() {
        Ok(f) => f,
        Err(e) => {
            let _ = fs::remove_file(&tmp_clean);
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!(
                    "Erreur finalisation archive propre (archive d'origine intacte) : {e}"
                ),
                details_fr: details,
                recommends_clean_replacement: false,
            };
        }
    };
    if let Err(e) = finished_file.sync_all() {
        drop(finished_file);
        let _ = fs::remove_file(&tmp_clean);
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: None,
            summary_fr: format!(
                "Erreur synchronisation archive propre (archive d'origine intacte) : {e}"
            ),
            details_fr: details,
            recommends_clean_replacement: false,
        };
    }
    drop(finished_file);

    // Re-open and verify the rebuilt archive before modifying vault or original.
    let verified_ok = File::open(&tmp_clean)
        .ok()
        .and_then(|f| zip::ZipArchive::new(f).ok())
        .map(|mut check_arch| {
            let mut count = 0usize;
            for idx in 0..check_arch.len() {
                match check_arch.by_index(idx) {
                    Ok(it) => {
                        if !it.is_dir() {
                            count += 1;
                        }
                    }
                    Err(_) => return false,
                }
            }
            count == kept_count
        })
        .unwrap_or(false);
    if !verified_ok {
        let _ = fs::remove_file(&tmp_clean);
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: None,
            summary_fr:
                "Vérification de l'archive reconstruite échouée (archive d'origine intacte)."
                    .to_string(),
            details_fr: details,
            recommends_clean_replacement: false,
        };
    }

    if removed_names.is_empty() {
        let _ = fs::remove_file(&tmp_clean);
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: None,
            summary_fr:
                "Aucune entrée malveillante reconnue à retirer — archive d'origine conservée intacte."
                    .to_string(),
            details_fr: details,
            recommends_clean_replacement: false,
        };
    }

    // Back up untouched original .zip into vault + persist ledger BEFORE swapping!
    let entry = match vault.quarantine_from_report(
        report,
        false,
        LedgerActionState::BackedUpOriginalStillPresent,
        "Archive .zip assainie chirurgicalement (éléments malveillants retirés, fichiers sains conservés).".to_string(),
    ) {
        Ok(e) => e,
        Err(e) => {
            let _ = fs::remove_file(&tmp_clean);
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!(
                    "Échec de sauvegarde préventive en coffre (archive d'origine intacte) : {e}"
                ),
                details_fr: details,
                recommends_clean_replacement: false,
            };
        }
    };

    if let Err(e) = replace_file_atomically(zip_path, &tmp_clean) {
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

    let _ = vault.update_entry_state(&entry.id, LedgerActionState::SanitizedInPlace, None);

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
    let tmp_path = match write_temp_file_synced(path, final_text.as_bytes(), "fortress_script_tmp")
    {
        Ok(p) => p,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!(
                    "Impossible de préparer le fichier assaini (original intact) : {e}"
                ),
                details_fr: details,
                recommends_clean_replacement: false,
            };
        }
    };

    let entry = match vault.quarantine_from_report(
        report,
        false,
        LedgerActionState::BackedUpOriginalStillPresent,
        "Script / fichier Registre assaini ligne par ligne.".to_string(),
    ) {
        Ok(e) => e,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!("Erreur sauvegarde coffre (original intact) : {e}"),
                details_fr: details,
                recommends_clean_replacement: false,
            };
        }
    };

    if let Err(e) = replace_file_atomically(path, &tmp_path) {
        return SanitizeOutcome {
            success: false,
            original_path: orig_str,
            output_path: None,
            ledger_entry_id: Some(entry.id),
            summary_fr: format!("Impossible d'appliquer le fichier assaini : {e}"),
            details_fr: details,
            recommends_clean_replacement: false,
        };
    }

    let _ = vault.update_entry_state(&entry.id, LedgerActionState::SanitizedInPlace, None);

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

    let stripped_len = data.len() - structural_end;
    let tmp_path = match write_temp_file_synced(path, &data[..structural_end], "fortress_pe_tmp") {
        Ok(p) => p,
        Err(e) => {
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!(
                    "Erreur préparation PE tronqué (original intact) : {e}"
                ),
                details_fr: details,
                recommends_clean_replacement: true,
            };
        }
    };

    let entry = match vault.quarantine_from_report(
        report,
        false,
        LedgerActionState::BackedUpOriginalStillPresent,
        format!("Overlay exécutable parasite de {stripped_len} octets retiré de la fin du fichier PE."),
    ) {
        Ok(e) => e,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return SanitizeOutcome {
                success: false,
                original_path: orig_str,
                output_path: None,
                ledger_entry_id: None,
                summary_fr: format!("Erreur sauvegarde coffre (original intact) : {e}"),
                details_fr: details,
                recommends_clean_replacement: true,
            };
        }
    };

    if let Err(e) = replace_file_atomically(path, &tmp_path) {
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

    let _ = vault.update_entry_state(&entry.id, LedgerActionState::SanitizedInPlace, None);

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

fn stage_and_commit_clean_replacement(
    clean_src: &Path,
    dest: &Path,
    target_path: &Path,
    deferred_report: Option<&FileAnalysisReport>,
    existing_entry_id: Option<String>,
    vault: &VaultManager,
    note: &str,
) -> Result<Option<String>, String> {
    let tmp_clean = copy_to_temp_synced(clean_src, dest, "fortress_replace_tmp")?;

    let entry_id_opt = if existing_entry_id.is_some() {
        existing_entry_id
    } else if let Some(rep) = deferred_report {
        match vault.quarantine_from_report(
            rep,
            false,
            LedgerActionState::BackedUpOriginalStillPresent,
            "Mis en coffre avant remplacement par une version saine vérifiée.".to_string(),
        ) {
            Ok(e) => Some(e.id),
            Err(e) => {
                let _ = fs::remove_file(&tmp_clean);
                return Err(format!(
                    "Mise en coffre impossible (fichier d'origine intact) : {e}"
                ));
            }
        }
    } else {
        None
    };

    replace_file_atomically(dest, &tmp_clean)?;

    if dest != target_path && target_path.is_file() && deferred_report.is_some() {
        let _ = clear_hidden_system_readonly_attributes(target_path);
        let _ = fs::remove_file(target_path);
    }

    if let Some(ref eid) = entry_id_opt {
        let _ = vault.mark_entry_replaced(eid, dest, note);
    }
    Ok(entry_id_opt)
}

/// Finds a cryptographically verified clean replacement binary/installer and replaces the corrupted file!
/// Original file is NEVER removed before a clean donor is verified, staged, backed up, and ledgered.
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
    let (target_path, software_info, infected_sha256, entry_id_opt, deferred_report) =
        if let Some(entry) = existing_entry {
            (
                PathBuf::from(&entry.original_path),
                entry.software_info.clone(),
                Some(entry.sha256.clone()),
                Some(entry.id.clone()),
                None,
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
            (p, sw, sha, None, Some(rep))
        };

    let target_parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let _ = fs::create_dir_all(&target_parent);

    // Strategy 1: Custom clean file explicitly supplied (validated BEFORE touching original!)
    if let Some(donor) = custom_donor_source {
        if !donor.is_file() {
            return ReplaceOutcome {
                success: false,
                target_path: target_path.display().to_string(),
                new_clean_path: None,
                source_used_fr: donor.display().to_string(),
                clean_sha256: None,
                signature_status: None,
                ledger_entry_id: entry_id_opt,
                summary_fr: format!(
                    "Fichier de remplacement introuvable (original intact) : {}",
                    donor.display()
                ),
            };
        }
        let check = analyze_file(
            donor,
            ScanOptions {
                use_defender_cli: false,
                compute_hashes_for_all: true,
                inspect_zip_contents: true,
            },
        );
        if check.verdict != ThreatVerdict::Clean {
            return ReplaceOutcome {
                success: false,
                target_path: target_path.display().to_string(),
                new_clean_path: None,
                source_used_fr: donor.display().to_string(),
                clean_sha256: check.sha256,
                signature_status: Some(check.signature),
                ledger_entry_id: entry_id_opt,
                summary_fr: format!(
                    "Refus de sécurité : le fichier de remplacement proposé n'est pas sain ({}) — original conservé intact !",
                    check.verdict.label_fr()
                ),
            };
        }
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
        let note = format!(
            "Remplacé par le fichier sain fourni ({})",
            donor.display()
        );
        return match stage_and_commit_clean_replacement(
            donor,
            &dest,
            &target_path,
            deferred_report.as_ref(),
            entry_id_opt,
            vault,
            &note,
        ) {
            Ok(eid) => ReplaceOutcome {
                success: true,
                target_path: target_path.display().to_string(),
                new_clean_path: Some(dest.display().to_string()),
                source_used_fr: format!("Fichier sain vérifié ({})", donor.display()),
                clean_sha256: check.sha256,
                signature_status: Some(check.signature),
                ledger_entry_id: eid,
                summary_fr: "Remplacement réussi par le fichier sain vérifié.".to_string(),
            },
            Err(e) => ReplaceOutcome {
                success: false,
                target_path: target_path.display().to_string(),
                new_clean_path: None,
                source_used_fr: donor.display().to_string(),
                clean_sha256: check.sha256,
                signature_status: Some(check.signature),
                ledger_entry_id: None,
                summary_fr: e,
            },
        };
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

            let note = format!(
                "Remplacé automatiquement par le binaire local signé Authenticode trouvé dans {}",
                clean_local.display()
            );
            return match stage_and_commit_clean_replacement(
                &clean_local,
                &dest,
                &target_path,
                deferred_report.as_ref(),
                entry_id_opt,
                vault,
                &note,
            ) {
                Ok(eid) => {
                    let sha = compute_file_sha256(&dest);
                    let sig = verify_authenticode(&dest);
                    ReplaceOutcome {
                        success: true,
                        target_path: target_path.display().to_string(),
                        new_clean_path: Some(dest.display().to_string()),
                        source_used_fr: format!(
                            "Copie locale saine signée Authenticode ({})",
                            clean_local.display()
                        ),
                        clean_sha256: sha,
                        signature_status: Some(sig),
                        ledger_entry_id: eid,
                        summary_fr: format!(
                            "Fichier corrompu remplacé avec succès par une copie locale saine et signée numériquement ({}) !",
                            dest.display()
                        ),
                    }
                }
                Err(e) => ReplaceOutcome {
                    success: false,
                    target_path: target_path.display().to_string(),
                    new_clean_path: None,
                    source_used_fr: clean_local.display().to_string(),
                    clean_sha256: None,
                    signature_status: None,
                    ledger_entry_id: None,
                    summary_fr: e,
                },
            };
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

                let note = format!(
                    "Téléchargé officiellement et vérifié via Microsoft WinGet ({winget_id}) -> {}",
                    dest.display()
                );
                let commit_res = stage_and_commit_clean_replacement(
                    &installer_path,
                    &dest,
                    &target_path,
                    deferred_report.as_ref(),
                    entry_id_opt,
                    vault,
                    &note,
                );
                let _ = fs::remove_dir_all(&dl_folder);
                return match commit_res {
                    Ok(eid) => ReplaceOutcome {
                        success: true,
                        target_path: target_path.display().to_string(),
                        new_clean_path: Some(dest.display().to_string()),
                        source_used_fr: format!("Dépôt officiel Microsoft WinGet ({winget_id})"),
                        clean_sha256: sha,
                        signature_status: Some(sig),
                        ledger_entry_id: eid,
                        summary_fr: format!(
                            "Installateur officiel sain téléchargé et vérifié via WinGet ({winget_id}) déposé dans {} !",
                            dest.display()
                        ),
                    },
                    Err(e) => ReplaceOutcome {
                        success: false,
                        target_path: target_path.display().to_string(),
                        new_clean_path: None,
                        source_used_fr: format!("Dépôt officiel Microsoft WinGet ({winget_id})"),
                        clean_sha256: sha,
                        signature_status: Some(sig),
                        ledger_entry_id: None,
                        summary_fr: e,
                    },
                };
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
