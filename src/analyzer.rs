use crate::catalog::identify_software;
use crate::models::{
    DriveScanSummary, FileAnalysisReport, Finding, PeSectionReport, ReplaceabilityTier, Severity,
    SignatureStatus, ThreatVerdict,
};
use crate::platform::{
    extract_version_info, is_hidden_or_system, list_alternate_data_streams, run_av_diagnostic_scan,
    verify_authenticode,
};
use chrono::Utc;
use goblin::elf::program_header::{PF_W, PF_X, PT_LOAD};
use goblin::elf::Elf;
use goblin::pe::PE;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;
#[cfg(target_os = "windows")]
use std::path::PathBuf;
#[cfg(target_os = "windows")]
use std::process::Command;
use walkdir::WalkDir;

const MAX_IN_MEMORY_ANALYZE_BYTES: u64 = 128 * 1024 * 1024; // 128 MB

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    pub use_defender_cli: bool,
    pub compute_hashes_for_all: bool,
    pub inspect_zip_contents: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            use_defender_cli: true,
            compute_hashes_for_all: false,
            inspect_zip_contents: true,
        }
    }
}

/// Calculates Shannon byte entropy in [0.0, 8.0].
pub fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Streaming SHA-256 hash calculation (handles multi-GB files without RAM spikes).
pub fn compute_file_sha256(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Detects true file format from magic header bytes.
pub fn detect_magic_format(header: &[u8]) -> &'static str {
    if header.len() >= 2 && &header[0..2] == b"MZ" {
        return "PE_EXECUTABLE (MZ)";
    }
    if header.len() >= 4 && header[0..4] == [0x4C, 0x00, 0x00, 0x00] {
        return "WINDOWS_SHORTCUT (LNK)";
    }
    if header.len() >= 4 && &header[0..4] == b"PK\x03\x04" {
        return "ZIP_OR_OFFICE_OPENXML (PK)";
    }
    if header.len() >= 6 && &header[0..6] == b"Rar!\x1A\x07" {
        return "RAR_ARCHIVE";
    }
    if header.len() >= 6 && header[0..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return "7Z_ARCHIVE";
    }
    if header.len() >= 8 && header[0..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        return "OLE2_MSI_OR_LEGACY_OFFICE";
    }
    if header.len() >= 4 && &header[0..4] == b"%PDF" {
        return "PDF_DOCUMENT";
    }
    if header.len() >= 3 && header[0..3] == [0xFF, 0xD8, 0xFF] {
        return "JPEG_IMAGE";
    }
    if header.len() >= 8 && &header[0..8] == b"\x89PNG\r\n\x1A\n" {
        return "PNG_IMAGE";
    }
    if header.len() >= 4 && header[0..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return "MATROSKA_MKV_WEBM";
    }
    if header.len() >= 8 && &header[4..8] == b"ftyp" {
        return "MP4_MOV_MEDIA";
    }
    if header.len() >= 4 && &header[0..4] == b"\x7FELF" {
        return "ELF_LINUX_BINARY";
    }
    if header.len() >= 2
        && (header[0..2] == [0xFF, 0xFE] || header[0..2] == [0xFE, 0xFF])
    {
        return "UTF16_TEXT_OR_REG_SCRIPT";
    }
    "DATA_OR_TEXT"
}

fn is_executable_or_script_ext(ext: &str) -> bool {
    matches!(
        ext,
        "exe"
            | "dll"
            | "sys"
            | "scr"
            | "com"
            | "cpl"
            | "ocx"
            | "msi"
            | "msp"
            | "lnk"
            | "bat"
            | "cmd"
            | "ps1"
            | "psm1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "hta"
            | "reg"
            | "inf"
            | "jar"
            | "py"
            | "sh"
            | "bash"
            | "zsh"
            | "desktop"
            | "appimage"
    )
}

fn check_double_extension(file_name: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let last_ext = parts[parts.len() - 1].to_ascii_lowercase();
    let prev_ext = parts[parts.len() - 2].to_ascii_lowercase();

    let decoy_exts = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif",
        "mp4", "mkv", "avi", "mp3", "wav", "zip", "rar",
    ];
    let dangerous_final_exts = [
        "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "hta", "lnk",
        "msi",
    ];

    if decoy_exts.contains(&prev_ext.as_str()) && dangerous_final_exts.contains(&last_ext.as_str())
    {
        return Some((prev_ext, last_ext));
    }
    None
}

/// Locates Microsoft Defender's command-line scanner `MpCmdRun.exe` if present on Windows.
#[cfg(target_os = "windows")]
pub fn locate_defender_mpcmdrun() -> Option<PathBuf> {
    let platform_root = Path::new(r"C:\ProgramData\Microsoft\Windows Defender\Platform");
    if platform_root.is_dir() {
        let mut versions: Vec<PathBuf> = std::fs::read_dir(platform_root)
            .ok()?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.join("MpCmdRun.exe").is_file())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return Some(latest.join("MpCmdRun.exe"));
        }
    }
    let fallback = PathBuf::from(r"C:\Program Files\Windows Defender\MpCmdRun.exe");
    if fallback.is_file() {
        return Some(fallback);
    }
    None
}

/// Runs a non-destructive diagnostic scan using Microsoft Defender (`-DisableRemediation`) to fetch exact threat names.
#[cfg(target_os = "windows")]
pub fn run_defender_diagnostic_scan(path: &Path) -> Option<String> {
    let mpcmd = locate_defender_mpcmdrun()?;
    let output = Command::new(mpcmd)
        .args([
            "-Scan",
            "-ScanType",
            "3",
            "-File",
            &path.to_string_lossy(),
            "-DisableRemediation",
        ])
        .output()
        .ok()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    // MpCmdRun outputs: "Threat                  : Trojan:Win32/Floxif.E"
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Threat") {
            if let Some((_, name)) = rest.split_once(':') {
                let threat = name.trim();
                if !threat.is_empty() {
                    return Some(threat.to_string());
                }
            }
        }
    }
    if output.status.code() == Some(2) {
        return Some("Menace détectée par le moteur Microsoft Defender".to_string());
    }
    None
}

/// Deep scan of an entire drive or directory, skipping our own `_QUARANTAINE_A_RISQUE` / `fortress_data` vaults.
pub fn scan_directory_or_drive(root: &Path, options: ScanOptions) -> DriveScanSummary {
    let cancel = std::sync::atomic::AtomicBool::new(false);
    scan_directory_with_progress(root, options, &cancel, |_, _, _| {})
}

/// Streaming deep scan reporting live progress (`files_scanned`, `flagged_so_far`, `current_path`)
/// and supporting cooperative cancellation from the native GUI.
pub fn scan_directory_with_progress<F>(
    root: &Path,
    options: ScanOptions,
    cancel_flag: &std::sync::atomic::AtomicBool,
    mut on_progress: F,
) -> DriveScanSummary
where
    F: FnMut(usize, usize, &str),
{
    let started_at = Utc::now();
    let mut total_files_scanned = 0usize;
    let mut clean_count = 0usize;
    let mut suspicious_count = 0usize;
    let mut riskware_count = 0usize;
    let mut infected_count = 0usize;
    let mut flagged_reports = Vec::new();

    if root.is_file() {
        let p_str = root.display().to_string();
        on_progress(1, 0, &p_str);
        let rep = analyze_file(root, options);
        match rep.verdict {
            ThreatVerdict::Clean => clean_count += 1,
            ThreatVerdict::Suspicious => {
                suspicious_count += 1;
                flagged_reports.push(rep);
            }
            ThreatVerdict::RiskwareOrCrack => {
                riskware_count += 1;
                flagged_reports.push(rep);
            }
            ThreatVerdict::InfectedOrMalicious => {
                infected_count += 1;
                flagged_reports.push(rep);
            }
        }
        return DriveScanSummary {
            target_path: p_str,
            total_files_scanned: 1,
            clean_count,
            suspicious_count,
            riskware_count,
            infected_count,
            started_at,
            finished_at: Utc::now(),
            flagged_reports,
        };
    }

    let walker = WalkDir::new(root).follow_links(false).into_iter();
    for entry in walker.filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        !name.eq_ignore_ascii_case("_QUARANTAINE_A_RISQUE")
            && !name.eq_ignore_ascii_case("fortress_data")
            && !name.eq_ignore_ascii_case("$RECYCLE.BIN")
            && !name.eq_ignore_ascii_case("System Volume Information")
    }) {
        if cancel_flag.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }

        total_files_scanned += 1;
        let path_disp = entry.path().display().to_string();
        on_progress(total_files_scanned, flagged_reports.len(), &path_disp);

        let report = analyze_file(entry.path(), options);
        match report.verdict {
            ThreatVerdict::Clean => clean_count += 1,
            ThreatVerdict::Suspicious => {
                suspicious_count += 1;
                flagged_reports.push(report);
            }
            ThreatVerdict::RiskwareOrCrack => {
                riskware_count += 1;
                flagged_reports.push(report);
            }
            ThreatVerdict::InfectedOrMalicious => {
                infected_count += 1;
                flagged_reports.push(report);
            }
        }
    }

    flagged_reports.sort_by(|a, b| b.risk_score.cmp(&a.risk_score));

    DriveScanSummary {
        target_path: root.display().to_string(),
        total_files_scanned,
        clean_count,
        suspicious_count,
        riskware_count,
        infected_count,
        started_at,
        finished_at: Utc::now(),
        flagged_reports,
    }
}

/// Performs the 7-Stage Deep Forensic Inspection on a single file.
pub fn analyze_file(path: &Path, options: ScanOptions) -> FileAnalysisReport {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("inconnu")
        .to_string();
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let size_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let hidden_or_sys = is_hidden_or_system(path);

    let mut findings: Vec<Finding> = Vec::new();
    let mut risk_score: u32 = 0;

    // Read first 64 KB for magic byte detection & quick inspection
    let mut header_buf = vec![0u8; (size_bytes.min(65536)) as usize];
    if let Ok(mut f) = File::open(path) {
        let _ = f.read(&mut header_buf);
    }
    let detected_magic = detect_magic_format(&header_buf).to_string();
    let is_pe_magic = detected_magic.starts_with("PE_EXECUTABLE");
    let is_elf_magic = detected_magic == "ELF_LINUX_BINARY";
    let is_lnk_magic = detected_magic.starts_with("WINDOWS_SHORTCUT") || extension == "lnk";
    let is_zip_magic = detected_magic.starts_with("ZIP_OR_OFFICE") && extension == "zip";

    // Stage 1: Masquerading, Double Extensions & NTFS Alternate Data Streams
    if let Some((decoy, real_ext)) = check_double_extension(&file_name) {
        risk_score += 85;
        findings.push(Finding {
            rule_id: "DOUBLE_EXTENSION_TRAP".to_string(),
            severity: Severity::Critical,
            title: "Piège à double extension détecté".to_string(),
            details: format!(
                "Le fichier « {file_name} » se fait passer pour un fichier .{decoy} mais s'exécute en réalité comme .{real_ext}."
            ),
        });
    }

    let legitimate_pe_exts = [
        "exe", "dll", "sys", "scr", "cpl", "ocx", "efi", "mui", "acm", "ax", "drv", "winmd",
        "pyd", "node", "tmp", "deploy",
    ];
    if is_pe_magic && !legitimate_pe_exts.contains(&extension.as_str()) {
        risk_score += 85;
        findings.push(Finding {
            rule_id: "PE_MASQUERADE_EXTENSION".to_string(),
            severity: Severity::Critical,
            title: "Exécutable Windows dissimulé sous une fausse extension".to_string(),
            details: format!(
                "Le fichier possède l'en-tête binaire exécutable Windows (MZ/PE) alors que son extension est « .{extension} »."
            ),
        });
    }

    if hidden_or_sys && (is_pe_magic || is_executable_or_script_ext(&extension)) {
        risk_score += 40;
        findings.push(Finding {
            rule_id: "HIDDEN_SYSTEM_EXECUTABLE".to_string(),
            severity: Severity::High,
            title: "Exécutable ou script masqué (attributs Caché/Système)".to_string(),
            details: "Les vers de supports amovibles activent les attributs Hidden+System sur leurs charges utiles pour échapper à l'utilisateur.".to_string(),
        });
    }

    // NTFS Alternate Data Streams check
    let mut has_suspicious_ads = false;
    for (stream_name, stream_len) in list_alternate_data_streams(path) {
        let lower_s = stream_name.to_ascii_lowercase();
        if !lower_s.starts_with(":zone.identifier")
            && !lower_s.starts_with(":encryptable")
            && !lower_s.starts_with(":$favicon")
            && stream_len > 0
        {
            has_suspicious_ads = true;
            risk_score += 75;
            findings.push(Finding {
                rule_id: "NTFS_HIDDEN_ADS_STREAM".to_string(),
                severity: Severity::Critical,
                title: "Flux de données alternatif NTFS caché (ADS)".to_string(),
                details: format!(
                    "Un flux caché « {stream_name} » ({stream_len} octets) est attaché à ce fichier."
                ),
            });
        }
    }

    // Autorun.inf check
    if file_name.eq_ignore_ascii_case("autorun.inf") {
        let text = String::from_utf8_lossy(&header_buf).to_ascii_lowercase();
        if text.contains("open=") || text.contains("shellexecute=") || text.contains("command=") {
            risk_score += 75;
            findings.push(Finding {
                rule_id: "AUTORUN_INF_EXEC".to_string(),
                severity: Severity::High,
                title: "Déclencheur d'exécution automatique autorun.inf".to_string(),
                details: "Ce fichier autorun.inf tente de lancer un programme à l'insertion du support.".to_string(),
            });
        }
    }

    // Stage 2 & 3: PE Structural Forensics, Floxif Heuristics, VersionInfo & Authenticode
    let pe_version = if is_pe_magic {
        extract_version_info(path)
    } else {
        None
    };

    let signature = if is_pe_magic || matches!(extension.as_str(), "msi" | "cab" | "ps1") {
        verify_authenticode(path)
    } else {
        SignatureStatus::NotApplicable
    };

    if signature == SignatureStatus::BrokenDigest {
        risk_score += 95;
        findings.push(Finding {
            rule_id: "AUTHENTICODE_BROKEN_DIGEST".to_string(),
            severity: Severity::Critical,
            title: "Signature numérique Authenticode BRISÉE (Infection ou corruption)".to_string(),
            details: "Cet exécutable possédait une signature cryptographique officielle, mais son code binaire a été altéré après compilation (signature typique d'un ver infecteur de fichiers comme Trojan:Win32/Floxif !).".to_string(),
        });
    }

    let mut pe_sections = Vec::new();
    let mut has_unauthenticated_overlay = false;
    let mut overlay_bytes = 0u64;
    let mut overall_entropy = calculate_entropy(&header_buf);

    if is_pe_magic {
        analyze_pe_binary(
            path,
            size_bytes,
            &file_name,
            &signature,
            pe_version.as_ref(),
            &mut pe_sections,
            &mut has_unauthenticated_overlay,
            &mut overlay_bytes,
            &mut overall_entropy,
            &mut risk_score,
            &mut findings,
        );
    }

    if is_elf_magic {
        analyze_elf_binary(
            path,
            size_bytes,
            &file_name,
            &extension,
            &mut overall_entropy,
            &mut risk_score,
            &mut findings,
        );
    }

    // Stage 4A: Windows .LNK Shortcut Worm Inspection
    let mut is_malicious_lnk = false;
    if is_lnk_magic && size_bytes <= 2 * 1024 * 1024 {
        if let Ok(raw_lnk) = std::fs::read(path) {
            if inspect_lnk_shortcut(path, &raw_lnk, &mut risk_score, &mut findings) {
                is_malicious_lnk = true;
            }
        }
    }

    // Stage 4B: Script, Shell (.sh/.desktop) & .REG Static Analysis
    let is_script_or_reg = matches!(
        extension.as_str(),
        "bat"
            | "cmd"
            | "ps1"
            | "psm1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "hta"
            | "reg"
            | "sh"
            | "bash"
            | "zsh"
            | "desktop"
    );
    let mut has_sanitizable_script_lines = false;
    if is_script_or_reg && size_bytes <= 16 * 1024 * 1024 {
        if let Ok(raw_script) = std::fs::read(path) {
            has_sanitizable_script_lines =
                inspect_script_or_reg(&extension, &raw_script, &mut risk_score, &mut findings);
        }
    }

    // Stage 5: In-Memory .ZIP Deep Inspection (without extracting to disk!)
    let mut has_sanitizable_zip_threats = false;
    if options.inspect_zip_contents && is_zip_magic && size_bytes <= MAX_IN_MEMORY_ANALYZE_BYTES {
        has_sanitizable_zip_threats =
            inspect_zip_in_memory(path, &mut risk_score, &mut findings);
    }

    // Source / Warez / Repack reputation check
    let software_info = identify_software(path, &extension, pe_version.as_ref());
    if software_info.replaceability == ReplaceabilityTier::RiskyCrackOrHacktool {
        risk_score += 55;
        findings.push(Finding {
            rule_id: "RISKY_CRACK_OR_REPACK_SOURCE".to_string(),
            severity: Severity::High,
            title: "Outil de crack, désactivateur de sécurité ou repack tiers à haut risque"
                .to_string(),
            details: software_info.purpose_fr.clone(),
        });
    } else if software_info.purpose_fr.contains("repack/crack tiers") {
        risk_score += 50;
        findings.push(Finding {
            rule_id: "UNTRUSTED_REPACK_ARCHIVE".to_string(),
            severity: Severity::High,
            title: "Archive provenant d'un site de repack connu pour injecter des malwares"
                .to_string(),
            details: format!(
                "« {} » provient d'une source non officielle risquée (ex: GetIntoPC / crack repacké).",
                file_name
            ),
        });
    }

    // Stage 6: SHA-256 & Optional Windows Defender Engine Verification
    let should_hash = options.compute_hashes_for_all
        || is_pe_magic
        || is_executable_or_script_ext(&extension)
        || risk_score > 0
        || (size_bytes <= 32 * 1024 * 1024 && is_zip_magic);

    let sha256 = if should_hash {
        compute_file_sha256(path)
    } else {
        None
    };

    let mut defender_threat_name = None;
    if options.use_defender_cli
        && (risk_score >= 25
            || (is_pe_magic && signature != SignatureStatus::ValidSigned)
            || is_script_or_reg
            || is_malicious_lnk)
    {
        if let Some(threat) = run_av_diagnostic_scan(path) {
            let t_lower = threat.to_ascii_lowercase();
            let is_hacktool = t_lower.starts_with("hacktool:")
                || t_lower.starts_with("pua:")
                || t_lower.starts_with("virtool:")
                || t_lower.contains("autokms");

            let engine_name = if cfg!(target_os = "linux") {
                "ClamAV"
            } else {
                "Microsoft Defender"
            };

            if is_hacktool {
                risk_score += 60;
                findings.push(Finding {
                    rule_id: "DEFENDER_HACKTOOL_DETECTION".to_string(),
                    severity: Severity::High,
                    title: format!("Détection {engine_name} (Outil/Crack) : {threat}"),
                    details: format!("Identifié comme outil d'activation/crack (HackTool/PUA) par le moteur {engine_name}."),
                });
            } else {
                risk_score += 100;
                findings.push(Finding {
                    rule_id: "DEFENDER_MALWARE_DETECTION".to_string(),
                    severity: Severity::Critical,
                    title: format!("MALWARE CONFIRMÉ par {engine_name} : {threat}"),
                    details: format!(
                        "Le moteur antivirus confirme une infection réelle ({threat}) — ce n'est PAS un faux positif."
                    ),
                });
            }
            defender_threat_name = Some(threat);
        }
    }

    // Determine final verdict accurately (distinguishing real infections vs cracks vs suspicious vs clean!)
    let has_critical_infection = findings.iter().any(|f| {
        matches!(
            f.rule_id.as_str(),
            "AUTHENTICODE_BROKEN_DIGEST"
                | "DEFENDER_MALWARE_DETECTION"
                | "PE_FLOXIF_APPINIT_INDICATOR"
                | "USB_LNK_SHORTCUT_WORM"
                | "DOUBLE_EXTENSION_TRAP"
                | "PE_MASQUERADE_EXTENSION"
                | "ELF_MASQUERADE_EXTENSION"
                | "NTFS_HIDDEN_ADS_STREAM"
        )
    });

    let verdict = if has_critical_infection || risk_score >= 85 {
        if defender_threat_name
            .as_deref()
            .map(|t| {
                let tl = t.to_ascii_lowercase();
                tl.starts_with("hacktool:") || tl.starts_with("pua:")
            })
            .unwrap_or(false)
            && !has_critical_infection
        {
            ThreatVerdict::RiskwareOrCrack
        } else {
            ThreatVerdict::InfectedOrMalicious
        }
    } else if software_info.replaceability == ReplaceabilityTier::RiskyCrackOrHacktool
        || findings.iter().any(|f| {
            matches!(
                f.rule_id.as_str(),
                "RISKY_CRACK_OR_REPACK_SOURCE"
                    | "UNTRUSTED_REPACK_ARCHIVE"
                    | "DEFENDER_HACKTOOL_DETECTION"
            )
        })
    {
        ThreatVerdict::RiskwareOrCrack
    } else if risk_score >= 30 {
        ThreatVerdict::Suspicious
    } else {
        ThreatVerdict::Clean
    };

    // Determine surgical sanitization & clean replacement capabilities
    let (can_sanitize_surgically, sanitize_strategy_fr) = if has_sanitizable_zip_threats {
        (
            true,
            Some("Reconstruction chirurgicale de l'archive .zip en supprimant uniquement les fichiers malveillants internes.".to_string()),
        )
    } else if is_malicious_lnk {
        (
            true,
            Some("Suppression du raccourci piégé (.lnk) et restauration de la visibilité du vrai dossier caché.".to_string()),
        )
    } else if has_sanitizable_script_lines {
        (
            true,
            Some("Neutralisation chirurgicale des lignes d'injection/persistance dangereuses dans le script ou fichier .reg.".to_string()),
        )
    } else if has_suspicious_ads {
        (
            true,
            Some("Suppression des flux de données cachés NTFS (Alternate Data Streams) sans altérer le fichier principal.".to_string()),
        )
    } else if is_pe_magic && has_unauthenticated_overlay && signature != SignatureStatus::ValidSigned
    {
        (
            true,
            Some(format!(
                "Troncature chirurgicale de la charge parasite ajoutée en fin d'exécutable ({overlay_bytes} octets d'overlay)."
            )),
        )
    } else {
        (false, None)
    };

    let can_auto_replace = software_info.winget_id.is_some()
        || !software_info.local_donor_filenames.is_empty();

    FileAnalysisReport {
        path: path.display().to_string(),
        file_name,
        extension,
        detected_magic,
        size_bytes,
        sha256,
        overall_entropy: (overall_entropy * 100.0).round() / 100.0,
        is_hidden_or_system: hidden_or_sys,
        signature,
        pe_version,
        pe_sections,
        has_unauthenticated_overlay,
        overlay_bytes,
        defender_threat_name,
        risk_score,
        verdict,
        findings,
        software_info,
        can_sanitize_surgically,
        sanitize_strategy_fr,
        can_auto_replace,
        scanned_at: Utc::now(),
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_pe_binary(
    path: &Path,
    size_bytes: u64,
    file_name: &str,
    signature: &SignatureStatus,
    pe_version: Option<&crate::models::PeVersionMetadata>,
    pe_sections_out: &mut Vec<PeSectionReport>,
    has_unauth_overlay_out: &mut bool,
    overlay_bytes_out: &mut u64,
    overall_entropy_out: &mut f64,
    risk_score: &mut u32,
    findings: &mut Vec<Finding>,
) {
    // Load up to 128 MB into memory; for >128 MB installers, read the first 8 MB so goblin parses headers/imports
    let read_limit = size_bytes.min(MAX_IN_MEMORY_ANALYZE_BYTES) as usize;
    let full_loaded = size_bytes <= MAX_IN_MEMORY_ANALYZE_BYTES;
    let buf_size = if full_loaded {
        read_limit
    } else {
        size_bytes.min(8 * 1024 * 1024) as usize
    };

    let mut data = vec![0u8; buf_size];
    if let Ok(mut f) = File::open(path) {
        if f.read_exact(&mut data).is_err() {
            return;
        }
    } else {
        return;
    }

    *overall_entropy_out = calculate_entropy(&data);
    let is_valid_signed = *signature == SignatureStatus::ValidSigned;

    // Raw binary indicator scan for Floxif / AppInit_DLLs / Defender tampering
    let ascii_lower = String::from_utf8_lossy(&data).to_ascii_lowercase();
    if (ascii_lower.contains("appinit_dlls") || ascii_lower.contains("loadappinit_dlls"))
        && !is_valid_signed
    {
        *risk_score += 90;
        findings.push(Finding {
            rule_id: "PE_FLOXIF_APPINIT_INDICATOR".to_string(),
            severity: Severity::Critical,
            title: "Indicateur d'injection globale AppInit_DLLs (Signature comportementale Floxif)"
                .to_string(),
            details: "L'exécutable non signé manipule la clé système AppInit_DLLs utilisée par le ver Floxif pour contaminer tous les processus Windows.".to_string(),
        });
    }

    if (ascii_lower.contains("disablerealtimemonitoring")
        || ascii_lower.contains("disableantispyware")
        || ascii_lower.contains("amsiinitfailed"))
        && !is_valid_signed
    {
        *risk_score += 65;
        findings.push(Finding {
            rule_id: "PE_SECURITY_TAMPERING".to_string(),
            severity: Severity::High,
            title: "Tentative de neutralisation d'antivirus / AMSI détectée dans le binaire"
                .to_string(),
            details: "Contient des chaînes de désactivation de Microsoft Defender ou de contournement AMSI.".to_string(),
        });
    }

    // Check OriginalFilename spoofing against critical Windows system DLLs/EXEs
    if let Some(meta) = pe_version {
        if let Some(orig) = &meta.original_filename {
            let orig_l = orig.trim().to_ascii_lowercase();
            let protected_sys_names = [
                "svchost.exe",
                "lsass.exe",
                "csrss.exe",
                "winlogon.exe",
                "services.exe",
                "symsrv.dll",
                "ntdll.dll",
                "kernel32.dll",
            ];
            if protected_sys_names.contains(&orig_l.as_str()) && !is_valid_signed {
                *risk_score += 60;
                findings.push(Finding {
                    rule_id: "PE_SPOOFED_SYSTEM_BINARY".to_string(),
                    severity: Severity::High,
                    title: format!("Usurpation de composant système Windows ({orig}) sans signature valide"),
                    details: format!(
                        "Le fichier « {file_name} » prétend être le composant système « {orig} » mais ne possède aucune signature Microsoft valide."
                    ),
                });
            }
        }
    }

    // Parse PE headers, sections, entry point, imports, and certificates via goblin
    let pe = match PE::parse(&data) {
        Ok(p) => p,
        Err(_) => return,
    };

    let entry_rva = pe.entry as u32;
    let num_sections = pe.sections.len();
    let mut ep_in_standard_code = false;
    let mut ep_in_last_section = false;
    let mut max_section_end: u64 = 0;

    for (idx, sec) in pe.sections.iter().enumerate() {
        let sec_name = String::from_utf8_lossy(&sec.name)
            .trim_end_matches('\0')
            .to_string();
        let chars = sec.characteristics;
        let is_exec = (chars & 0x2000_0000) != 0; // IMAGE_SCN_MEM_EXECUTE
        let is_write = (chars & 0x8000_0000) != 0; // IMAGE_SCN_MEM_WRITE

        let va = sec.virtual_address;
        let vsize = sec.virtual_size.max(sec.size_of_raw_data);
        let contains_ep = entry_rva >= va && entry_rva < va.saturating_add(vsize);

        if contains_ep {
            let nl = sec_name.to_ascii_lowercase();
            if nl == ".text" || nl == "code" || nl == ".code" || nl.starts_with("page") {
                ep_in_standard_code = true;
            }
            if num_sections >= 3 && idx == num_sections - 1 {
                ep_in_last_section = true;
            }
        }

        let raw_start = sec.pointer_to_raw_data as usize;
        let raw_len = sec.size_of_raw_data as usize;
        let raw_end = (sec.pointer_to_raw_data as u64).saturating_add(sec.size_of_raw_data as u64);
        if raw_end > max_section_end {
            max_section_end = raw_end;
        }

        let sec_entropy = if raw_len > 0 && raw_start.saturating_add(raw_len) <= data.len() {
            calculate_entropy(&data[raw_start..raw_start + raw_len])
        } else {
            0.0
        };

        // Heuristic: Write + Execute section on an unsigned/broken binary
        if is_exec && is_write && !is_valid_signed {
            *risk_score += 35;
            findings.push(Finding {
                rule_id: "PE_WX_SECTION".to_string(),
                severity: Severity::High,
                title: format!("Section PE simultanément Exécutable et Modifiable ({sec_name})"),
                details: "Une section mémoire Write+Execute permet l'auto-déchiffrement en mémoire (typique des infecteurs de fichiers et packers).".to_string(),
            });
        }

        // Heuristic: Very high entropy in an executable section on an unsigned/broken binary
        if is_exec && sec_entropy > 7.45 && raw_len > 2048 && !is_valid_signed {
            *risk_score += 25;
            findings.push(Finding {
                rule_id: "PE_PACKED_OR_ENCRYPTED_CODE".to_string(),
                severity: Severity::Medium,
                title: format!(
                    "Code exécutable chiffré ou obfusqué dans « {sec_name} » (Entropie {:.2}/8.0)",
                    sec_entropy
                ),
                details: "Une entropie > 7.45 dans une section de code indique une charge compressée ou chiffrée.".to_string(),
            });
        }

        pe_sections_out.push(PeSectionReport {
            name: sec_name,
            virtual_size: sec.virtual_size,
            raw_size: sec.size_of_raw_data,
            entropy: (sec_entropy * 100.0).round() / 100.0,
            is_executable: is_exec,
            is_writable: is_write,
            contains_entry_point: contains_ep,
        });
    }

    // Entry point outside `.text`/`CODE` or hijacked into the last section (textbook Floxif/parasitic infector!)
    if entry_rva != 0 && (!ep_in_standard_code || ep_in_last_section) && !is_valid_signed {
        let pts = if ep_in_last_section { 55 } else { 35 };
        *risk_score += pts;
        findings.push(Finding {
            rule_id: "PE_ABNORMAL_ENTRYPOINT".to_string(),
            severity: Severity::High,
            title: "Point d'entrée (EntryPoint) détourné hors de la section .text standard"
                .to_string(),
            details: format!(
                "L'adresse de démarrage (RVA 0x{entry_rva:X}) pointe {} — technique classique des vers infecteurs de fichiers qui greffent leur stub en fin d'exécutable.",
                if ep_in_last_section {
                    "dans la toute dernière section ajoutée au binaire"
                } else {
                    "hors de la section .text/CODE habituelle"
                }
            ),
        });
    }

    // Check unauthenticated PE Overlay (bytes appended after the last section AND outside the Authenticode cert table)
    let mut cert_end: u64 = 0;
    if let Some(opt) = &pe.header.optional_header {
        if let Some(cert_dir) = opt.data_directories.get_certificate_table() {
            if cert_dir.virtual_address > 0 && cert_dir.size > 0 {
                cert_end = (cert_dir.virtual_address as u64).saturating_add(cert_dir.size as u64);
            }
        }
    }
    let expected_end = max_section_end.max(cert_end);
    if expected_end > 0 && size_bytes > expected_end + 1024 {
        let extra = size_bytes - expected_end;
        // Inspect the overlay bytes if we have them in buffer (or read tail from disk)
        let mut overlay_sample = Vec::new();
        if full_loaded && (expected_end as usize) < data.len() {
            let sample_end = data.len().min((expected_end as usize) + 65536);
            overlay_sample.extend_from_slice(&data[expected_end as usize..sample_end]);
        } else if let Ok(mut f) = File::open(path) {
            if f.seek(SeekFrom::Start(expected_end)).is_ok() {
                let mut tmp = vec![0u8; (extra.min(65536)) as usize];
                if let Ok(n) = f.read(&mut tmp) {
                    tmp.truncate(n);
                    overlay_sample = tmp;
                }
            }
        }

        // Ignore legitimate installer archives (NSIS, InnoSetup, SFX ZIP/7z) when signed,
        // but flag embedded raw MZ executables appended stealthily to an unsigned/broken binary!
        let has_embedded_mz = overlay_sample.len() >= 2
            && (&overlay_sample[0..2] == b"MZ"
                || overlay_sample.windows(4).any(|w| w == b"MZ\x90\x00"));
        if has_embedded_mz && !is_valid_signed {
            *has_unauth_overlay_out = true;
            *overlay_bytes_out = extra;
            *risk_score += 55;
            findings.push(Finding {
                rule_id: "PE_EMBEDDED_MZ_OVERLAY".to_string(),
                severity: Severity::High,
                title: format!(
                    "Second exécutable caché (MZ) greffé en fin de fichier ({extra} octets)"
                ),
                details: "Un exécutable caché est concaténé après la fin normale du programme (peut être retiré chirurgicalement par la fonction Assainir).".to_string(),
            });
        }
    }

    // Import Table (IAT) behavioral capabilities check
    if !is_valid_signed {
        let imports: Vec<String> = pe
            .imports
            .iter()
            .map(|imp| imp.name.to_ascii_lowercase())
            .collect();

        let has_alloc = imports
            .iter()
            .any(|n| n.contains("virtualallocex") || n.contains("ntmapviewofsection"));
        let has_write = imports
            .iter()
            .any(|n| n.contains("writeprocessmemory") || n.contains("ntwritevirtualmemory"));
        let has_exec = imports.iter().any(|n| {
            n.contains("createremotethread")
                || n.contains("queueuserapc")
                || n.contains("setthreadcontext")
        });

        if has_alloc && has_write && has_exec {
            *risk_score += 50;
            findings.push(Finding {
                rule_id: "PE_REMOTE_PROCESS_INJECTION_IAT".to_string(),
                severity: Severity::High,
                title: "Capacité d'injection de code dans d'autres processus (API IAT)"
                    .to_string(),
                details: "Importe simultanément VirtualAllocEx, WriteProcessMemory et CreateRemoteThread/QueueUserAPC.".to_string(),
            });
        }
    }
}

/// Parses binary `.lnk` files for malicious script/cmd invocations or hidden-folder USB worm tricks.
fn inspect_lnk_shortcut(
    lnk_path: &Path,
    raw: &[u8],
    risk_score: &mut u32,
    findings: &mut Vec<Finding>,
) -> bool {
    let mut malicious = false;

    // Extract both ASCII and UTF-16LE readable strings from the .LNK binary blob
    let mut combined_text = String::from_utf8_lossy(raw).to_ascii_lowercase();
    let u16_vec: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .filter(|&u| (0x20..=0x7E).contains(&u))
        .collect();
    combined_text.push(' ');
    combined_text.push_str(&String::from_utf16_lossy(&u16_vec).to_ascii_lowercase());

    let dangerous_targets = [
        "cmd.exe",
        "powershell",
        "pwsh",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        ".vbs",
        ".bat",
        ".ps1",
        ".hta",
        ".js",
    ];
    for kw in dangerous_targets {
        if combined_text.contains(kw) {
            malicious = true;
            *risk_score += 90;
            findings.push(Finding {
                rule_id: "USB_LNK_SHORTCUT_WORM".to_string(),
                severity: Severity::Critical,
                title: format!("Raccourci .LNK piégé exécutant « {kw} »"),
                details: "Technique typique des vers USB : le raccourci lance un interpréteur de script ou un malware caché au clic.".to_string(),
            });
            break;
        }
    }

    // Check if a Hidden/System directory with the exact same stem exists next to this .lnk!
    if let (Some(parent), Some(stem)) = (lnk_path.parent(), lnk_path.file_stem()) {
        let sibling_dir = parent.join(stem);
        if sibling_dir.exists() && sibling_dir.is_dir() && is_hidden_or_system(&sibling_dir) {
            malicious = true;
            *risk_score += 90;
            findings.push(Finding {
                rule_id: "USB_LNK_HIDDEN_FOLDER_WORM".to_string(),
                severity: Severity::Critical,
                title: "Ver de raccourci USB détecté (vrai dossier masqué sous le même nom)"
                    .to_string(),
                details: format!(
                    "Votre vrai dossier « {} » a été rendu invisible (Hidden+System) et remplacé par ce faux raccourci .lnk ! Utilisez « Assainir » pour restaurer votre dossier.",
                    sibling_dir.display()
                ),
            });
        }
    }

    malicious
}

/// Static heuristic & deobfuscation inspection for `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`, `.reg`.
/// Returns `true` if surgical line-level sanitization is applicable.
fn inspect_script_or_reg(
    ext: &str,
    raw: &[u8],
    risk_score: &mut u32,
    findings: &mut Vec<Finding>,
) -> bool {
    let decoded = decode_text_smart(raw);
    let lower = decoded.to_ascii_lowercase();
    let mut sanitizable = false;

    let patterns: &[(&str, &str, Severity, u32, &str)] = &[
        (
            "appinit_dlls",
            "SCRIPT_APPINIT_INJECTION",
            Severity::Critical,
            95,
            "Modification de la clé critique AppInit_DLLs (persistance globale type Floxif)",
        ),
        (
            "disablerealtimemonitoring",
            "SCRIPT_DISABLE_DEFENDER",
            Severity::Critical,
            85,
            "Commande désactivant la protection temps-réel Microsoft Defender",
        ),
        (
            "disableantispyware",
            "SCRIPT_DISABLE_ANTISPYWARE",
            Severity::Critical,
            85,
            "Modification du Registre désactivant Windows Defender (DisableAntiSpyware)",
        ),
        (
            "-encodedcommand",
            "PS_ENCODED_COMMAND",
            Severity::High,
            65,
            "Commande PowerShell obfusquée en Base64 (-EncodedCommand)",
        ),
        (
            "frombase64string",
            "PS_BASE64_PAYLOAD",
            Severity::High,
            55,
            "Décodage de charge utile Base64 en mémoire",
        ),
        (
            "invoke-expression",
            "PS_INVOKE_EXPRESSION",
            Severity::High,
            50,
            "Exécution dynamique de code arbitraire (Invoke-Expression / IEX)",
        ),
        (
            "urldownloadtofile",
            "SCRIPT_DOWNLOADER",
            Severity::High,
            65,
            "Téléchargement furtif d'exécutable distant (URLDownloadToFile)",
        ),
        (
            "currentversion\\run",
            "REG_RUN_PERSISTENCE",
            Severity::High,
            55,
            "Ajout d'exécution automatique au démarrage de Windows (CurrentVersion\\Run)",
        ),
        (
            "image file execution options",
            "REG_IFEO_HIJACK",
            Severity::Critical,
            85,
            "Détournement d'exécutable via Image File Execution Options (Debugger hijack)",
        ),
        (
            "vssadmin delete shadows",
            "RANSOMWARE_SHADOW_DELETE",
            Severity::Critical,
            95,
            "Suppression des clichés instantanés de restauration Windows (comportement Ransomware)",
        ),
        (
            "ld_preload=",
            "LINUX_LD_PRELOAD_HIJACK",
            Severity::Critical,
            90,
            "Injection de bibliothèque dynamique Linux via LD_PRELOAD",
        ),
        (
            "/etc/ld.so.preload",
            "LINUX_LD_SO_PRELOAD",
            Severity::Critical,
            95,
            "Persistance rootkit Linux via /etc/ld.so.preload",
        ),
        (
            "/dev/shm/",
            "LINUX_DEV_SHM_PAYLOAD",
            Severity::High,
            60,
            "Stockage ou exécution de charge utile furtive dans /dev/shm/",
        ),
        (
            "base64 -d",
            "LINUX_BASE64_DECODE",
            Severity::High,
            55,
            "Décodage de charge utile obfusquée Base64 dans un script shell",
        ),
    ];

    for &(needle, rule_id, sev, pts, title) in patterns {
        if lower.contains(needle) {
            sanitizable = true;
            *risk_score += pts;
            findings.push(Finding {
                rule_id: rule_id.to_string(),
                severity: sev,
                title: title.to_string(),
                details: format!(
                    "Motif dangereux « {needle} » détecté dans le fichier .{ext} (peut être neutralisé par Assainir)."
                ),
            });
        }
    }

    // Linux downloader pipe-to-shell check (`curl ... | sh` / `wget ... | bash`)
    if (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("|sh") || lower.contains("|bash"))
    {
        sanitizable = true;
        *risk_score += 80;
        findings.push(Finding {
            rule_id: "LINUX_CURL_PIPE_SHELL".to_string(),
            severity: Severity::Critical,
            title: "Téléchargement et exécution directe dans un shell (curl/wget | sh)".to_string(),
            details: "Pattern classique de dropper Linux téléchargeant et exécutant du code arbitraire.".to_string(),
        });
    }

    // Linux `.desktop` launcher trap (`Exec=sh -c` / `Exec=bash -c`)
    if ext == "desktop" && (lower.contains("exec=sh -c") || lower.contains("exec=bash -c") || lower.contains("exec=/bin/sh -c")) {
        sanitizable = true;
        *risk_score += 75;
        findings.push(Finding {
            rule_id: "LINUX_DESKTOP_EXEC_TRAP".to_string(),
            severity: Severity::High,
            title: "Raccourci .desktop exécutant un shell caché (Exec=sh/bash -c)".to_string(),
            details: "Un lanceur .desktop peut imiter un dossier ou un PDF pour lancer une commande malveillante au clic.".to_string(),
        });
    }

    // Specific check for software crack .reg files (e.g. FL-Studio Crack.reg)
    if ext == "reg" && (lower.contains("image-line") || lower.contains("reg key") || lower.contains("crack"))
    {
        sanitizable = true;
        *risk_score += 45;
        findings.push(Finding {
            rule_id: "REG_LICENSE_CRACK_INJECTION".to_string(),
            severity: Severity::Medium,
            title: "Fichier .reg d'injection de clé/licence crackée".to_string(),
            details: "Injecte des clés de registre non officielles dans le système.".to_string(),
        });
    }

    sanitizable
}

/// Decodes UTF-8 or UTF-16LE/BE text (crucial because Windows `.reg` exports are UTF-16LE!).
pub fn decode_text_smart(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0..2] == [0xFF, 0xFE] {
        let u16s: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if raw.len() >= 2 && raw[0..2] == [0xFE, 0xFF] {
        let u16s: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(raw).into_owned()
}

/// Inspects inside `.zip` files purely in RAM without writing anything to disk.
/// Returns `true` if the `.zip` contains BOTH clean files and malicious/riskware entries (meaning surgical ZIP rebuild is ideal!).
fn inspect_zip_in_memory(
    zip_path: &Path,
    risk_score: &mut u32,
    findings: &mut Vec<Finding>,
) -> bool {
    let raw = match std::fs::read(zip_path) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let reader = Cursor::new(raw);
    let mut archive = match zip::ZipArchive::new(reader) {
        Ok(a) => a,
        Err(_) => return false,
    };

    let mut clean_entries = 0usize;
    let mut bad_entries: Vec<String> = Vec::new();

    for i in 0..archive.len() {
        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entry.is_dir() {
            continue;
        }
        let inner_name = entry.name().to_string();
        let inner_lower = inner_name.to_ascii_lowercase();

        let mut is_bad = false;
        if check_double_extension(&inner_name).is_some()
            || inner_lower.contains("keygen")
            || inner_lower.contains("crack")
            || inner_lower.contains("patch.exe")
            || inner_lower.contains("defendercontrol")
            || inner_lower.contains("aact")
            || inner_lower.contains("kmspico")
            || inner_lower.contains("symsrv.dll")
        {
            is_bad = true;
        }

        // Read up to 4 MB of inner entry into RAM to inspect PE / script contents!
        if !is_bad && entry.size() <= 4 * 1024 * 1024 {
            let mut inner_buf = Vec::new();
            if entry.read_to_end(&mut inner_buf).is_ok() {
                let magic = detect_magic_format(&inner_buf);
                let inner_ext = Path::new(&inner_name)
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();

                if magic.starts_with("PE_EXECUTABLE")
                    && !matches!(inner_ext.as_str(), "exe" | "dll" | "sys" | "scr" | "ocx")
                {
                    is_bad = true;
                } else if magic.starts_with("PE_EXECUTABLE") {
                    let s = String::from_utf8_lossy(&inner_buf).to_ascii_lowercase();
                    if s.contains("appinit_dlls") || s.contains("disablerealtimemonitoring") {
                        is_bad = true;
                    }
                } else if matches!(inner_ext.as_str(), "bat" | "cmd" | "ps1" | "vbs" | "reg") {
                    let mut tmp_score = 0;
                    let mut tmp_findings = Vec::new();
                    if inspect_script_or_reg(&inner_ext, &inner_buf, &mut tmp_score, &mut tmp_findings)
                        && tmp_score >= 55
                    {
                        is_bad = true;
                    }
                }
            }
        }

        if is_bad {
            bad_entries.push(inner_name);
        } else {
            clean_entries += 1;
        }
    }

    if !bad_entries.is_empty() {
        *risk_score += 65;
        let preview = bad_entries
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        findings.push(Finding {
            rule_id: "ZIP_EMBEDDED_THREATS".to_string(),
            severity: Severity::High,
            title: format!(
                "Archive .ZIP contenant {} élément(s) dangereux ou cracks internes",
                bad_entries.len()
            ),
            details: format!(
                "Éléments détectés en mémoire sans extraction : {preview} ({clean_entries} fichier(s) sain(s) présent(s) à côté)."
            ),
        });
        // If there is at least 1 clean file inside alongside bad entries, surgical ZIP rebuild saves the clean files!
        return clean_entries > 0;
    }

    false
}

/// Deep static analysis of Linux ELF executables and shared objects (`\x7FELF`).
fn analyze_elf_binary(
    path: &Path,
    size_bytes: u64,
    file_name: &str,
    extension: &str,
    overall_entropy_out: &mut f64,
    risk_score: &mut u32,
    findings: &mut Vec<Finding>,
) {
    let decoy_exts = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif",
        "mp4", "mkv", "avi", "mp3", "wav", "zip", "rar",
    ];
    if decoy_exts.contains(&extension) {
        *risk_score += 90;
        findings.push(Finding {
            rule_id: "ELF_MASQUERADE_EXTENSION".to_string(),
            severity: Severity::Critical,
            title: "Exécutable Linux ELF dissimulé sous une fausse extension".to_string(),
            details: format!(
                "Le fichier « {file_name} » possède un en-tête binaire exécutable Linux (\\x7FELF) alors que son extension est « .{extension} »."
            ),
        });
    }

    let read_limit = size_bytes.min(MAX_IN_MEMORY_ANALYZE_BYTES) as usize;
    let buf_size = if size_bytes <= MAX_IN_MEMORY_ANALYZE_BYTES {
        read_limit
    } else {
        size_bytes.min(8 * 1024 * 1024) as usize
    };
    let mut data = vec![0u8; buf_size];
    if let Ok(mut f) = File::open(path) {
        if f.read_exact(&mut data).is_err() {
            return;
        }
    } else {
        return;
    }

    *overall_entropy_out = calculate_entropy(&data);

    let ascii_lower = String::from_utf8_lossy(&data).to_ascii_lowercase();
    let linux_indicators = [
        "ld_preload",
        "/etc/ld.so.preload",
        "memfd_create",
        "/dev/shm/",
        "authorized_keys",
        "/etc/cron",
    ];
    let mut matched = Vec::new();
    for kw in linux_indicators {
        if ascii_lower.contains(kw) {
            matched.push(kw);
        }
    }
    if matched.len() >= 2 {
        *risk_score += 75;
        findings.push(Finding {
            rule_id: "ELF_SUSPICIOUS_INDICATORS".to_string(),
            severity: Severity::High,
            title: format!("Indicateurs comportementaux suspects dans le binaire ELF ({})", matched.join(", ")),
            details: "Le binaire combine plusieurs motifs typiques de persistance, injection ou exécution en mémoire sous Linux.".to_string(),
        });
    }

    if let Ok(elf) = Elf::parse(&data) {
        for ph in &elf.program_headers {
            if ph.p_type == PT_LOAD && (ph.p_flags & PF_W) != 0 && (ph.p_flags & PF_X) != 0 {
                *risk_score += 45;
                findings.push(Finding {
                    rule_id: "ELF_WX_SEGMENT".to_string(),
                    severity: Severity::High,
                    title: "Segment ELF PT_LOAD simultanément Writable et Exécutable (W+X)".to_string(),
                    details: "Permet l'auto-modification ou le déchiffrement de code en mémoire (caractéristique de packers ou malwares ELF).".to_string(),
                });
                break;
            }
        }
    }
}
