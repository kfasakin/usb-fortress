use crate::analyzer::{analyze_file, ScanOptions};
use crate::catalog::identify_software;
use crate::isolation::check_process_violates_isolation;
use crate::models::{LedgerActionState, ReplaceabilityTier, SignatureStatus, ThreatVerdict};
use crate::report::export_reports;
use crate::sanitizer::{replace_with_clean_file, sanitize_file, VaultManager};
use crate::win_ffi::{
    enumerate_drives, extract_version_info, is_hidden_or_system, to_wide_null, verify_authenticode,
};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zip::write::SimpleFileOptions;

#[link(name = "kernel32")]
extern "system" {
    fn SetFileAttributesW(lp_file_name: *const u16, dw_file_attributes: u32) -> i32;
}

fn make_temp_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("usb_fortress_test_{}_{}", name, Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn test_isolation_blocks_binaries_vendor_tools_and_scripts() {
    let isolated = vec!['E'];

    // 1. Blocks built-in Samsung Portable SSD executable on isolated drive E:\
    let res_samsung = check_process_violates_isolation(
        "samsungportablessd_setup_win_1.0.exe",
        r"E:\SamsungPortableSSD_Setup_Win_1.0\SamsungPortableSSD_Setup_Win_1.0.exe",
        r#""E:\SamsungPortableSSD_Setup_Win_1.0\SamsungPortableSSD_Setup_Win_1.0.exe""#,
        &isolated,
    );
    assert!(res_samsung.is_some());
    assert_eq!(res_samsung.unwrap().0, 'E');

    // 2. Blocks PowerShell / CMD / WScript / Regedit / Rundll32 targeting E:\
    assert!(check_process_violates_isolation(
        "powershell.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r#"powershell.exe -ExecutionPolicy Bypass -File "E:\scripts\payload.ps1""#,
        &isolated,
    )
    .is_some());

    assert!(check_process_violates_isolation(
        "cmd.exe",
        r"C:\Windows\System32\cmd.exe",
        r#"cmd.exe /c E:\autorun.bat"#,
        &isolated,
    )
    .is_some());

    assert!(check_process_violates_isolation(
        "wscript.exe",
        r"C:\Windows\System32\wscript.exe",
        r#"wscript.exe "E:\Photos.vbs""#,
        &isolated,
    )
    .is_some());

    assert!(check_process_violates_isolation(
        "rundll32.exe",
        r"C:\Windows\System32\rundll32.exe",
        r#"rundll32.exe E:\symsrv.dll,DllMain"#,
        &isolated,
    )
    .is_some());

    // 3. Allows normal internal C:\ processes
    assert!(check_process_violates_isolation(
        "powershell.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r#"powershell.exe -Command "Get-Date""#,
        &isolated,
    )
    .is_none());
}

#[test]
fn test_drive_enumeration_and_system_safety() {
    let drives = enumerate_drives(&[]);
    assert!(!drives.is_empty(), "Au moins le lecteur C: doit être détecté");
    if let Some(c_drive) = drives.iter().find(|d| d.letter == 'C') {
        assert!(
            !c_drive.is_external_candidate,
            "Le disque système C: ne doit jamais être considéré comme support USB externe"
        );
    }
}

#[test]
fn test_authenticode_and_floxif_tampered_binary_detection_plus_clean_replacement() {
    // Pick an embedded-Authenticode signed Microsoft binary on the system
    let candidates = [
        r"C:\Program Files\Windows Defender\MpCmdRun.exe",
        r"C:\Windows\explorer.exe",
        r"C:\Windows\System32\consent.exe",
        r"C:\Windows\System32\msiexec.exe",
    ];
    let signed_bin = candidates
        .iter()
        .map(Path::new)
        .find(|p| p.is_file() && verify_authenticode(p) == SignatureStatus::ValidSigned)
        .expect("Au moins un binaire Microsoft signé Authenticode doit exister sur Windows");

    // 1. Genuine Windows binary must have ValidSigned Authenticode & Microsoft VersionInfo
    assert_eq!(verify_authenticode(signed_bin), SignatureStatus::ValidSigned);
    let ver = extract_version_info(signed_bin);
    assert!(ver.is_some(), "VersionInfo doit être extrait du binaire système");

    // 2. Simulate a file infector (like Floxif) modifying 2 bytes inside an embedded-signed executable
    let dir = make_temp_test_dir("pe_tamper");
    let vault = VaultManager::new(dir.join("fortress_data")).expect("vault init");
    let infected_copy = dir.join("AsusFanControlService.exe");

    let mut bytes = fs::read(signed_bin).expect("read signed binary");
    // Flip 2 bytes inside the first code section (offset 0x600) so the embedded Authenticode digest breaks!
    let target_offset = 0x600.min(bytes.len() / 3);
    bytes[target_offset] ^= 0xFF;
    bytes[target_offset + 1] ^= 0xAA;
    fs::write(&infected_copy, &bytes).expect("write tampered exe");

    // 3. Verify WinVerifyTrust immediately catches TRUST_E_BAD_DIGEST (BrokenDigest)!
    assert_eq!(
        verify_authenticode(&infected_copy),
        SignatureStatus::BrokenDigest
    );

    let report = analyze_file(
        &infected_copy,
        ScanOptions {
            use_defender_cli: false,
            compute_hashes_for_all: true,
            inspect_zip_contents: false,
        },
    );
    assert_eq!(report.verdict, ThreatVerdict::InfectedOrMalicious);
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "AUTHENTICODE_BROKEN_DIGEST"));

    // 4. Replace the corrupted binary with the verified clean donor (`signed_bin`)!
    let rep_outcome = replace_with_clean_file(
        &infected_copy.to_string_lossy(),
        &vault,
        Some(signed_bin),
    );
    assert!(rep_outcome.success, "Replacement failed: {}", rep_outcome.summary_fr);
    assert_eq!(
        verify_authenticode(&infected_copy),
        SignatureStatus::ValidSigned,
        "Le fichier remplacé doit désormais avoir une signature Authenticode valide"
    );

    // 5. Verify ledger and permanent purge keep the historical explanation & replaceability info
    let entries = vault.list_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].state, LedgerActionState::ReplacedWithCleanCopy);

    let purged = vault
        .delete_vault_payload_permanently(&entries[0].id)
        .expect("purge vault");
    assert_eq!(purged.state, LedgerActionState::PermanentlyDeleted);
    assert!(purged.vault_file_name.is_none());

    let (md, html) =
        export_reports(&vault.data_dir, &vault.list_entries(), &[], None).expect("export reports");
    assert!(md.is_file() && html.is_file());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_surgical_zip_sanitization_preserves_clean_files() {
    let dir = make_temp_test_dir("zip_sanitize");
    let vault = VaultManager::new(dir.join("fortress_data")).expect("vault init");
    let zip_path = dir.join("Projet_Avec_Crack.zip");

    {
        let f = File::create(&zip_path).expect("create zip");
        let mut zw = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default();

        zw.start_file("Documents/contrat_client.txt", opts).unwrap();
        zw.write_all(b"Document important a conserver absolument.").unwrap();

        zw.start_file("Crack/keygen.exe", opts).unwrap();
        zw.write_all(b"MZ\x90\x00FAKE_CRACK_PAYLOAD").unwrap();

        zw.finish().unwrap();
    }

    let report = analyze_file(
        &zip_path,
        ScanOptions {
            use_defender_cli: false,
            compute_hashes_for_all: true,
            inspect_zip_contents: true,
        },
    );
    assert!(report.can_sanitize_surgically);

    let outcome = sanitize_file(&zip_path, &vault);
    assert!(outcome.success, "ZIP sanitize failed: {}", outcome.summary_fr);

    // Inspect rebuilt ZIP: clean document MUST still be there, Crack/keygen.exe MUST be gone!
    let f = File::open(&zip_path).expect("open sanitized zip");
    let mut arch = zip::ZipArchive::new(f).expect("valid zip");
    assert_eq!(arch.len(), 1);
    let mut clean_member = arch.by_name("Documents/contrat_client.txt").expect("clean doc kept");
    let mut text = String::new();
    clean_member.read_to_string(&mut text).unwrap();
    assert_eq!(text, "Document important a conserver absolument.");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_surgical_reg_sanitization_and_lnk_hidden_folder_restoration() {
    let dir = make_temp_test_dir("reg_and_lnk");
    let vault = VaultManager::new(dir.join("fortress_data")).expect("vault init");

    // Part A: .reg surgical sanitization
    let reg_path = dir.join("config_et_infection.reg");
    let reg_content = "Windows Registry Editor Version 5.00\r\n\r\n\
        [HKEY_CURRENT_USER\\Software\\MonLogicielPropre]\r\n\
        \"Theme\"=\"Dark\"\r\n\r\n\
        [HKEY_LOCAL_MACHINE\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows]\r\n\
        \"AppInit_DLLs\"=\"C:\\\\PROGRA~1\\\\COMMON~1\\\\System\\\\symsrv.dll\"\r\n";
    fs::write(&reg_path, reg_content).unwrap();

    let reg_out = sanitize_file(&reg_path, &vault);
    assert!(reg_out.success);
    let cleaned_reg = fs::read_to_string(&reg_path).unwrap();
    assert!(cleaned_reg.contains("\"Theme\"=\"Dark\""));
    assert!(cleaned_reg.contains("; [ASSAINI PAR USB FORTRESS] \"AppInit_DLLs\""));

    // Part B: .lnk shortcut worm + hidden user directory restoration
    let hidden_photos = dir.join("Photos_Famille");
    fs::create_dir_all(&hidden_photos).unwrap();
    fs::write(hidden_photos.join("vacances.jpg"), b"\xFF\xD8\xFF\xE0JPEG").unwrap();

    let wide = to_wide_null(hidden_photos.as_os_str());
    unsafe {
        // FILE_ATTRIBUTE_HIDDEN (2) | FILE_ATTRIBUTE_SYSTEM (4)
        SetFileAttributesW(wide.as_ptr(), 0x2 | 0x4);
    }
    assert!(is_hidden_or_system(&hidden_photos));

    let worm_lnk = dir.join("Photos_Famille.lnk");
    let mut lnk_bytes = vec![0x4C, 0x00, 0x00, 0x00];
    lnk_bytes.extend_from_slice(b"C:\\Windows\\System32\\cmd.exe /c worm.vbs");
    fs::write(&worm_lnk, &lnk_bytes).unwrap();

    let lnk_out = sanitize_file(&worm_lnk, &vault);
    assert!(lnk_out.success);
    assert!(!worm_lnk.exists(), "Le faux raccourci .lnk doit être supprimé");
    assert!(
        !is_hidden_or_system(&hidden_photos),
        "Le vrai dossier Photos_Famille doit être redevenu visible !"
    );
    assert!(hidden_photos.join("vacances.jpg").is_file());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_software_catalog_identifications() {
    let s1 = identify_software(
        Path::new(r"E:\SamsungPortableSSD_Setup_Win_1.0\SamsungPortableSSD_Setup_Win_1.0.exe"),
        "exe",
        None,
    );
    assert_eq!(s1.replaceability, ReplaceabilityTier::HardwareVendorDriver);
    assert!(s1.winget_id.is_some());

    let s2 = identify_software(
        Path::new(r"E:\UTILITY\_Getintopc.com_Office_Pro_Plus_2021.rar"),
        "rar",
        None,
    );
    assert!(s2.purpose_fr.contains("Suite bureautique"));
    assert!(s2.purpose_fr.contains("repack/crack tiers"));

    let s3 = identify_software(Path::new(r"E:\UTILITY\rufus-3.22.exe"), "exe", None);
    assert_eq!(s3.winget_id.as_deref(), Some("Rufus.Rufus"));
}

#[test]
fn test_native_gui_shield_icon_generation() {
    let icon = crate::theme::build_app_icon();
    assert_eq!(icon.width, 64);
    assert_eq!(icon.height, 64);
    assert_eq!(icon.rgba.len(), 64 * 64 * 4);
    assert!(
        icon.rgba.chunks_exact(4).any(|px| px[3] == 255),
        "L'icône native générée doit contenir des pixels opaques"
    );
}

