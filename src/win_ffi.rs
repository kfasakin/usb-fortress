use crate::models::{
    BusKind, DriveInfo, IsolationLevel, OsLockOutcome, PeVersionMetadata, RunningProcessInfo,
    SignatureStatus,
};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::ptr::{null, null_mut};

type HANDLE = isize;
type BOOL = i32;
type DWORD = u32;
type LPCWSTR = *const u16;
type LPWSTR = *mut u16;

const INVALID_HANDLE_VALUE: HANDLE = -1;
const OPEN_EXISTING: DWORD = 3;
const FILE_SHARE_READ: DWORD = 0x00000001;
const FILE_SHARE_WRITE: DWORD = 0x00000002;
const IOCTL_STORAGE_QUERY_PROPERTY: DWORD = 0x002D1400;

const DRIVE_REMOVABLE: DWORD = 2;
const DRIVE_FIXED: DWORD = 3;
const DRIVE_CDROM: DWORD = 5;

const TH32CS_SNAPPROCESS: DWORD = 0x00000002;
const PROCESS_TERMINATE: DWORD = 0x0001;
const PROCESS_SUSPEND_RESUME: DWORD = 0x0800;
const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;

const FILE_ATTRIBUTE_READONLY: DWORD = 0x00000001;
const FILE_ATTRIBUTE_HIDDEN: DWORD = 0x00000002;
const FILE_ATTRIBUTE_SYSTEM: DWORD = 0x00000004;
const FILE_ATTRIBUTE_NORMAL: DWORD = 0x00000080;
const INVALID_FILE_ATTRIBUTES: DWORD = 0xFFFFFFFF;

#[repr(C)]
struct GUID {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct STORAGE_PROPERTY_QUERY {
    property_id: u32,
    query_type: u32,
    additional_parameters: [u8; 1],
}

#[repr(C)]
struct STORAGE_DEVICE_DESCRIPTOR_HEADER {
    version: u32,
    size: u32,
    device_type: u8,
    device_type_modifier: u8,
    removable_media: u8,
    command_queueing: u8,
    vendor_id_offset: u32,
    product_id_offset: u32,
    product_revision_offset: u32,
    serial_number_offset: u32,
    bus_type: u32,
    raw_properties_length: u32,
}

#[repr(C)]
struct PROCESSENTRY32W {
    dw_size: DWORD,
    cnt_usage: DWORD,
    th32_process_id: DWORD,
    th32_default_heap_id: usize,
    th32_module_id: DWORD,
    cnt_threads: DWORD,
    th32_parent_process_id: DWORD,
    pc_pri_class_base: i32,
    dw_flags: DWORD,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
struct UNICODE_STRING {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct WINTRUST_FILE_INFO {
    cb_struct: DWORD,
    pcwsz_file_path: LPCWSTR,
    h_file: HANDLE,
    pg_known_subject: *const GUID,
}

#[repr(C)]
struct WINTRUST_DATA {
    cb_struct: DWORD,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: DWORD,
    fdw_revocation_checks: DWORD,
    dw_union_choice: DWORD,
    p_file: *mut WINTRUST_FILE_INFO,
    dw_state_action: DWORD,
    h_wvt_state_data: HANDLE,
    pwsz_url_reference: LPCWSTR,
    dw_prov_flags: DWORD,
    dw_ui_context: DWORD,
    p_signature_settings: *mut c_void,
}

#[repr(C)]
struct WIN32_FIND_STREAM_DATA {
    stream_size: i64,
    c_stream_name: [u16; 296],
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLogicalDrives() -> DWORD;
    fn GetDriveTypeW(lp_root_path_name: LPCWSTR) -> DWORD;
    fn GetVolumeInformationW(
        lp_root_path_name: LPCWSTR,
        lp_volume_name_buffer: LPWSTR,
        n_volume_name_size: DWORD,
        lp_volume_serial_number: *mut DWORD,
        lp_maximum_component_length: *mut DWORD,
        lp_file_system_flags: *mut DWORD,
        lp_file_system_name_buffer: LPWSTR,
        n_file_system_name_size: DWORD,
    ) -> BOOL;
    fn GetDiskFreeSpaceExW(
        lp_directory_name: LPCWSTR,
        lp_free_bytes_available_to_caller: *mut u64,
        lp_total_number_of_bytes: *mut u64,
        lp_total_number_of_free_bytes: *mut u64,
    ) -> BOOL;
    fn CreateFileW(
        lp_file_name: LPCWSTR,
        dw_desired_access: DWORD,
        dw_share_mode: DWORD,
        lp_security_attributes: *const c_void,
        dw_creation_disposition: DWORD,
        dw_flags_and_attributes: DWORD,
        h_template_file: HANDLE,
    ) -> HANDLE;
    fn DeviceIoControl(
        h_device: HANDLE,
        dw_io_control_code: DWORD,
        lp_in_buffer: *const c_void,
        n_in_buffer_size: DWORD,
        lp_out_buffer: *mut c_void,
        n_out_buffer_size: DWORD,
        lp_bytes_returned: *mut DWORD,
        lp_overlapped: *mut c_void,
    ) -> BOOL;
    fn CloseHandle(h_object: HANDLE) -> BOOL;

    fn CreateToolhelp32Snapshot(dw_flags: DWORD, th32_process_id: DWORD) -> HANDLE;
    fn Process32FirstW(h_snapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    fn Process32NextW(h_snapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    fn OpenProcess(dw_desired_access: DWORD, b_inherit_handle: BOOL, dw_process_id: DWORD)
        -> HANDLE;
    fn QueryFullProcessImageNameW(
        h_process: HANDLE,
        dw_flags: DWORD,
        lp_exe_name: LPWSTR,
        lpdw_size: *mut DWORD,
    ) -> BOOL;
    fn TerminateProcess(h_process: HANDLE, u_exit_code: u32) -> BOOL;

    fn GetFileAttributesW(lp_file_name: LPCWSTR) -> DWORD;
    fn SetFileAttributesW(lp_file_name: LPCWSTR, dw_file_attributes: DWORD) -> BOOL;
    fn DeleteFileW(lp_file_name: LPCWSTR) -> BOOL;
    fn MoveFileExW(
        lp_existing_file_name: LPCWSTR,
        lp_new_file_name: LPCWSTR,
        dw_flags: DWORD,
    ) -> BOOL;

    fn FindFirstStreamW(
        lp_file_name: LPCWSTR,
        info_level: u32,
        lp_find_stream_data: *mut WIN32_FIND_STREAM_DATA,
        dw_flags: DWORD,
    ) -> HANDLE;
    fn FindNextStreamW(
        h_find_stream: HANDLE,
        lp_find_stream_data: *mut WIN32_FIND_STREAM_DATA,
    ) -> BOOL;
    fn FindClose(h_find_file: HANDLE) -> BOOL;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtSuspendProcess(process_handle: HANDLE) -> i32;
}

#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(hwnd: HANDLE, pg_action_id: *mut GUID, p_wvt_data: *mut WINTRUST_DATA)
        -> i32;
    fn CryptCATAdminAcquireContext(
        ph_cat_admin: *mut HANDLE,
        pg_subsystem: *const GUID,
        dw_flags: DWORD,
    ) -> BOOL;
    fn CryptCATAdminReleaseContext(h_cat_admin: HANDLE, dw_flags: DWORD) -> BOOL;
    fn CryptCATAdminCalcHashFromFileHandle(
        h_file: HANDLE,
        pcb_hash: *mut DWORD,
        pb_hash: *mut u8,
        dw_flags: DWORD,
    ) -> BOOL;
    fn CryptCATAdminEnumCatalogFromHash(
        h_cat_admin: HANDLE,
        pb_hash: *const u8,
        cb_hash: DWORD,
        dw_flags: DWORD,
        ph_prev_cat_info: *mut HANDLE,
    ) -> HANDLE;
    fn CryptCATAdminReleaseCatalogContext(
        h_cat_admin: HANDLE,
        h_cat_info: HANDLE,
        dw_flags: DWORD,
    ) -> BOOL;
}

#[link(name = "version")]
extern "system" {
    fn GetFileVersionInfoSizeW(lptstr_filename: LPCWSTR, lpdw_handle: *mut DWORD) -> DWORD;
    fn GetFileVersionInfoW(
        lptstr_filename: LPCWSTR,
        dw_handle: DWORD,
        dw_len: DWORD,
        lp_data: *mut c_void,
    ) -> BOOL;
    fn VerQueryValueW(
        p_block: *const c_void,
        lp_sub_block: LPCWSTR,
        lplp_buffer: *mut *mut c_void,
        pu_len: *mut u32,
    ) -> BOOL;
}

pub fn to_wide_null<S: AsRef<std::ffi::OsStr>>(s: S) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Atomically replaces `dst` with `src` in a single OS call (`MoveFileExW`).
/// Uses `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` so `dst` is never absent
/// between two renames. On failure, `dst` stays untouched.
pub fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    const MOVEFILE_REPLACE_EXISTING: DWORD = 0x1;
    const MOVEFILE_WRITE_THROUGH: DWORD = 0x8;

    if dst.exists() {
        let _ = clear_hidden_system_readonly_attributes(dst);
    }
    let src_w = to_wide_null(src.as_os_str());
    let dst_w = to_wide_null(dst.as_os_str());
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        Err(format!(
            "MoveFileExW échoué ({} -> {}) : {err}",
            src.display(),
            dst.display()
        ))
    }
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Queries the underlying hardware storage bus of a volume (e.g., `\\.\E:`)
/// without requiring Administrator rights (uses `dwDesiredAccess = 0`).
/// Crucial for catching external USB NVMe SSDs like Samsung T7 Touch which report `DRIVE_FIXED`!
pub fn query_volume_bus_kind(drive_letter: char) -> (BusKind, bool) {
    let device_path = format!(r"\\.\{}:", drive_letter.to_ascii_uppercase());
    let wide = to_wide_null(&device_path);
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            0, // Metadata-only access works without elevation!
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            0,
        );
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            return (BusKind::Unknown, false);
        }

        let query = STORAGE_PROPERTY_QUERY {
            property_id: 0, // StorageDeviceProperty
            query_type: 0,  // PropertyStandardQuery
            additional_parameters: [0],
        };
        let mut out_buf = [0u8; 512];
        let mut bytes_returned: DWORD = 0;
        let ok = DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const c_void,
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as DWORD,
            out_buf.as_mut_ptr() as *mut c_void,
            out_buf.len() as DWORD,
            &mut bytes_returned,
            null_mut(),
        );
        CloseHandle(handle);

        if ok == 0
            || (bytes_returned as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR_HEADER>()
        {
            return (BusKind::Unknown, false);
        }

        let desc = &*(out_buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR_HEADER);
        let removable_flag = desc.removable_media != 0;
        // STORAGE_BUS_TYPE enum values from winioctl.h:
        // 1=Scsi, 3=Ata, 7=Usb, 8=RAID, 11=Sata, 12=Sd, 13=Mmc, 14=Virtual, 15=FileBackedVirtual, 17=Nvme
        let bus = match desc.bus_type {
            7 => BusKind::Usb,
            12 | 13 => BusKind::SdMmc,
            17 => BusKind::Nvme,
            3 | 11 => BusKind::Sata,
            1 | 8 | 10 => BusKind::ScsiRaid,
            14 | 15 => BusKind::Virtual,
            _ => BusKind::Unknown,
        };
        (bus, removable_flag)
    }
}

/// Lists all mounted Windows logical drives with hardware bus classification.
pub fn enumerate_drives(isolated_mounts: &[String]) -> Vec<DriveInfo> {
    let sys_drive = std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.chars().next())
        .unwrap_or('C')
        .to_ascii_uppercase();

    let mut result = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u8 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i) as char;
        let root_path = format!(r"{}:\", letter);
        let root_wide = to_wide_null(&root_path);

        let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
        if drive_type <= 1 {
            continue;
        }

        let mut vol_name = [0u16; 261];
        let mut fs_name = [0u16; 261];
        let mut serial: DWORD = 0;
        let mut max_comp: DWORD = 0;
        let mut fs_flags: DWORD = 0;

        unsafe {
            GetVolumeInformationW(
                root_wide.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as DWORD,
                &mut serial,
                &mut max_comp,
                &mut fs_flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as DWORD,
            );
        }

        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        unsafe {
            GetDiskFreeSpaceExW(
                root_wide.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            );
        }

        let (bus_kind, hw_removable) = query_volume_bus_kind(letter);
        let is_system_drive = letter == sys_drive;
        let is_external_candidate = !is_system_drive
            && (drive_type == DRIVE_REMOVABLE
                || drive_type == DRIVE_CDROM
                || hw_removable
                || matches!(bus_kind, BusKind::Usb | BusKind::SdMmc)
                || (drive_type == DRIVE_FIXED && matches!(bus_kind, BusKind::Usb | BusKind::SdMmc)));

        let is_isolated = isolated_mounts
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&root_path));

        result.push(DriveInfo {
            mount_id: root_path.clone(),
            root_path,
            device_node: format!(r"\\.\{letter}:"),
            volume_label: wide_to_string(&vol_name),
            file_system: wide_to_string(&fs_name),
            bus_kind,
            total_bytes,
            free_bytes: total_free,
            is_system_drive,
            is_external_candidate,
            is_isolated,
            isolation_level: if is_isolated {
                IsolationLevel::OsAndWatchdog
            } else {
                IsolationLevel::NotIsolated
            },
        });
    }
    result
}

fn srp_guid_for_drive(letter: char) -> String {
    let hex_byte = format!("{:02X}", letter.to_ascii_uppercase() as u8);
    format!("{{5F555342-464F-5254-5245-5353000000{hex_byte}}}")
}

/// Applies a Windows Software Restriction Policy (SRP / Safer) disallow rule for the volume path.
/// Verifies every `reg add` call and cleans up partial rules on any failure.
pub fn apply_os_volume_lock(mount_id: &str) -> OsLockOutcome {
    let Some(letter) = mount_id.chars().next() else {
        return OsLockOutcome::Failed("Lettre de lecteur invalide".to_string());
    };
    let letter = letter.to_ascii_uppercase();
    let guid = srp_guid_for_drive(letter);
    let base_key = r"HKCU\Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers";
    let rule_key = format!(r"{base_key}\0\Paths\{guid}");
    let drive_target = format!(r"{letter}:\");

    let run_reg = |step: &str, args: &[&str]| -> Result<(), OsLockOutcome> {
        match Command::new("reg").args(args).output() {
            Ok(out) if out.status.success() => Ok(()),
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let detail = if err.is_empty() {
                    String::from_utf8_lossy(&out.stdout).trim().to_string()
                } else {
                    err
                };
                let msg = if detail.is_empty() {
                    format!("code {:?}", out.status.code())
                } else {
                    detail
                };
                Err(OsLockOutcome::Failed(format!(
                    "Règle SRP Windows refusée ({step}) : {msg}"
                )))
            }
            Err(e) => Err(OsLockOutcome::Failed(format!(
                "Règle SRP Windows refusée ({step}) : {e}"
            ))),
        }
    };

    if let Err(err) = run_reg(
        "TransparentEnabled",
        &[
            "add",
            base_key,
            "/v",
            "TransparentEnabled",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ],
    ) {
        remove_os_volume_lock(mount_id);
        return err;
    }

    if let Err(err) = run_reg(
        "Description",
        &[
            "add",
            &rule_key,
            "/v",
            "Description",
            "/t",
            "REG_SZ",
            "/d",
            "USB_FORTRESS_ISOLATION_LOCK",
            "/f",
        ],
    ) {
        remove_os_volume_lock(mount_id);
        return err;
    }

    if let Err(err) = run_reg(
        "SaferFlags",
        &[
            "add",
            &rule_key,
            "/v",
            "SaferFlags",
            "/t",
            "REG_DWORD",
            "/d",
            "0",
            "/f",
        ],
    ) {
        remove_os_volume_lock(mount_id);
        return err;
    }

    if let Err(err) = run_reg(
        "ItemData",
        &[
            "add",
            &rule_key,
            "/v",
            "ItemData",
            "/t",
            "REG_SZ",
            "/d",
            &drive_target,
            "/f",
        ],
    ) {
        remove_os_volume_lock(mount_id);
        return err;
    }

    OsLockOutcome::LockedByFortress
}

pub fn remove_os_volume_lock(mount_id: &str) {
    let Some(letter) = mount_id.chars().next() else {
        return;
    };
    let guid = srp_guid_for_drive(letter.to_ascii_uppercase());
    let rule_key = format!(
        r"HKCU\Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers\0\Paths\{guid}"
    );
    let _ = Command::new("reg")
        .args(["delete", &rule_key, "/f"])
        .output();
}

pub fn cleanup_all_os_locks() {
    for b in b'A'..=b'Z' {
        remove_os_volume_lock(&format!("{}:\\", b as char));
    }
}

/// Verifies Windows Authenticode digital signature using native `WinVerifyTrust`.
/// Detects if a signed executable's hash was broken by a file infector like Floxif (`TRUST_E_BAD_DIGEST`).
pub fn verify_authenticode(path: &Path) -> SignatureStatus {
    if !path.is_file() {
        return SignatureStatus::NotApplicable;
    }
    const WTD_UI_NONE: DWORD = 2;
    const WTD_REVOKE_NONE: DWORD = 0;
    const WTD_CHOICE_FILE: DWORD = 1;
    const WTD_STATEACTION_VERIFY: DWORD = 1;
    const WTD_STATEACTION_CLOSE: DWORD = 2;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: DWORD = 0x00001000;

    let wide_path = to_wide_null(path.as_os_str());
    let mut action_guid = GUID {
        data1: 0x00AAC56B,
        data2: 0xCD44,
        data3: 0x11d0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let mut file_info = WINTRUST_FILE_INFO {
        cb_struct: std::mem::size_of::<WINTRUST_FILE_INFO>() as DWORD,
        pcwsz_file_path: wide_path.as_ptr(),
        h_file: 0,
        pg_known_subject: null(),
    };

    let mut wvt_data = WINTRUST_DATA {
        cb_struct: std::mem::size_of::<WINTRUST_DATA>() as DWORD,
        p_policy_callback_data: null_mut(),
        p_sip_client_data: null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: 0,
        pwsz_url_reference: null(),
        dw_prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dw_ui_context: 0,
        p_signature_settings: null_mut(),
    };

    let status = unsafe { WinVerifyTrust(0, &mut action_guid, &mut wvt_data) } as u32;

    // Always release WVT state handle
    wvt_data.dw_state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(0, &mut action_guid, &mut wvt_data);
    }

    match status {
        0 => SignatureStatus::ValidSigned,
        // TRUST_E_NOSIGNATURE (0x800B0100), TRUST_E_SUBJECT_FORM_UNKNOWN (0x800B0003), TRUST_E_PROVIDER_UNKNOWN (0x800B0001)
        0x800B0100 | 0x800B0003 | 0x800B0001 => {
            if verify_windows_catalog_hash(&wide_path) {
                SignatureStatus::ValidSigned
            } else {
                SignatureStatus::Unsigned
            }
        }
        // TRUST_E_BAD_DIGEST (0x80096010) -> The file WAS signed, and its binary content was modified/corrupted!
        0x80096010 => SignatureStatus::BrokenDigest,
        // Explicit distrust / revoked (0x800B0111 CERT_E_EXPLICIT_DISTRUST, 0x80092010 CRYPT_E_REVOKED)
        code => SignatureStatus::UntrustedSigner(format!("0x{code:08X}")),
    }
}

/// Checks if a file's cryptographic hash matches an installed Microsoft Windows System Catalog (CatRoot).
fn verify_windows_catalog_hash(wide_path: &[u16]) -> bool {
    const GENERIC_READ: DWORD = 0x80000000;
    unsafe {
        let h_file = CreateFileW(
            wide_path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            0,
        );
        if h_file == INVALID_HANDLE_VALUE || h_file == 0 {
            return false;
        }

        let mut h_cat_admin: HANDLE = 0;
        if CryptCATAdminAcquireContext(&mut h_cat_admin, null(), 0) == 0 || h_cat_admin == 0 {
            CloseHandle(h_file);
            return false;
        }

        let mut hash_len: DWORD = 0;
        let _ = CryptCATAdminCalcHashFromFileHandle(h_file, &mut hash_len, null_mut(), 0);
        let mut matched = false;
        if hash_len > 0 && hash_len <= 128 {
            let mut hash_buf = vec![0u8; hash_len as usize];
            if CryptCATAdminCalcHashFromFileHandle(
                h_file,
                &mut hash_len,
                hash_buf.as_mut_ptr(),
                0,
            ) != 0
            {
                let h_cat_info = CryptCATAdminEnumCatalogFromHash(
                    h_cat_admin,
                    hash_buf.as_ptr(),
                    hash_len,
                    0,
                    null_mut(),
                );
                if h_cat_info != 0 {
                    matched = true;
                    let _ = CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0);
                }
            }
        }

        let _ = CryptCATAdminReleaseContext(h_cat_admin, 0);
        CloseHandle(h_file);
        matched
    }
}

/// Extracts `ProductName`, `FileDescription`, `CompanyName`, `OriginalFilename`, and `FileVersion`
/// from a Windows PE executable/DLL using `version.dll`.
pub fn extract_version_info(path: &Path) -> Option<PeVersionMetadata> {
    let wide_path = to_wide_null(path.as_os_str());
    unsafe {
        let mut handle: DWORD = 0;
        let size = GetFileVersionInfoSizeW(wide_path.as_ptr(), &mut handle);
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        if GetFileVersionInfoW(
            wide_path.as_ptr(),
            0,
            size,
            buffer.as_mut_ptr() as *mut c_void,
        ) == 0
        {
            return None;
        }

        // Gather candidate (lang, codepage) pairs from \VarFileInfo\Translation plus common defaults
        let mut lang_cps: Vec<String> = Vec::new();
        let trans_sub = to_wide_null(r"\VarFileInfo\Translation");
        let mut trans_ptr: *mut c_void = null_mut();
        let mut trans_len: u32 = 0;
        if VerQueryValueW(
            buffer.as_ptr() as *const c_void,
            trans_sub.as_ptr(),
            &mut trans_ptr,
            &mut trans_len,
        ) != 0
            && !trans_ptr.is_null()
            && trans_len >= 4
        {
            let count = (trans_len as usize) / 4;
            let pairs = std::slice::from_raw_parts(trans_ptr as *const [u16; 2], count);
            for &[lang, cp] in pairs {
                lang_cps.push(format!("{lang:04X}{cp:04X}"));
            }
        }
        for fallback in [
            "040904B0", "040904E4", "040C04B0", "040C04E4", "000004B0", "04090000",
        ] {
            let s = fallback.to_string();
            if !lang_cps.contains(&s) {
                lang_cps.push(s);
            }
        }

        let query_field = |field: &str| -> Option<String> {
            for lcp in &lang_cps {
                let sub = to_wide_null(format!(r"\StringFileInfo\{lcp}\{field}"));
                let mut val_ptr: *mut c_void = null_mut();
                let mut val_len: u32 = 0;
                if VerQueryValueW(
                    buffer.as_ptr() as *const c_void,
                    sub.as_ptr(),
                    &mut val_ptr,
                    &mut val_len,
                ) != 0
                    && !val_ptr.is_null()
                    && val_len > 0
                {
                    let slice = std::slice::from_raw_parts(val_ptr as *const u16, val_len as usize);
                    let s = wide_to_string(slice).trim().to_string();
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
            None
        };

        let meta = PeVersionMetadata {
            product_name: query_field("ProductName"),
            file_description: query_field("FileDescription"),
            company_name: query_field("CompanyName"),
            original_filename: query_field("OriginalFilename"),
            file_version: query_field("FileVersion"),
        };

        if meta.product_name.is_none()
            && meta.file_description.is_none()
            && meta.company_name.is_none()
            && meta.original_filename.is_none()
        {
            None
        } else {
            Some(meta)
        }
    }
}

fn query_process_cmdline_and_image(pid: u32) -> (Option<String>, Option<String>) {
    unsafe {
        let h_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h_proc == 0 || h_proc == INVALID_HANDLE_VALUE {
            return (None, None);
        }

        // 1. Full image path
        let mut img_buf = [0u16; 1024];
        let mut img_len = img_buf.len() as DWORD;
        let image_path = if QueryFullProcessImageNameW(h_proc, 0, img_buf.as_mut_ptr(), &mut img_len)
            != 0
            && img_len > 0
        {
            Some(String::from_utf16_lossy(&img_buf[..img_len as usize]))
        } else {
            None
        };

        // 2. ProcessCommandLineInformation (InfoClass = 60, supported on Win 8.1 / 10 / 11 with LIMITED_INFO!)
        const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
        let mut ret_len: u32 = 0;
        let _ = NtQueryInformationProcess(
            h_proc,
            PROCESS_COMMAND_LINE_INFORMATION,
            null_mut(),
            0,
            &mut ret_len,
        );
        let cmd_line = if ret_len > 0 && ret_len < 65536 {
            let mut raw = vec![0u8; ret_len as usize];
            let status = NtQueryInformationProcess(
                h_proc,
                PROCESS_COMMAND_LINE_INFORMATION,
                raw.as_mut_ptr() as *mut c_void,
                ret_len,
                &mut ret_len,
            );
            if status == 0 {
                let us = &*(raw.as_ptr() as *const UNICODE_STRING);
                if !us.buffer.is_null() && us.length > 0 {
                    let u16_len = (us.length as usize) / 2;
                    let slice = std::slice::from_raw_parts(us.buffer, u16_len);
                    Some(String::from_utf16_lossy(slice))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        CloseHandle(h_proc);
        (image_path, cmd_line)
    }
}

pub fn list_running_processes() -> Vec<RunningProcessInfo> {
    let mut list = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return list;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dw_size = std::mem::size_of::<PROCESSENTRY32W>() as DWORD;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32_process_id;
                if pid > 4 {
                    let exe_name = wide_to_string(&entry.sz_exe_file);
                    let (full_image_path, command_line) = query_process_cmdline_and_image(pid);
                    list.push(RunningProcessInfo {
                        pid,
                        parent_pid: entry.th32_parent_process_id,
                        exe_name,
                        full_image_path,
                        command_line,
                    });
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    list
}

/// Immediately freezes (`NtSuspendProcess`) and terminates (`TerminateProcess`) an unauthorized process.
pub fn suspend_and_terminate_process(pid: u32) -> Result<(), String> {
    unsafe {
        let mut h = OpenProcess(PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME, 0, pid);
        if h == 0 || h == INVALID_HANDLE_VALUE {
            h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        }
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return Err(format!("Impossible d'ouvrir le processus PID {pid}"));
        }
        let _ = NtSuspendProcess(h);
        let ok = TerminateProcess(h, 0xDEAD_F00D);
        CloseHandle(h);
        if ok != 0 {
            Ok(())
        } else {
            Err(format!("Échec de TerminateProcess sur PID {pid}"))
        }
    }
}

pub fn is_hidden_or_system(path: &Path) -> bool {
    let wide = to_wide_null(path.as_os_str());
    unsafe {
        let attrs = GetFileAttributesW(wide.as_ptr());
        if attrs == INVALID_FILE_ATTRIBUTES {
            return false;
        }
        (attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0
    }
}

pub fn clear_hidden_system_readonly_attributes(path: &Path) -> bool {
    let wide = to_wide_null(path.as_os_str());
    unsafe {
        let attrs = GetFileAttributesW(wide.as_ptr());
        if attrs == INVALID_FILE_ATTRIBUTES {
            return false;
        }
        let cleaned = attrs & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY);
        let final_attrs = if cleaned == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            cleaned
        };
        SetFileAttributesW(wide.as_ptr(), final_attrs) != 0
    }
}

/// Enumerates non-default NTFS Alternate Data Streams (e.g. `:payload.exe`, `:Zone.Identifier`).
pub fn list_alternate_data_streams(path: &Path) -> Vec<(String, u64)> {
    let mut streams = Vec::new();
    let wide = to_wide_null(path.as_os_str());
    unsafe {
        let mut data: WIN32_FIND_STREAM_DATA = std::mem::zeroed();
        // FindStreamInfoStandard = 0
        let h = FindFirstStreamW(wide.as_ptr(), 0, &mut data, 0);
        if h == INVALID_HANDLE_VALUE || h == 0 {
            return streams;
        }
        loop {
            let name = wide_to_string(&data.c_stream_name);
            // Ignore the standard unnamed data stream "::$DATA"
            if !name.eq_ignore_ascii_case("::$DATA") && !name.is_empty() {
                streams.push((name, data.stream_size.max(0) as u64));
            }
            if FindNextStreamW(h, &mut data) == 0 {
                break;
            }
        }
        FindClose(h);
    }
    streams
}

/// Deletes a specific NTFS Alternate Data Stream (`path:stream_name`).
pub fn remove_alternate_data_stream(path: &Path, stream_raw_name: &str) -> bool {
    // stream_raw_name from FindFirstStreamW looks like ":evil.exe:$DATA"
    let clean_stream = stream_raw_name
        .trim_end_matches(":$DATA")
        .trim_end_matches(":$data");
    let full_stream_path = format!("{}{}", path.display(), clean_stream);
    let wide = to_wide_null(&full_stream_path);
    unsafe { DeleteFileW(wide.as_ptr()) != 0 }
}
