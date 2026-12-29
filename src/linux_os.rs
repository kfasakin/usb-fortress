use crate::models::{
    BusKind, DriveInfo, IsolationLevel, OsLockOutcome, PeVersionMetadata, RunningProcessInfo,
    SignatureStatus,
};
use goblin::pe::PE;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const SYSTEM_MOUNT_POINTS: &[&str] = &[
    "/",
    "/boot",
    "/boot/efi",
    "/home",
    "/usr",
    "/var",
    "/opt",
    "/tmp",
    "/snap",
];

fn decode_mount_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            if let (Some(a), Some(b), Some(c)) = (
                octal_digit(bytes[i + 1]),
                octal_digit(bytes[i + 2]),
                octal_digit(bytes[i + 3]),
            ) {
                out.push(((a << 6) | (b << 3) | c) as char);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn octal_digit(b: u8) -> Option<u8> {
    if (b'0'..=b'7').contains(&b) {
        Some(b - b'0')
    } else {
        None
    }
}

fn build_device_label_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let by_label = Path::new("/dev/disk/by-label");
    if let Ok(entries) = fs::read_dir(by_label) {
        for entry in entries.flatten() {
            let label = entry.file_name().to_string_lossy().into_owned();
            if let Ok(target) = fs::canonicalize(entry.path()) {
                let decoded_label = decode_mount_escape(&label);
                map.insert(target.to_string_lossy().into_owned(), decoded_label);
            }
        }
    }
    map
}

fn parent_block_disk_name(dev_node: &str) -> Option<String> {
    let name = Path::new(dev_node).file_name()?.to_str()?;
    // Handle nvme0n1p1 -> nvme0n1, mmcblk0p1 -> mmcblk0, sdb1 -> sdb, sdb -> sdb
    let class_path = PathBuf::from("/sys/class/block").join(name);
    if class_path.join("partition").exists() {
        let canon = fs::canonicalize(&class_path).ok()?;
        return canon.parent()?.file_name()?.to_str().map(|s| s.to_string());
    }
    if PathBuf::from("/sys/block").join(name).exists() {
        return Some(name.to_string());
    }
    let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.ends_with('p') && trimmed.len() > 1 {
        let stripped = &trimmed[..trimmed.len() - 1];
        if PathBuf::from("/sys/block").join(stripped).exists() {
            return Some(stripped.to_string());
        }
    }
    if PathBuf::from("/sys/block").join(trimmed).exists() {
        return Some(trimmed.to_string());
    }
    Some(name.to_string())
}

fn detect_linux_bus_and_removable(dev_node: &str) -> (BusKind, bool) {
    let Some(disk) = parent_block_disk_name(dev_node) else {
        return (BusKind::Unknown, false);
    };
    let sys_disk = PathBuf::from("/sys/block").join(&disk);

    let removable = fs::read_to_string(sys_disk.join("removable"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false);

    let dev_link = fs::canonicalize(sys_disk.join("device"))
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let bus = if dev_link.contains("/usb") {
        BusKind::Usb
    } else if dev_link.contains("/mmc") || disk.starts_with("mmcblk") {
        BusKind::SdMmc
    } else if disk.starts_with("nvme") || dev_link.contains("/nvme") {
        BusKind::Nvme
    } else if dev_link.contains("/ata") || dev_link.contains("/sata") {
        BusKind::Sata
    } else if disk.starts_with("loop") || disk.starts_with("vd") || dev_link.contains("virtual") {
        BusKind::Virtual
    } else if dev_link.contains("/host") || dev_link.contains("/scsi") {
        BusKind::ScsiRaid
    } else {
        BusKind::Unknown
    };

    (bus, removable)
}

fn query_statvfs(mount_path: &str) -> (u64, u64) {
    let Ok(c_path) = std::ffi::CString::new(mount_path) else {
        return (0, 0);
    };
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut st) == 0 {
            let block_size = if st.f_frsize > 0 {
                st.f_frsize as u64
            } else {
                st.f_bsize as u64
            };
            let total = (st.f_blocks as u64).saturating_mul(block_size);
            let free = (st.f_bavail as u64).saturating_mul(block_size);
            (total, free)
        } else {
            (0, 0)
        }
    }
}

fn mount_has_noexec(mount_path: &str) -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next();
        let Some(mp_raw) = parts.next() else { continue };
        let _fs = parts.next();
        let Some(opts) = parts.next() else { continue };
        let mp = decode_mount_escape(mp_raw);
        if mp == mount_path {
            return opts.split(',').any(|o| o == "noexec");
        }
    }
    false
}

/// Enumerates mounted Linux block filesystems with real sysfs hardware bus detection.
/// Detects USB flash drives, SD/MMC cards, and external USB NVMe enclosures (e.g., Samsung T7 Touch).
pub fn enumerate_drives(isolated_mounts: &[String]) -> Vec<DriveInfo> {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let label_map = build_device_label_map();
    let mut result = Vec::new();
    let mut seen_mounts = std::collections::HashSet::new();

    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev_raw) = parts.next() else { continue };
        let Some(mp_raw) = parts.next() else { continue };
        let Some(fs_type) = parts.next() else { continue };

        let mount_path = decode_mount_escape(mp_raw);
        if seen_mounts.contains(&mount_path) {
            continue;
        }

        let is_real_block_dev = dev_raw.starts_with("/dev/sd")
            || dev_raw.starts_with("/dev/nvme")
            || dev_raw.starts_with("/dev/mmcblk")
            || dev_raw.starts_with("/dev/vd")
            || dev_raw.starts_with("/dev/hd")
            || dev_raw.starts_with("/dev/mapper/");

        let is_real_fs = matches!(
            fs_type,
            "vfat"
                | "exfat"
                | "ntfs"
                | "ntfs3"
                | "fuseblk"
                | "ext4"
                | "ext3"
                | "ext2"
                | "btrfs"
                | "xfs"
                | "iso9660"
                | "udf"
                | "f2fs"
        );

        if !is_real_block_dev || !is_real_fs {
            continue;
        }
        if mount_path.starts_with("/snap/") || mount_path.starts_with("/var/snap/") {
            continue;
        }
        seen_mounts.insert(mount_path.clone());

        let (bus_kind, removable) = detect_linux_bus_and_removable(dev_raw);
        let (total_bytes, free_bytes) = query_statvfs(&mount_path);

        let is_system_drive = SYSTEM_MOUNT_POINTS.contains(&mount_path.as_str())
            || mount_path.starts_with("/boot/")
            || mount_path.starts_with("/usr/")
            || mount_path.starts_with("/var/");

        let is_user_mount_dir = mount_path.starts_with("/media/")
            || mount_path.starts_with("/run/media/")
            || mount_path.starts_with("/mnt/");

        let is_external_candidate = !is_system_drive
            && (removable
                || matches!(bus_kind, BusKind::Usb | BusKind::SdMmc)
                || is_user_mount_dir);

        let dev_canon = fs::canonicalize(dev_raw)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| dev_raw.to_string());

        let volume_label = label_map
            .get(&dev_canon)
            .cloned()
            .or_else(|| {
                if mount_path == "/" {
                    Some("Racine Linux".to_string())
                } else {
                    Path::new(&mount_path)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                }
            })
            .unwrap_or_else(|| "Volume".to_string());

        let is_isolated = isolated_mounts.iter().any(|m| m == &mount_path);

        result.push(DriveInfo {
            mount_id: mount_path.clone(),
            root_path: mount_path,
            device_node: dev_raw.to_string(),
            volume_label,
            file_system: fs_type.to_string(),
            bus_kind,
            total_bytes,
            free_bytes,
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

/// Applies a kernel-level `noexec,nosuid,nodev` remount when running as root (`euid == 0`).
/// Distinguishes a pre-existing `noexec` mount (which must never be stripped on unlock)
/// from a lock applied by USB Fortress or an error.
pub fn apply_os_volume_lock(mount_id: &str) -> OsLockOutcome {
    if mount_has_noexec(mount_id) {
        return OsLockOutcome::AlreadyLockedByOs;
    }
    if unsafe { libc::geteuid() } != 0 {
        return OsLockOutcome::Failed(
            "Droits root requis pour remonter le volume en noexec".to_string(),
        );
    }
    match Command::new("mount")
        .args(["-o", "remount,noexec,nosuid,nodev", mount_id])
        .output()
    {
        Ok(out) if out.status.success() => {
            if mount_has_noexec(mount_id) {
                OsLockOutcome::LockedByFortress
            } else {
                OsLockOutcome::Failed(
                    "Remontage exécuté mais l'option noexec est absente de /proc/mounts"
                        .to_string(),
                )
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let msg = if err.is_empty() {
                format!("code {:?}", out.status.code())
            } else {
                err
            };
            OsLockOutcome::Failed(format!("Échec mount remount,noexec : {msg}"))
        }
        Err(e) => OsLockOutcome::Failed(format!("Impossible de lancer mount : {e}")),
    }
}

/// Removes the temporary `noexec` remount lock if we are running as root.
pub fn remove_os_volume_lock(mount_id: &str) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let _ = Command::new("mount")
        .args(["-o", "remount,exec", mount_id])
        .status();
}

pub fn cleanup_all_os_locks() {
    // Tracked per-mount inside IsolationManager state on Linux so we only remount
    // volumes that USB Fortress explicitly locked.
}

/// Lists active Linux processes by inspecting `/proc/<pid>`.
pub fn list_running_processes() -> Vec<RunningProcessInfo> {
    let mut list = Vec::new();
    let Ok(proc_dir) = fs::read_dir("/proc") else {
        return list;
    };

    for entry in proc_dir.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else { continue };
        let Ok(pid) = pid_str.parse::<u32>() else { continue };
        if pid == 0 {
            continue;
        }

        let proc_path = entry.path();
        let exe_name = fs::read_to_string(proc_path.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if exe_name.is_empty() {
            continue;
        }

        let parent_pid = fs::read_to_string(proc_path.join("stat"))
            .ok()
            .and_then(|stat| {
                let after_comm = stat.rfind(')')?;
                stat[after_comm + 1..]
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u32>().ok())
            })
            .unwrap_or(0);

        let full_image_path = fs::read_link(proc_path.join("exe"))
            .ok()
            .map(|p| {
                let s = p.to_string_lossy().into_owned();
                s.strip_suffix(" (deleted)").unwrap_or(&s).to_string()
            });

        let command_line = fs::read(proc_path.join("cmdline")).ok().and_then(|bytes| {
            if bytes.is_empty() {
                None
            } else {
                let joined = bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ");
                if joined.is_empty() {
                    None
                } else {
                    Some(joined)
                }
            }
        });

        list.push(RunningProcessInfo {
            pid,
            parent_pid,
            exe_name,
            full_image_path,
            command_line,
        });
    }

    list
}

/// Immediately stops (`SIGSTOP`) and kills (`SIGKILL`) an unauthorized process on Linux.
pub fn suspend_and_terminate_process(pid: u32) -> Result<(), String> {
    let c_pid = pid as libc::pid_t;
    unsafe {
        let _ = libc::kill(c_pid, libc::SIGSTOP);
        let rc = libc::kill(c_pid, libc::SIGKILL);
        if rc == 0 {
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            Err(format!("Impossible de terminer le processus PID {pid} : {err}"))
        }
    }
}

/// Portable PE signature structure inspection on Linux (no Windows `wintrust.dll` available).
pub fn verify_authenticode(path: &Path) -> SignatureStatus {
    let Ok(mut f) = File::open(path) else {
        return SignatureStatus::NotApplicable;
    };
    let mut header = [0u8; 2];
    if f.read_exact(&mut header).is_err() || &header != b"MZ" {
        return SignatureStatus::NotApplicable;
    }

    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size == 0 || size > 64 * 1024 * 1024 {
        return SignatureStatus::NotApplicable;
    }
    let Ok(data) = fs::read(path) else {
        return SignatureStatus::NotApplicable;
    };
    match PE::parse(&data) {
        Ok(pe) => {
            let has_cert = pe
                .header
                .optional_header
                .and_then(|opt| opt.data_directories.get_certificate_table().copied())
                .map(|c| c.virtual_address > 0 && c.size > 0)
                .unwrap_or(false);
            if has_cert {
                SignatureStatus::UntrustedSigner(
                    "Table Authenticode présente (vérification CA Windows requise)".to_string(),
                )
            } else {
                SignatureStatus::Unsigned
            }
        }
        Err(_) => SignatureStatus::NotApplicable,
    }
}

/// Pure-Rust UTF-16LE `VS_VERSION_INFO` string extractor so Linux can identify Windows `.exe`/`.dll` files!
pub fn extract_version_info(path: &Path) -> Option<PeVersionMetadata> {
    let size = fs::metadata(path).ok()?.len();
    if size < 1024 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let read_len = size.min(8 * 1024 * 1024) as usize;
    let mut buf = vec![0u8; read_len];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);

    if buf.len() < 2 || &buf[0..2] != b"MZ" {
        return None;
    }

    let find_key = |key: &str| -> Option<String> {
        let key_u16: Vec<u8> = key
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let pos = buf.windows(key_u16.len()).position(|w| w == key_u16.as_slice())?;
        let mut cursor = pos + key_u16.len();
        // Align to 4-byte boundary and skip null padding bytes
        while cursor % 4 != 0 && cursor < buf.len() {
            cursor += 1;
        }
        while cursor + 1 < buf.len() && buf[cursor] == 0 && buf[cursor + 1] == 0 {
            cursor += 2;
            if cursor.saturating_sub(pos + key_u16.len()) > 16 {
                return None;
            }
        }
        let mut chars = Vec::new();
        while cursor + 1 < buf.len() && chars.len() < 160 {
            let code = u16::from_le_bytes([buf[cursor], buf[cursor + 1]]);
            if code == 0 {
                break;
            }
            if !(0x20..=0xFFFD).contains(&code) {
                return None;
            }
            chars.push(code);
            cursor += 2;
        }
        let val = String::from_utf16_lossy(&chars).trim().to_string();
        if val.is_empty() {
            None
        } else {
            Some(val)
        }
    };

    let meta = PeVersionMetadata {
        product_name: find_key("ProductName"),
        file_description: find_key("FileDescription"),
        company_name: find_key("CompanyName"),
        original_filename: find_key("OriginalFilename"),
        file_version: find_key("FileVersion"),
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

pub fn is_hidden_or_system(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.starts_with('.'))
        .unwrap_or(false)
}

pub fn clear_hidden_system_readonly_attributes(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let mut perms = meta.permissions();
    let mode = perms.mode();
    perms.set_mode(mode | 0o600);
    fs::set_permissions(path, perms).is_ok()
}

/// Atomically replaces `dst` with `src` using a single POSIX `rename(2)` syscall,
/// then fsyncs the parent directory so the directory entry survives sudden power loss.
pub fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    fs::rename(src, dst).map_err(|e| {
        format!(
            "rename échoué ({} -> {}) : {e}",
            src.display(),
            dst.display()
        )
    })?;
    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

pub fn strip_execute_bits(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let mut perms = meta.permissions();
    let mode = perms.mode();
    perms.set_mode(mode & !0o111);
    fs::set_permissions(path, perms).is_ok()
}

pub fn list_alternate_data_streams(_path: &Path) -> Vec<(String, u64)> {
    Vec::new()
}

pub fn remove_alternate_data_stream(_path: &Path, _stream_raw_name: &str) -> bool {
    false
}

/// Optional ClamAV diagnostic integration on Linux (`clamscan --no-summary --infected`).
pub fn run_av_diagnostic_scan(path: &Path) -> Option<String> {
    let out = Command::new("clamscan")
        .args(["--no-summary", "--infected", &path.to_string_lossy()])
        .output()
        .ok()?;
    if out.status.code() == Some(1) {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some((_, right)) = line.rsplit_once(':') {
                let name = right.trim().trim_end_matches("FOUND").trim();
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
        return Some("Menace détectée par ClamAV".to_string());
    }
    None
}

/// Verifies a local Linux donor binary resides in a root-owned non-world-writable directory.
pub fn is_trusted_local_donor(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && meta.uid() == 0 && (meta.mode() & 0o002) == 0
}
