use crate::models::{BlockedExecutionEvent, DriveInfo, IsolationLevel, OsLockOutcome};
use crate::platform::{
    apply_os_volume_lock, cleanup_all_os_locks, clear_hidden_system_readonly_attributes,
    enumerate_drives, is_protected_system_mount, list_running_processes, normalize_mount_id,
    remove_os_volume_lock, strip_execute_bits, suspend_and_terminate_process,
};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Cross-platform list of script hosts, loaders, installers, and runtime interpreters
/// that must NEVER execute scripts, binaries, DLLs, or payloads from an isolated volume.
const INTERPRETER_AND_LOADER_EXES: &[&str] = &[
    // Windows interpreters & LOLBins
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "msiexec.exe",
    "regedit.exe",
    "reg.exe",
    "regini.exe",
    "python.exe",
    "pythonw.exe",
    "node.exe",
    "deno.exe",
    "bun.exe",
    "java.exe",
    "javaw.exe",
    "hh.exe",
    "forfiles.exe",
    "pcalua.exe",
    "odbcconf.exe",
    "installutil.exe",
    "msbuild.exe",
    "csc.exe",
    "vbc.exe",
    "jsc.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "schtasks.exe",
    "bash.exe",
    "wsl.exe",
    "autohotkey.exe",
    // Linux shells, runtimes, Wine & dynamic loaders
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "node",
    "deno",
    "bun",
    "pwsh",
    "wine",
    "wine64",
    "wine-preloader",
    "wine64-preloader",
    "java",
    "env",
    "ld-linux-x86-64.so.2",
    "ld-linux.so.2",
    "flatpak",
];

/// Processes allowed to inspect files on isolated drives passively (our own PID + AV CLI engines).
const TRUSTED_SCANNER_EXES: &[&str] = &["mpcmdrun.exe", "msmpeng.exe", "clamscan", "clamd"];

#[derive(Debug)]
pub struct IsolationState {
    pub auto_isolate_external: bool,
    pub guard_active: bool,
    pub isolated_mounts: HashSet<String>,
    pub manually_unlocked_mounts: HashSet<String>,
    pub os_locked_mounts: HashSet<String>,
    pub mount_isolation_levels: HashMap<String, IsolationLevel>,
    pub neutralized_autoruns: Vec<String>,
    pub blocked_events: Vec<BlockedExecutionEvent>,
}

impl Default for IsolationState {
    fn default() -> Self {
        Self {
            auto_isolate_external: true,
            guard_active: false,
            isolated_mounts: HashSet::new(),
            manually_unlocked_mounts: HashSet::new(),
            os_locked_mounts: HashSet::new(),
            mount_isolation_levels: HashMap::new(),
            neutralized_autoruns: Vec::new(),
            blocked_events: Vec::new(),
        }
    }
}

pub struct IsolationManager {
    pub state: Arc<Mutex<IsolationState>>,
    stop_flag: Arc<AtomicBool>,
}

impl IsolationManager {
    pub fn new(auto_isolate_external: bool) -> Self {
        let mut init_state = IsolationState::default();
        init_state.auto_isolate_external = auto_isolate_external;
        Self {
            state: Arc::new(Mutex::new(init_state)),
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn cleanup_all_os_locks() {
        cleanup_all_os_locks();
    }

    /// Defangs `autorun.inf`, `autorun.sh`, and `.autorun` at the root of an isolated volume.
    fn neutralize_autorun_on_mount(mount_id: &str) -> Vec<String> {
        let mut neutralized = Vec::new();
        let root = Path::new(mount_id);
        for candidate in ["autorun.inf", "autorun.sh", ".autorun"] {
            let p = root.join(candidate);
            if p.exists() && p.is_file() {
                let _ = clear_hidden_system_readonly_attributes(&p);
                let _ = strip_execute_bits(&p);
                let safe_name = format!("{candidate}.BLOQUE_PAR_USB_FORTRESS.txt");
                let safe_renamed = root.join(safe_name);
                if std::fs::rename(&p, &safe_renamed).is_ok() {
                    neutralized.push(safe_renamed.display().to_string());
                }
            }
        }
        neutralized
    }

    fn map_os_lock_outcome(mount_id: &str, outcome: OsLockOutcome) -> (IsolationLevel, bool) {
        match outcome {
            OsLockOutcome::LockedByFortress => (IsolationLevel::OsAndWatchdog, true),
            OsLockOutcome::AlreadyLockedByOs => (IsolationLevel::OsAndWatchdog, false),
            OsLockOutcome::Failed(reason) => {
                eprintln!(
                    "[BOUCLIER USB FORTRESS] MODE DEGRADE sur {} : verrouillage OS indisponible ({}) — sentinelle seule active.",
                    mount_id, reason
                );
                (IsolationLevel::WatchdogOnly(reason), false)
            }
        }
    }

    /// Isolates a volume using a caller-provided OS lock function (enables failure-path testing).
    pub fn apply_isolation_with_locker<F>(
        &self,
        raw_mount: &str,
        locker: F,
    ) -> Result<(String, IsolationLevel), String>
    where
        F: FnOnce(&str) -> OsLockOutcome,
    {
        let mount_id = normalize_mount_id(raw_mount)?;
        if is_protected_system_mount(&mount_id) {
            return Err(format!(
                "Sécurité : impossible d'isoler un volume système protégé ({mount_id})."
            ));
        }

        let (level, track_os_unlock) = Self::map_os_lock_outcome(&mount_id, locker(&mount_id));
        let autorun_notes = Self::neutralize_autorun_on_mount(&mount_id);

        if let Ok(mut st) = self.state.lock() {
            st.manually_unlocked_mounts.remove(&mount_id);
            st.isolated_mounts.insert(mount_id.clone());
            if track_os_unlock {
                st.os_locked_mounts.insert(mount_id.clone());
            } else {
                st.os_locked_mounts.remove(&mount_id);
            }
            st.mount_isolation_levels
                .insert(mount_id.clone(), level.clone());
            st.neutralized_autoruns.extend(autorun_notes);
        }
        Ok((mount_id, level))
    }

    /// Isolates a volume and returns its effective `IsolationLevel` (`OsAndWatchdog` vs `WatchdogOnly`).
    pub fn isolate_mount_with_level(
        &self,
        raw_mount: &str,
    ) -> Result<(String, IsolationLevel), String> {
        self.apply_isolation_with_locker(raw_mount, apply_os_volume_lock)
    }

    /// Isolates a volume (`"E"`, `"E:\\"` on Windows, `"/media/user/T7"` on Linux).
    pub fn isolate_mount(&self, raw_mount: &str) -> Result<String, String> {
        self.isolate_mount_with_level(raw_mount)
            .map(|(mount_id, _)| mount_id)
    }

    /// Unlocks an isolated volume (removes the OS lock only if USB Fortress applied it).
    pub fn unlock_mount(&self, raw_mount: &str) {
        let Ok(mount_id) = normalize_mount_id(raw_mount) else {
            return;
        };
        let should_remove_os_lock = if let Ok(mut st) = self.state.lock() {
            st.isolated_mounts.remove(&mount_id);
            st.mount_isolation_levels.remove(&mount_id);
            st.manually_unlocked_mounts.insert(mount_id.clone());
            st.os_locked_mounts.remove(&mount_id)
        } else {
            false
        };
        if should_remove_os_lock {
            remove_os_volume_lock(&mount_id);
        }
    }

    pub fn set_auto_isolate(&self, enabled: bool) {
        if let Ok(mut st) = self.state.lock() {
            st.auto_isolate_external = enabled;
        }
        if enabled {
            self.sync_drives_once();
        }
    }

    pub fn get_drives_snapshot(&self) -> Vec<DriveInfo> {
        let (isolated, levels) = self
            .state
            .lock()
            .map(|s| {
                (
                    s.isolated_mounts.iter().cloned().collect::<Vec<_>>(),
                    s.mount_isolation_levels.clone(),
                )
            })
            .unwrap_or_default();

        let mut drives = enumerate_drives(&isolated);
        for d in &mut drives {
            if let Some(level) = levels.get(&d.mount_id).cloned().or_else(|| {
                let is_win_letter = d.mount_id.as_bytes().get(1) == Some(&b':');
                if is_win_letter {
                    levels
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&d.mount_id))
                        .map(|(_, v)| v.clone())
                } else {
                    None
                }
            }) {
                d.is_isolated = level.is_isolated();
                d.isolation_level = level;
            } else if d.is_isolated {
                d.isolation_level = IsolationLevel::WatchdogOnly(
                    "État du verrouillage OS non confirmé".to_string(),
                );
            } else {
                d.isolation_level = IsolationLevel::NotIsolated;
            }
        }
        drives
    }

    /// Scans mounted volumes once and automatically isolates any external/USB drive
    /// unless manually unlocked during this session.
    pub fn sync_drives_once(&self) {
        let current_drives = enumerate_drives(&[]);
        let mut to_lock = Vec::new();

        if let Ok(mut st) = self.state.lock() {
            // Forget manually unlocked mounts that were physically unplugged
            // so re-plugging always re-isolates them automatically by default.
            let mounted_set: HashSet<String> =
                current_drives.iter().map(|d| d.mount_id.clone()).collect();
            st.manually_unlocked_mounts
                .retain(|m| mounted_set.contains(m));

            if st.auto_isolate_external {
                for d in &current_drives {
                    if d.is_external_candidate
                        && !st.isolated_mounts.contains(&d.mount_id)
                        && !st.manually_unlocked_mounts.contains(&d.mount_id)
                    {
                        to_lock.push(d.mount_id.clone());
                    }
                }
            }
        }

        for mount_id in to_lock {
            let _ = self.isolate_mount(&mount_id);
        }
    }

    /// Starts the real-time execution blocker and hot-plug isolation monitor threads.
    pub fn start_background_guard(&self) {
        self.stop_flag.store(false, Ordering::SeqCst);
        self.sync_drives_once();

        if let Ok(mut st) = self.state.lock() {
            if st.guard_active {
                return;
            }
            st.guard_active = true;
        }

        let state_ref = Arc::clone(&self.state);
        let stop_ref = Arc::clone(&self.stop_flag);
        let self_pid = std::process::id();

        // Thread 1: Periodic user-space process & script watchdog (~35ms polling, best-effort).
        // Complements OS-level locks (SRP / noexec); cannot guarantee interception of ultra-short binaries alone.
        thread::spawn(move || {
            let mut recently_logged_pids: HashMap<u32, Instant> = HashMap::new();

            while !stop_ref.load(Ordering::Relaxed) {
                let isolated: Vec<String> = match state_ref.lock() {
                    Ok(st) => st.isolated_mounts.iter().cloned().collect(),
                    Err(_) => Vec::new(),
                };

                if !isolated.is_empty() {
                    let procs = list_running_processes();
                    let now = Instant::now();
                    recently_logged_pids
                        .retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(10));

                    for p in procs {
                        if p.pid == self_pid || p.parent_pid == self_pid {
                            continue;
                        }
                        let exe_lower = p.exe_name.to_ascii_lowercase();
                        if TRUSTED_SCANNER_EXES.contains(&exe_lower.as_str()) {
                            continue;
                        }

                        let img = p.full_image_path.clone().unwrap_or_default();
                        let cmd = p.command_line.clone().unwrap_or_default();

                        if let Some((mount_id, reason)) =
                            check_process_violates_isolation(&exe_lower, &img, &cmd, &isolated)
                        {
                            let kill_res = suspend_and_terminate_process(p.pid);
                            let terminated = kill_res.is_ok();

                            if !recently_logged_pids.contains_key(&p.pid) {
                                recently_logged_pids.insert(p.pid, now);
                                let ev = BlockedExecutionEvent {
                                    timestamp: Utc::now(),
                                    pid: p.pid,
                                    process_name: p.exe_name.clone(),
                                    image_path: if img.is_empty() {
                                        p.exe_name.clone()
                                    } else {
                                        img
                                    },
                                    command_line: cmd,
                                    isolated_drive: mount_id.clone(),
                                    reason_fr: reason,
                                    terminated,
                                };
                                eprintln!(
                                    "[BOUCLIER USB FORTRESS] EXECUTION BLOQUEE sur {} -> {} (PID {}) | {}",
                                    mount_id, ev.process_name, ev.pid, ev.reason_fr
                                );
                                if let Ok(mut st) = state_ref.lock() {
                                    st.blocked_events.insert(0, ev);
                                    if st.blocked_events.len() > 250 {
                                        st.blocked_events.truncate(250);
                                    }
                                }
                            }
                        }
                    }
                }

                thread::sleep(Duration::from_millis(35));
            }

            if let Ok(mut st) = state_ref.lock() {
                st.guard_active = false;
            }
        });

        // Thread 2: USB Hot-Plug Detection & Auto-Isolation Monitor (300ms loop)
        let mgr_state = Arc::clone(&self.state);
        let mgr_stop = Arc::clone(&self.stop_flag);
        thread::spawn(move || {
            while !mgr_stop.load(Ordering::Relaxed) {
                let current_drives = enumerate_drives(&[]);
                let mut newly_detected = Vec::new();

                if let Ok(mut st) = mgr_state.lock() {
                    let mounted_set: HashSet<String> =
                        current_drives.iter().map(|d| d.mount_id.clone()).collect();
                    st.manually_unlocked_mounts
                        .retain(|m| mounted_set.contains(m));

                    if st.auto_isolate_external {
                        for d in &current_drives {
                            if d.is_external_candidate
                                && !st.isolated_mounts.contains(&d.mount_id)
                                && !st.manually_unlocked_mounts.contains(&d.mount_id)
                            {
                                newly_detected.push(d.mount_id.clone());
                            }
                        }
                    }
                }

                for mount_id in newly_detected {
                    let (level, track_os_unlock) =
                        Self::map_os_lock_outcome(&mount_id, apply_os_volume_lock(&mount_id));
                    let autorun_notes = Self::neutralize_autorun_on_mount(&mount_id);
                    if let Ok(mut st) = mgr_state.lock() {
                        st.isolated_mounts.insert(mount_id.clone());
                        if track_os_unlock {
                            st.os_locked_mounts.insert(mount_id.clone());
                        } else {
                            st.os_locked_mounts.remove(&mount_id);
                        }
                        st.mount_isolation_levels
                            .insert(mount_id.clone(), level.clone());
                        st.neutralized_autoruns.extend(autorun_notes);
                    }
                    eprintln!(
                        "[BOUCLIER USB FORTRESS] Nouveau support externe detecte ({}) -> {}",
                        mount_id,
                        level.label_fr()
                    );
                }

                thread::sleep(Duration::from_millis(300));
            }
        });
    }

    pub fn stop_and_cleanup(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let mounts_to_clean: Vec<String> = self
            .state
            .lock()
            .map(|mut st| st.os_locked_mounts.drain().collect())
            .unwrap_or_default();
        for mount_id in mounts_to_clean {
            remove_os_volume_lock(&mount_id);
        }
    }
}

impl Drop for IsolationManager {
    fn drop(&mut self) {
        self.stop_and_cleanup();
    }
}

fn is_vendor_tool_path(path_upper: &str) -> bool {
    path_upper.contains("SAMSUNG")
        || path_upper.contains("SANDISK")
        || path_upper.contains("WD ")
        || path_upper.contains("SEAGATE")
        || path_upper.contains("TOSHIBA")
}

/// Checks if a Windows drive path (`E:\`) is directly executed or referenced in a command line.
fn matches_windows_drive(
    exe_name_lower: &str,
    img_upper_bs: &str,
    cmd_upper_bs: &str,
    letter: char,
) -> Option<String> {
    let prefix_std = format!("{letter}:\\");
    let prefix_unc = format!("\\\\?\\{letter}:\\");
    let prefix_nt = format!("\\??\\{letter}:\\");

    if img_upper_bs.starts_with(&prefix_std)
        || img_upper_bs.starts_with(&prefix_unc)
        || img_upper_bs.starts_with(&prefix_nt)
    {
        return Some(if is_vendor_tool_path(img_upper_bs) {
            format!(
                "Logiciel embarqué du support bloqué ({exe_name_lower}) sur le lecteur isolé {letter}:\\"
            )
        } else {
            format!("Exécution directe d'un programme bloquée depuis le lecteur isolé {letter}:\\")
        });
    }

    if INTERPRETER_AND_LOADER_EXES.contains(&exe_name_lower)
        && path_referenced_in_cmdline_win(cmd_upper_bs, letter)
    {
        return Some(format!(
            "Exécution de script / charge utile via '{exe_name_lower}' ciblant le lecteur isolé {letter}:\\ bloquée"
        ));
    }

    None
}

/// Checks boundary-aware POSIX path containment (e.g., `/media/usb/a` matches `/media/usb`,
/// whereas `/media/usb2/a` does NOT match `/media/usb`).
pub fn posix_path_starts_with_mount(candidate: &str, mount_path: &str) -> bool {
    if mount_path == "/" {
        return candidate.starts_with('/');
    }
    let m = mount_path.trim_end_matches('/');
    if candidate == m {
        return true;
    }
    if let Some(rest) = candidate.strip_prefix(m) {
        return rest.starts_with('/');
    }
    false
}

/// Checks if a POSIX command line references a mounted volume path with strict path boundaries.
pub fn posix_mount_referenced_in_cmdline(cmdline: &str, mount_path: &str) -> bool {
    let m = mount_path.trim_end_matches('/');
    if m.is_empty() || m == "/" {
        return false;
    }
    for (idx, _) in cmdline.match_indices(m) {
        let prev_ok = if idx == 0 {
            true
        } else {
            matches!(
                cmdline.as_bytes()[idx - 1],
                b' ' | b'"' | b'\'' | b'=' | b':' | b';' | b'&' | b'|'
            )
        };
        let after_idx = idx + m.len();
        let next_ok = if after_idx >= cmdline.len() {
            true
        } else {
            matches!(
                cmdline.as_bytes()[after_idx],
                b'/' | b' ' | b'"' | b'\'' | b';' | b'&' | b'|' | b')'
            )
        };
        if prev_ok && next_ok {
            return true;
        }
    }
    false
}

/// Pure function (unit-testable on both Windows and Linux!) determining whether a running process
/// violates drive/mount isolation.
pub fn check_process_violates_isolation(
    exe_name_lower: &str,
    full_image_path: &str,
    command_line: &str,
    isolated_mounts: &[String],
) -> Option<(String, String)> {
    let img_upper_bs = full_image_path.replace('/', "\\").to_ascii_uppercase();
    let cmd_upper_bs = command_line.replace('/', "\\").to_ascii_uppercase();

    for mount_raw in isolated_mounts {
        let mount_id = normalize_mount_id(mount_raw).unwrap_or_else(|_| mount_raw.clone());
        let bytes = mount_id.as_bytes();

        // Windows drive letter mount (e.g. "E:\")
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let letter = (bytes[0] as char).to_ascii_uppercase();
            if let Some(reason) =
                matches_windows_drive(exe_name_lower, &img_upper_bs, &cmd_upper_bs, letter)
            {
                return Some((mount_id, reason));
            }
            continue;
        }

        // Linux / POSIX mount point (e.g. "/media/user/T7_Touch")
        if mount_id.starts_with('/') {
            let img_posix = full_image_path.replace('\\', "/");
            if posix_path_starts_with_mount(&img_posix, &mount_id) {
                let reason = if is_vendor_tool_path(&img_posix.to_ascii_uppercase()) {
                    format!(
                        "Logiciel embarqué du support bloqué ({exe_name_lower}) sur le volume isolé {mount_id}"
                    )
                } else {
                    format!(
                        "Exécution directe d'un programme bloquée depuis le volume isolé {mount_id}"
                    )
                };
                return Some((mount_id, reason));
            }

            if INTERPRETER_AND_LOADER_EXES.contains(&exe_name_lower)
                && posix_mount_referenced_in_cmdline(command_line, &mount_id)
            {
                return Some((
                    mount_id.clone(),
                    format!(
                        "Exécution de script / charge utile via '{exe_name_lower}' ciblant le volume isolé {mount_id} bloquée"
                    ),
                ));
            }
        }
    }
    None
}

/// Checks if a Windows command line references `X:\` or `X:` as a path token.
pub fn path_referenced_in_cmdline_win(cmd_upper_backslash: &str, drive_letter_upper: char) -> bool {
    let needle_slash = format!("{drive_letter_upper}:\\");
    if cmd_upper_backslash.contains(&needle_slash) {
        return true;
    }
    let needle_colon = format!("{drive_letter_upper}:");
    for (idx, _) in cmd_upper_backslash.match_indices(&needle_colon) {
        let prev_ok = if idx == 0 {
            true
        } else {
            matches!(
                cmd_upper_backslash.as_bytes()[idx - 1],
                b' ' | b'"' | b'\'' | b'=' | b';' | b'&' | b'|'
            )
        };
        let after_idx = idx + 2;
        let next_ok = if after_idx >= cmd_upper_backslash.len() {
            true
        } else {
            matches!(
                cmd_upper_backslash.as_bytes()[after_idx],
                b' ' | b'"' | b'\'' | b'\\' | b'&' | b'|'
            )
        };
        if prev_ok && next_ok {
            return true;
        }
    }
    false
}
