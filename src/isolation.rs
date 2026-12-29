use crate::models::{BlockedExecutionEvent, DriveInfo};
use crate::win_ffi::{
    clear_hidden_system_readonly_attributes, enumerate_drives, list_running_processes,
    suspend_and_terminate_process,
};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Exhaustive list of Windows script hosts, loaders, installers, and runtime interpreters
/// that must NEVER execute scripts, DLLs, MSI packages, or registry payloads from an isolated drive.
const INTERPRETER_AND_LOADER_EXES: &[&str] = &[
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
];

/// Processes allowed to inspect files on isolated drives passively (our own PID + Defender engine).
const TRUSTED_SCANNER_EXES: &[&str] = &["mpcmdrun.exe", "msmpeng.exe"];

#[derive(Debug)]
pub struct IsolationState {
    pub auto_isolate_external: bool,
    pub guard_active: bool,
    pub isolated_drives: HashSet<char>,
    pub manually_unlocked_drives: HashSet<char>,
    pub srp_applied_drives: HashSet<char>,
    pub neutralized_autoruns: Vec<String>,
    pub blocked_events: Vec<BlockedExecutionEvent>,
}

impl Default for IsolationState {
    fn default() -> Self {
        Self {
            auto_isolate_external: true,
            guard_active: false,
            isolated_drives: HashSet::new(),
            manually_unlocked_drives: HashSet::new(),
            srp_applied_drives: HashSet::new(),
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

    pub fn system_drive_letter() -> char {
        std::env::var("SystemDrive")
            .ok()
            .and_then(|s| s.chars().next())
            .unwrap_or('C')
            .to_ascii_uppercase()
    }

    /// Deterministically generates a unique GUID key per drive letter for Windows SRP policies
    fn srp_guid_for_drive(letter: char) -> String {
        let hex_byte = format!("{:02X}", letter.to_ascii_uppercase() as u8);
        format!("{{5F555342-464F-5254-5245-5353000000{hex_byte}}}")
    }

    fn apply_srp_disallow_policy(letter: char) -> bool {
        let letter = letter.to_ascii_uppercase();
        let guid = Self::srp_guid_for_drive(letter);
        let base_key = r"HKCU\Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers";
        let rule_key = format!(r"{base_key}\0\Paths\{guid}");
        let drive_target = format!(r"{letter}:\");

        // Ensure TransparentEnabled is set so Windows SRP checks executables & scripts
        let _ = Command::new("reg")
            .args([
                "add",
                base_key,
                "/v",
                "TransparentEnabled",
                "/t",
                "REG_DWORD",
                "/d",
                "1",
                "/f",
            ])
            .output();

        let _ = Command::new("reg")
            .args([
                "add",
                &rule_key,
                "/v",
                "Description",
                "/t",
                "REG_SZ",
                "/d",
                "USB_FORTRESS_ISOLATION_LOCK",
                "/f",
            ])
            .output();

        let _ = Command::new("reg")
            .args([
                "add",
                &rule_key,
                "/v",
                "SaferFlags",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ])
            .output();

        if let Ok(out) = Command::new("reg")
            .args([
                "add",
                &rule_key,
                "/v",
                "ItemData",
                "/t",
                "REG_SZ",
                "/d",
                &drive_target,
                "/f",
            ])
            .output()
        {
            return out.status.success();
        }
        false
    }

    fn remove_srp_disallow_policy(letter: char) {
        let guid = Self::srp_guid_for_drive(letter.to_ascii_uppercase());
        let rule_key = format!(
            r"HKCU\Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers\0\Paths\{guid}"
        );
        let _ = Command::new("reg")
            .args(["delete", &rule_key, "/f"])
            .output();
    }

    pub fn cleanup_all_srp_policies() {
        for b in b'A'..=b'Z' {
            Self::remove_srp_disallow_policy(b as char);
        }
    }

    /// Defangs `autorun.inf` at the root of an isolated volume so Windows Explorer never triggers auto-handlers.
    fn neutralize_autorun_on_drive(letter: char) -> Option<String> {
        let root = format!(r"{}:\", letter.to_ascii_uppercase());
        let autorun_path = Path::new(&root).join("autorun.inf");
        if autorun_path.exists() && autorun_path.is_file() {
            let _ = clear_hidden_system_readonly_attributes(&autorun_path);
            let safe_renamed = Path::new(&root).join("autorun.inf.BLOQUE_PAR_USB_FORTRESS.txt");
            if std::fs::rename(&autorun_path, &safe_renamed).is_ok() {
                return Some(safe_renamed.display().to_string());
            }
        }
        None
    }

    /// Isolates a specific drive letter (blocks all binary, vendor tool, and script execution from it).
    pub fn isolate_drive(&self, letter: char) -> Result<(), String> {
        let letter = letter.to_ascii_uppercase();
        if !letter.is_ascii_alphabetic() {
            return Err("Lettre de lecteur invalide.".to_string());
        }
        if letter == Self::system_drive_letter() {
            return Err(format!(
                "Sécurité : impossible d'isoler le lecteur système Windows ({letter}:\\)."
            ));
        }

        let srp_ok = Self::apply_srp_disallow_policy(letter);
        let autorun_note = Self::neutralize_autorun_on_drive(letter);

        if let Ok(mut st) = self.state.lock() {
            st.manually_unlocked_drives.remove(&letter);
            st.isolated_drives.insert(letter);
            if srp_ok {
                st.srp_applied_drives.insert(letter);
            }
            if let Some(note) = autorun_note {
                st.neutralized_autoruns.push(note);
            }
        }
        Ok(())
    }

    /// Unlocks an isolated drive letter (restores execution rights on that drive).
    pub fn unlock_drive(&self, letter: char) {
        let letter = letter.to_ascii_uppercase();
        Self::remove_srp_disallow_policy(letter);
        if let Ok(mut st) = self.state.lock() {
            st.isolated_drives.remove(&letter);
            st.srp_applied_drives.remove(&letter);
            st.manually_unlocked_drives.insert(letter);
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
        let isolated: Vec<char> = self
            .state
            .lock()
            .map(|s| s.isolated_drives.iter().copied().collect())
            .unwrap_or_default();
        enumerate_drives(&isolated)
    }

    /// Scans mounted drives once and automatically isolates any external/USB drive
    /// unless manually unlocked during this session.
    pub fn sync_drives_once(&self) {
        let current_drives = enumerate_drives(&[]);
        let mut to_lock = Vec::new();

        if let Ok(mut st) = self.state.lock() {
            // Remove drives that were physically unplugged from manual unlock cache
            // so re-plugging a USB drive ALWAYS re-isolates it automatically by default!
            let mounted_set: HashSet<char> = current_drives.iter().map(|d| d.letter).collect();
            st.manually_unlocked_drives
                .retain(|c| mounted_set.contains(c));

            if st.auto_isolate_external {
                for d in &current_drives {
                    if d.is_external_candidate
                        && !st.isolated_drives.contains(&d.letter)
                        && !st.manually_unlocked_drives.contains(&d.letter)
                    {
                        to_lock.push(d.letter);
                    }
                }
            }
        }

        for letter in to_lock {
            let _ = self.isolate_drive(letter);
        }
    }

    /// Starts the real-time execution blocker and USB drive plug-and-play isolation threads.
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

        // Thread 1: Ultra-fast Process & Script Execution Interceptor (35ms loop)
        thread::spawn(move || {
            let mut recently_logged_pids: HashMap<u32, Instant> = HashMap::new();

            while !stop_ref.load(Ordering::Relaxed) {
                let isolated: Vec<char> = {
                    match state_ref.lock() {
                        Ok(st) => st.isolated_drives.iter().copied().collect(),
                        Err(_) => Vec::new(),
                    }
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

                        if let Some((drive_char, reason)) =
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
                                    isolated_drive: format!("{drive_char}:\\"),
                                    reason_fr: reason,
                                    terminated,
                                };
                                eprintln!(
                                    "[BOUCLIER USB FORTRESS] EXECUTION BLOQUEE sur {}:\\ -> {} (PID {}) | {}",
                                    drive_char, ev.process_name, ev.pid, ev.reason_fr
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
                    let mounted_set: HashSet<char> =
                        current_drives.iter().map(|d| d.letter).collect();
                    st.manually_unlocked_drives
                        .retain(|c| mounted_set.contains(c));

                    if st.auto_isolate_external {
                        for d in &current_drives {
                            if d.is_external_candidate
                                && !st.isolated_drives.contains(&d.letter)
                                && !st.manually_unlocked_drives.contains(&d.letter)
                            {
                                newly_detected.push(d.letter);
                            }
                        }
                    }
                }

                for letter in newly_detected {
                    let srp_ok = Self::apply_srp_disallow_policy(letter);
                    let autorun_note = Self::neutralize_autorun_on_drive(letter);
                    if let Ok(mut st) = mgr_state.lock() {
                        st.isolated_drives.insert(letter);
                        if srp_ok {
                            st.srp_applied_drives.insert(letter);
                        }
                        if let Some(note) = autorun_note {
                            st.neutralized_autoruns.push(note);
                        }
                    }
                    eprintln!(
                        "[BOUCLIER USB FORTRESS] Nouveau support externe detecte ({}:\\) -> ISOLE AUTOMATIQUEMENT PAR DEFAUT.",
                        letter
                    );
                }

                thread::sleep(Duration::from_millis(300));
            }
        });
    }

    pub fn stop_and_cleanup(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let drives_to_clean: Vec<char> = self
            .state
            .lock()
            .map(|st| st.srp_applied_drives.iter().copied().collect())
            .unwrap_or_default();
        for letter in drives_to_clean {
            Self::remove_srp_disallow_policy(letter);
        }
    }
}

impl Drop for IsolationManager {
    fn drop(&mut self) {
        self.stop_and_cleanup();
    }
}

/// Pure function (unit-testable!) determining whether a running process violates drive isolation.
pub fn check_process_violates_isolation(
    exe_name_lower: &str,
    full_image_path: &str,
    command_line: &str,
    isolated_drives: &[char],
) -> Option<(char, String)> {
    let img_norm = full_image_path.replace('/', "\\").to_ascii_uppercase();
    let cmd_norm = command_line.replace('/', "\\").to_ascii_uppercase();

    for &raw_letter in isolated_drives {
        let letter = raw_letter.to_ascii_uppercase();
        let prefix_std = format!("{letter}:\\");
        let prefix_unc = format!("\\\\?\\{letter}:\\");
        let prefix_nt = format!("\\??\\{letter}:\\");

        // 1. Direct execution of ANY binary located on the isolated drive
        // (including vendor embedded tools like SamsungPortableSSD_Setup_Win_1.0.exe!)
        if img_norm.starts_with(&prefix_std)
            || img_norm.starts_with(&prefix_unc)
            || img_norm.starts_with(&prefix_nt)
        {
            let reason = if img_norm.contains("SAMSUNG")
                || img_norm.contains("SANDISK")
                || img_norm.contains("WD")
                || img_norm.contains("SEAGATE")
                || img_norm.contains("TOSHIBA")
            {
                format!(
                    "Logiciel embarqué du support bloqué ({}) sur le lecteur isolé {letter}:\\",
                    exe_name_lower
                )
            } else {
                format!(
                    "Exécution directe d'un programme bloquée depuis le lecteur isolé {letter}:\\"
                )
            };
            return Some((letter, reason));
        }

        // 2. Execution of any script, DLL, MSI, HTA, REG, or payload on the isolated drive via a system interpreter/loader
        if INTERPRETER_AND_LOADER_EXES.contains(&exe_name_lower) && path_referenced_in_cmdline(&cmd_norm, letter) {
            return Some((
                letter,
                format!(
                    "Exécution de script / charge utile via '{}' ciblant le lecteur isolé {letter}:\\ bloquée",
                    exe_name_lower
                ),
            ));
        }
    }
    None
}

/// Checks if a command line references `X:\` or `X:` as a path token.
pub fn path_referenced_in_cmdline(cmd_upper_backslash: &str, drive_letter_upper: char) -> bool {
    let needle_slash = format!("{drive_letter_upper}:\\");
    if cmd_upper_backslash.contains(&needle_slash) {
        return true;
    }
    // Also catch bare `E:` at word boundary (e.g. `cmd /c E: &&autorun.bat`)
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
