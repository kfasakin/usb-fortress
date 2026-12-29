use crate::analyzer::{scan_directory_with_progress, ScanOptions};
use crate::isolation::IsolationManager;
use crate::models::{
    DriveInfo, DriveScanSummary, FileAnalysisReport, IsolationLevel, LedgerActionState,
    QuarantineEntry, ReplaceabilityTier, SignatureStatus, ThreatVerdict,
};
use crate::platform::{av_engine_label, default_scan_hint, is_protected_system_mount, open_in_file_manager};
use crate::report::export_reports;
use crate::sanitizer::{replace_with_clean_file, sanitize_file, VaultManager};
use crate::theme::{
    action_button, apply_fortress_theme, build_app_icon, card_frame, draw_animated_shield_brand,
    format_bytes_fr, kpi_metric_card, meter_bar, section_heading, sidebar_nav_button, status_pill,
    sub_card_frame, toggle_switch, with_alpha, ButtonVariant, NavIcon, ACCENT_BLUE, ACCENT_CYAN,
    BG_CANVAS, BG_CARD, BG_ELEVATED, BG_INPUT, BG_SELECTED, BG_SIDEBAR, BG_TOPBAR, BORDER_SUBTLE,
    STATUS_DANGER, STATUS_PURPLE, STATUS_SAFE, STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY,
};
use eframe::egui::{
    self, Color32, Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Ui, Vec2,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    DrivesAndShield,
    ForensicScanner,
    VaultAndReplacement,
    RealtimeLog,
    ReportsAndAbout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanFilter {
    AllFlagged,
    InfectedOnly,
    CracksAndRiskware,
    Sanitizable,
    AutoReplaceable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultFilter {
    All,
    InVault,
    Sanitized,
    Replaced,
    DeletedHistory,
}

#[derive(Debug, Clone, Default)]
struct LiveScanProgress {
    running: bool,
    target: String,
    files_scanned: usize,
    flagged_so_far: usize,
    current_file: String,
}

#[derive(Debug, Clone)]
struct ToastNotice {
    message: String,
    color: Color32,
    created_at: Instant,
}

pub struct FortressDesktopApp {
    isolation: Arc<IsolationManager>,
    vault: Arc<VaultManager>,
    active_tab: ActiveTab,

    // Cached drive snapshot refreshed every 500ms
    cached_drives: Vec<DriveInfo>,
    last_drive_poll: Instant,

    // Scanner state
    scan_target_input: String,
    scan_use_defender: bool,
    scan_filter: ScanFilter,
    scan_search_query: String,
    selected_scan_path: Option<String>,
    scan_progress: Arc<Mutex<LiveScanProgress>>,
    scan_cancel_flag: Arc<AtomicBool>,
    last_scan: Arc<Mutex<Option<DriveScanSummary>>>,

    // Vault & Ledger state
    vault_filter: VaultFilter,
    vault_search_query: String,

    // Background worker feedback (for Sanitize / Replace / Export operations)
    busy_task_label: Arc<Mutex<Option<String>>>,
    toast_queue: Arc<Mutex<Option<ToastNotice>>>,
}

impl FortressDesktopApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        isolation: Arc<IsolationManager>,
        vault: Arc<VaultManager>,
    ) -> Self {
        apply_fortress_theme(&cc.egui_ctx);

        let drives = isolation.get_drives_snapshot();
        let default_scan_path = drives
            .iter()
            .find(|d| d.is_isolated || d.is_external_candidate)
            .map(|d| d.root_path.clone())
            .unwrap_or_else(|| default_scan_hint().to_string());

        Self {
            isolation,
            vault,
            active_tab: ActiveTab::DrivesAndShield,
            cached_drives: drives,
            last_drive_poll: Instant::now(),
            scan_target_input: default_scan_path,
            scan_use_defender: true,
            scan_filter: ScanFilter::AllFlagged,
            scan_search_query: String::new(),
            selected_scan_path: None,
            scan_progress: Arc::new(Mutex::new(LiveScanProgress::default())),
            scan_cancel_flag: Arc::new(AtomicBool::new(false)),
            last_scan: Arc::new(Mutex::new(None)),
            vault_filter: VaultFilter::All,
            vault_search_query: String::new(),
            busy_task_label: Arc::new(Mutex::new(None)),
            toast_queue: Arc::new(Mutex::new(None)),
        }
    }

    fn push_toast(&self, msg: impl Into<String>, color: Color32) {
        if let Ok(mut t) = self.toast_queue.lock() {
            *t = Some(ToastNotice {
                message: msg.into(),
                color,
                created_at: Instant::now(),
            });
        }
    }

    fn trigger_deep_scan(&mut self, ctx: egui::Context, path_str: String) {
        let is_running = self
            .scan_progress
            .lock()
            .map(|p| p.running)
            .unwrap_or(false);
        if is_running {
            self.push_toast("Une analyse forensique est déjà en cours.", STATUS_WARN);
            return;
        }

        let target_path = PathBuf::from(path_str.trim());
        if !target_path.exists() {
            self.push_toast(
                format!("Chemin introuvable : {}", target_path.display()),
                STATUS_DANGER,
            );
            return;
        }

        // Automatically isolate the target drive/mount if it isn't a protected system volume!
        let matching_mount = self
            .cached_drives
            .iter()
            .find(|d| !d.is_system_drive && path_str.starts_with(&d.mount_id))
            .map(|d| d.mount_id.clone());
        if let Some(mount_id) = matching_mount {
            let _ = self.isolation.isolate_mount(&mount_id);
            self.cached_drives = self.isolation.get_drives_snapshot();
        } else if let Some(first_ch) = path_str.chars().next() {
            if path_str.chars().nth(1) == Some(':') {
                let candidate = format!("{}:\\", first_ch.to_ascii_uppercase());
                if !is_protected_system_mount(&candidate) {
                    let _ = self.isolation.isolate_mount(&candidate);
                    self.cached_drives = self.isolation.get_drives_snapshot();
                }
            }
        }

        self.scan_target_input = target_path.display().to_string();
        self.active_tab = ActiveTab::ForensicScanner;
        self.scan_cancel_flag.store(false, Ordering::SeqCst);

        if let Ok(mut prog) = self.scan_progress.lock() {
            prog.running = true;
            prog.target = self.scan_target_input.clone();
            prog.files_scanned = 0;
            prog.flagged_so_far = 0;
            prog.current_file = "Initialisation du pipeline forensique...".to_string();
        }

        let prog_ref = Arc::clone(&self.scan_progress);
        let cancel_ref = Arc::clone(&self.scan_cancel_flag);
        let last_scan_ref = Arc::clone(&self.last_scan);
        let toast_ref = Arc::clone(&self.toast_queue);
        let use_def = self.scan_use_defender;

        thread::spawn(move || {
            let opts = ScanOptions {
                use_defender_cli: use_def,
                compute_hashes_for_all: false,
                inspect_zip_contents: true,
            };

            let mut last_ui_tick = Instant::now();
            let summary =
                scan_directory_with_progress(&target_path, opts, &cancel_ref, |count, flagged, cur| {
                    if count == 1 || last_ui_tick.elapsed() >= Duration::from_millis(45) {
                        if let Ok(mut p) = prog_ref.lock() {
                            p.files_scanned = count;
                            p.flagged_so_far = flagged;
                            p.current_file = cur.to_string();
                        }
                        ctx.request_repaint();
                        last_ui_tick = Instant::now();
                    }
                });

            let total = summary.total_files_scanned;
            let flagged_total = summary.flagged_reports.len();

            if let Ok(mut ls) = last_scan_ref.lock() {
                *ls = Some(summary);
            }
            if let Ok(mut p) = prog_ref.lock() {
                p.running = false;
            }
            if let Ok(mut t) = toast_ref.lock() {
                *t = Some(ToastNotice {
                    message: format!(
                        "Analyse terminée : {total} fichier(s) inspecté(s), {flagged_total} élément(s) signalé(s)."
                    ),
                    color: if flagged_total == 0 {
                        STATUS_SAFE
                    } else {
                        STATUS_WARN
                    },
                    created_at: Instant::now(),
                });
            }
            ctx.request_repaint();
        });
    }

    fn run_async_sanitize(&self, ctx: egui::Context, file_path: String) {
        if self
            .busy_task_label
            .lock()
            .map(|b| b.is_some())
            .unwrap_or(false)
        {
            return;
        }
        if let Ok(mut b) = self.busy_task_label.lock() {
            *b = Some(format!("Assainissement chirurgical de {file_path} ..."));
        }

        let vault = Arc::clone(&self.vault);
        let last_scan = Arc::clone(&self.last_scan);
        let busy = Arc::clone(&self.busy_task_label);
        let toast = Arc::clone(&self.toast_queue);

        thread::spawn(move || {
            let outcome = sanitize_file(Path::new(&file_path), &vault);
            if outcome.success {
                if let Ok(mut opt) = last_scan.lock() {
                    if let Some(ref mut s) = *opt {
                        s.flagged_reports
                            .retain(|r| !r.path.eq_ignore_ascii_case(&file_path));
                    }
                }
            }
            if let Ok(mut b) = busy.lock() {
                *b = None;
            }
            if let Ok(mut t) = toast.lock() {
                *t = Some(ToastNotice {
                    message: outcome.summary_fr,
                    color: if outcome.success {
                        STATUS_PURPLE
                    } else {
                        STATUS_DANGER
                    },
                    created_at: Instant::now(),
                });
            }
            ctx.request_repaint();
        });
    }

    fn run_async_replace(
        &self,
        ctx: egui::Context,
        target_or_id: String,
        explicit_donor: Option<PathBuf>,
    ) {
        if self
            .busy_task_label
            .lock()
            .map(|b| b.is_some())
            .unwrap_or(false)
        {
            return;
        }
        if let Ok(mut b) = self.busy_task_label.lock() {
            *b = Some("Recherche et vérification d'une version saine officielle (Signée / WinGet)...".to_string());
        }

        let vault = Arc::clone(&self.vault);
        let last_scan = Arc::clone(&self.last_scan);
        let busy = Arc::clone(&self.busy_task_label);
        let toast = Arc::clone(&self.toast_queue);

        thread::spawn(move || {
            let outcome = replace_with_clean_file(&target_or_id, &vault, explicit_donor.as_deref());
            if outcome.success {
                if let Ok(mut opt) = last_scan.lock() {
                    if let Some(ref mut s) = *opt {
                        s.flagged_reports
                            .retain(|r| !r.path.eq_ignore_ascii_case(&target_or_id));
                    }
                }
            }
            if let Ok(mut b) = busy.lock() {
                *b = None;
            }
            if let Ok(mut t) = toast.lock() {
                *t = Some(ToastNotice {
                    message: outcome.summary_fr,
                    color: if outcome.success {
                        STATUS_SAFE
                    } else {
                        STATUS_WARN
                    },
                    created_at: Instant::now(),
                });
            }
            ctx.request_repaint();
        });
    }

    fn quarantine_immediately(&mut self, report: &FileAnalysisReport) {
        match self.vault.quarantine_from_report(
            report,
            true,
            LedgerActionState::QuarantinedInVault,
            "Isolé dans le coffre chiffré AEAD depuis l'application bureau USB Fortress.".to_string(),
        ) {
            Ok(entry) => {
                if let Ok(mut opt) = self.last_scan.lock() {
                    if let Some(ref mut s) = *opt {
                        s.flagged_reports
                            .retain(|r| !r.path.eq_ignore_ascii_case(&report.path));
                    }
                }
                if self.selected_scan_path.as_deref() == Some(&report.path) {
                    self.selected_scan_path = None;
                }
                self.push_toast(
                    format!("« {} » isolé avec succès dans le coffre chiffré.", entry.file_name),
                    STATUS_SAFE,
                );
            }
            Err(e) => self.push_toast(e, STATUS_DANGER),
        }
    }

    // ========================================================================
    // VIEW 1: SUPPORTS DE STOCKAGE & ISOLATION PAR DEFAUT
    // ========================================================================
    fn render_drives_view(&mut self, ui: &mut Ui) {
        let egui_ctx = ui.ctx().clone();
        section_heading(
            ui,
            "Supports de Stockage & Verrouillage d'Exécution",
            "Tout périphérique externe (clé USB, carte SD, SSD NVMe USB comme Samsung T7) est isolé dès son branchement.",
        );

        let isolated_count = self.cached_drives.iter().filter(|d| d.is_isolated).count();
        let degraded_count = self
            .cached_drives
            .iter()
            .filter(|d| matches!(d.isolation_level, IsolationLevel::WatchdogOnly(_)))
            .count();
        let blocked_events = self
            .isolation
            .state
            .lock()
            .map(|s| s.blocked_events.clone())
            .unwrap_or_default();
        let ledger_len = self.vault.list_entries().len();

        // Top KPI Row
        let avail_w = ui.available_width();
        let card_w = ((avail_w - 24.0) / 4.0).max(150.0);
        ui.horizontal_wrapped(|ui| {
            kpi_metric_card(
                ui,
                card_w,
                "Volumes Détectés",
                &self.cached_drives.len().to_string(),
                "Internes & externes",
                ACCENT_CYAN,
            );
            kpi_metric_card(
                ui,
                card_w,
                "Supports Isolés",
                &isolated_count.to_string(),
                if degraded_count > 0 {
                    "Dont mode dégradé (sentinelle seule)"
                } else {
                    "Verrou OS + sentinelle active"
                },
                if degraded_count > 0 {
                    STATUS_WARN
                } else if isolated_count > 0 {
                    STATUS_DANGER
                } else {
                    STATUS_SAFE
                },
            );
            kpi_metric_card(
                ui,
                card_w,
                "Exécutions Interceptées",
                &blocked_events.len().to_string(),
                "Programmes, outils SSD & scripts",
                if blocked_events.is_empty() {
                    STATUS_SAFE
                } else {
                    STATUS_WARN
                },
            );
            kpi_metric_card(
                ui,
                card_w,
                "Inventaire & Coffre Chiffré",
                &ledger_len.to_string(),
                "Fichiers suivis / remplacés",
                STATUS_PURPLE,
            );
        });

        ui.add_space(12.0);

        // Protection Architecture Callout Banner
        let defense_summary = if cfg!(target_os = "linux") {
            "1. Verrouillage noyau noexec (en root) & neutralisation autorun.inf/autorun.sh  •  \
             2. Surveillance processus & scripts (~35 ms, best-effort : sh, bash, python, node, wine, ld-linux)  •  \
             3. Mode dégradé signalé explicitement si le verrouillage OS échoue"
        } else {
            "1. Verrouillage SRP Windows & neutralisation autorun.inf  •  \
             2. Surveillance processus & scripts (~35 ms, best-effort : PowerShell, CMD, VBS, LNK, Regedit, Rundll32)  •  \
             3. Mode dégradé signalé explicitement si la règle SRP échoue"
        };
        sub_card_frame(with_alpha(ACCENT_CYAN, 95), Color32::from_rgb(13, 25, 46)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                status_pill(ui, "Triple Défense Active", ACCENT_CYAN, true);
                ui.label(RichText::new(defense_summary).size(12.0).color(TEXT_SECONDARY));
            });
        });

        ui.add_space(14.0);

        // Responsive Grid of Drive Cards
        let cols = if avail_w >= 960.0 {
            3
        } else if avail_w >= 600.0 {
            2
        } else {
            1
        };
        let drive_card_w = ((avail_w - ((cols - 1) as f32 * 12.0)) / cols as f32).max(260.0);

        let drives_snapshot = self.cached_drives.clone();
        let mut scan_to_start: Option<String> = None;

        egui::Grid::new("drives_grid")
            .num_columns(cols)
            .spacing(Vec2::new(12.0, 12.0))
            .show(ui, |ui| {
                for (idx, d) in drives_snapshot.iter().enumerate() {
                    let border_col = if d.is_isolated {
                        with_alpha(STATUS_DANGER, 185)
                    } else if d.is_external_candidate {
                        with_alpha(STATUS_WARN, 150)
                    } else {
                        BORDER_SUBTLE
                    };
                    let fill_col = if d.is_isolated {
                        Color32::from_rgb(27, 18, 31)
                    } else {
                        BG_CARD
                    };

                    ui.allocate_ui_with_layout(
                        Vec2::new(drive_card_w, 168.0),
                        Layout::top_down(egui::Align::Min),
                        |ui| {
                            sub_card_frame(border_col, fill_col).show(ui, |ui| {
                                ui.set_min_width((drive_card_w - 28.0).max(200.0));
                                ui.horizontal(|ui| {
                                    let label = if d.volume_label.is_empty() {
                                        "Volume Local"
                                    } else {
                                        &d.volume_label
                                    };
                                    ui.label(
                                        RichText::new(format!("{}  {}", d.root_path, label))
                                            .size(15.5)
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.with_layout(
                                        Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let bus_col = if d.is_external_candidate {
                                                ACCENT_CYAN
                                            } else {
                                                TEXT_SECONDARY
                                            };
                                            status_pill(ui, d.bus_kind.label_fr(), bus_col, false);
                                        },
                                    );
                                });

                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    match &d.isolation_level {
                                        IsolationLevel::OsAndWatchdog => {
                                            status_pill(
                                                ui,
                                                "ISOLÉ • VERROU OS + SENTINELLE",
                                                STATUS_DANGER,
                                                true,
                                            );
                                        }
                                        IsolationLevel::WatchdogOnly(_) => {
                                            status_pill(
                                                ui,
                                                "MODE DÉGRADÉ • SENTINELLE SEULE",
                                                STATUS_WARN,
                                                true,
                                            );
                                        }
                                        IsolationLevel::NotIsolated if d.is_system_drive => {
                                            let sys_label = if cfg!(target_os = "linux") {
                                                "Volume Système Linux"
                                            } else {
                                                "Système Windows Protégé"
                                            };
                                            status_pill(ui, sys_label, STATUS_SAFE, true);
                                        }
                                        IsolationLevel::NotIsolated => {
                                            status_pill(
                                                ui,
                                                "Exécution Autorisée",
                                                STATUS_SAFE,
                                                false,
                                            );
                                        }
                                    }
                                    ui.label(
                                        RichText::new(format!("• {}", d.file_system))
                                            .size(12.0)
                                            .color(TEXT_MUTED),
                                    );
                                });
                                if let IsolationLevel::WatchdogOnly(ref reason) = d.isolation_level {
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(format!("Verrou OS inactif : {reason}"))
                                            .size(11.0)
                                            .color(STATUS_WARN),
                                    );
                                }

                                ui.add_space(10.0);
                                let used = d.total_bytes.saturating_sub(d.free_bytes);
                                let ratio = if d.total_bytes > 0 {
                                    used as f32 / d.total_bytes as f32
                                } else {
                                    0.0
                                };
                                meter_bar(
                                    ui,
                                    ratio,
                                    if ratio > 0.90 {
                                        STATUS_WARN
                                    } else {
                                        ACCENT_BLUE
                                    },
                                    7.0,
                                );
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Utilisé : {} / {}  (Libre : {})",
                                        format_bytes_fr(used),
                                        format_bytes_fr(d.total_bytes),
                                        format_bytes_fr(d.free_bytes)
                                    ))
                                    .size(11.5)
                                    .color(TEXT_SECONDARY),
                                );

                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    if action_button(
                                        ui,
                                        "Analyser ce support",
                                        ButtonVariant::Primary,
                                    ) {
                                        scan_to_start = Some(d.root_path.clone());
                                    }

                                    if !d.is_system_drive {
                                        if d.is_isolated {
                                            if action_button(
                                                ui,
                                                "Déverrouiller",
                                                ButtonVariant::Subtle,
                                            ) {
                                                self.isolation.unlock_mount(&d.mount_id);
                                                self.cached_drives =
                                                    self.isolation.get_drives_snapshot();
                                                self.push_toast(
                                                    format!(
                                                        "Volume {} déverrouillé temporairement pour cette session.",
                                                        d.mount_id
                                                    ),
                                                    STATUS_WARN,
                                                );
                                            }
                                        } else if action_button(
                                            ui,
                                            "Isoler maintenant",
                                            ButtonVariant::CrimsonDanger,
                                        ) {
                                            match self.isolation.isolate_mount_with_level(&d.mount_id) {
                                                Ok((_, IsolationLevel::OsAndWatchdog)) => {
                                                    self.cached_drives =
                                                        self.isolation.get_drives_snapshot();
                                                    self.push_toast(
                                                        format!(
                                                            "Volume {} isolé (verrouillage OS + sentinelle).",
                                                            d.mount_id
                                                        ),
                                                        STATUS_DANGER,
                                                    );
                                                }
                                                Ok((_, IsolationLevel::WatchdogOnly(reason))) => {
                                                    self.cached_drives =
                                                        self.isolation.get_drives_snapshot();
                                                    self.push_toast(
                                                        format!(
                                                            "Mode dégradé sur {} (sentinelle seule) : {reason}",
                                                            d.mount_id
                                                        ),
                                                        STATUS_WARN,
                                                    );
                                                }
                                                Ok((_, IsolationLevel::NotIsolated)) => {
                                                    self.cached_drives =
                                                        self.isolation.get_drives_snapshot();
                                                }
                                                Err(e) => self.push_toast(e, STATUS_DANGER),
                                            }
                                        }
                                    }
                                });
                            });
                        },
                    );

                    if (idx + 1) % cols == 0 {
                        ui.end_row();
                    }
                }
            });

        if let Some(target) = scan_to_start {
            self.trigger_deep_scan(egui_ctx, target);
        }

        // Recent blocked execution attempts preview
        ui.add_space(18.0);
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Dernières Tentatives d'Exécution Interceptées")
                        .size(15.0)
                        .strong(),
                );
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    if action_button(ui, "Ouvrir le journal complet", ButtonVariant::Subtle) {
                        self.active_tab = ActiveTab::RealtimeLog;
                    }
                });
            });
            ui.add_space(6.0);

            if blocked_events.is_empty() {
                ui.label(
                    RichText::new(
                        "Aucune tentative d'exécution non autorisée détectée. Dès qu'un programme, un logiciel embarqué sur SSD ou un script tentera de se lancer depuis un support isolé, il sera bloqué ici.",
                    )
                    .size(12.5)
                    .color(TEXT_MUTED),
                );
            } else {
                for ev in blocked_events.iter().take(4) {
                    sub_card_frame(
                        with_alpha(STATUS_DANGER, 100),
                        Color32::from_rgb(28, 17, 27),
                    )
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            status_pill(ui, "BLOQUÉ", STATUS_DANGER, true);
                            ui.label(
                                RichText::new(format!(
                                    "{} (PID {}) sur {}",
                                    ev.process_name, ev.pid, ev.isolated_drive
                                ))
                                .strong(),
                            );
                            ui.label(
                                RichText::new(format!("• {}", ev.reason_fr))
                                    .color(Color32::from_rgb(252, 165, 165)),
                            );
                        });
                    });
                    ui.add_space(4.0);
                }
            }
        });
    }

    // ========================================================================
    // VIEW 2: ANALYSEUR FORENSIQUE MULTI-COUCHES & INSPECTEUR DETAILLE
    // ========================================================================
    fn render_forensic_scanner_view(&mut self, ui: &mut Ui) {
        let egui_ctx = ui.ctx().clone();
        section_heading(
            ui,
            "Analyse Forensique Multi-Couches (7 Étapes)",
            "Inspection passive en lecture seule : Authenticode, en-têtes PE & heuristiques Floxif, entropie de Shannon, scripts, raccourcis .LNK, flux NTFS ADS et intérieur des archives .ZIP en RAM.",
        );

        let prog = self
            .scan_progress
            .lock()
            .map(|p| p.clone())
            .unwrap_or_default();

        // Target Selector Card
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Cible :").strong());
                let resp = ui.add_sized(
                    Vec2::new(340.0, 29.0),
                    egui::TextEdit::singleline(&mut self.scan_target_input)
                        .hint_text(format!("Ex: {} ou chemin d'un dossier / fichier...", default_scan_hint())),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    let target = self.scan_target_input.clone();
                    self.trigger_deep_scan(egui_ctx.clone(), target);
                }

                if action_button(ui, "Dossier...", ButtonVariant::Subtle) {
                    if let Some(folder) = rfd::FileDialog::new()
                        .set_title("Choisir un lecteur ou dossier à analyser")
                        .pick_folder()
                    {
                        self.scan_target_input = folder.display().to_string();
                    }
                }
                if action_button(ui, "Fichier...", ButtonVariant::Subtle) {
                    if let Some(file) = rfd::FileDialog::new()
                        .set_title("Choisir un fichier précis à inspecter")
                        .pick_file()
                    {
                        self.scan_target_input = file.display().to_string();
                    }
                }

                ui.add_space(6.0);
                toggle_switch(ui, &mut self.scan_use_defender, "defender_cli_toggle");
                ui.label(RichText::new(av_engine_label()).size(12.5).color(TEXT_SECONDARY));

                ui.add_space(8.0);
                if prog.running {
                    if action_button(ui, "Stopper l'analyse", ButtonVariant::CrimsonDanger) {
                        self.scan_cancel_flag.store(true, Ordering::SeqCst);
                    }
                } else if action_button(ui, "Lancer l'Analyse Approfondie", ButtonVariant::Primary) {
                    let target = self.scan_target_input.clone();
                    self.trigger_deep_scan(egui_ctx.clone(), target);
                }
            });

            // Quick drive shortcut pills
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Accès rapide :").size(12.0).color(TEXT_MUTED));
                let drives = self.cached_drives.clone();
                for d in drives {
                    let tag = if d.is_isolated {
                        format!("{} [ISOLÉ]", d.root_path)
                    } else {
                        d.root_path.clone()
                    };
                    if action_button(ui, &tag, ButtonVariant::Subtle) {
                        self.scan_target_input = d.root_path;
                    }
                }
            });

            if prog.running {
                ui.add_space(10.0);
                sub_card_frame(ACCENT_CYAN, BG_INPUT).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new(format!(
                                "Inspection en cours : {} fichiers analysés ({} signalés)",
                                prog.files_scanned, prog.flagged_so_far
                            ))
                            .strong()
                            .color(ACCENT_CYAN),
                        );
                    });
                    ui.label(
                        RichText::new(&prog.current_file)
                            .monospace()
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                });
            }
        });

        ui.add_space(10.0);

        let scan_opt = self.last_scan.lock().ok().and_then(|s| s.clone());
        let Some(summary) = scan_opt else {
            card_frame().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(28.0);
                    ui.label(
                        RichText::new("Aucune analyse chargée pour le moment")
                            .size(16.0)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Sélectionnez un support isolé (ex: {}) ou un dossier ci-dessus pour inspecter chaque fichier sans aucun risque d'exécution.",
                            default_scan_hint()
                        ))
                        .color(TEXT_SECONDARY),
                    );
                    ui.add_space(28.0);
                });
            });
            return;
        };

        // Summary KPI Bar
        let avail_w = ui.available_width();
        let kw = ((avail_w - 24.0) / 4.0).max(140.0);
        ui.horizontal_wrapped(|ui| {
            kpi_metric_card(
                ui,
                kw,
                "Fichiers Inspectés",
                &summary.total_files_scanned.to_string(),
                &summary.target_path,
                ACCENT_CYAN,
            );
            kpi_metric_card(
                ui,
                kw,
                "Fichiers Sains",
                &summary.clean_count.to_string(),
                "Intègres / Signés",
                STATUS_SAFE,
            );
            kpi_metric_card(
                ui,
                kw,
                "Infectés / Malveillants",
                &summary.infected_count.to_string(),
                "Action immédiate requise",
                if summary.infected_count > 0 {
                    STATUS_DANGER
                } else {
                    STATUS_SAFE
                },
            );
            kpi_metric_card(
                ui,
                kw,
                "Cracks / Suspects",
                &(summary.riskware_count + summary.suspicious_count).to_string(),
                "Repacks, HackTools & alertes",
                if summary.riskware_count + summary.suspicious_count > 0 {
                    STATUS_WARN
                } else {
                    STATUS_SAFE
                },
            );
        });

        ui.add_space(10.0);

        // Filter & Search bar
        ui.horizontal_wrapped(|ui| {
            ui.add_sized(
                Vec2::new(230.0, 28.0),
                egui::TextEdit::singleline(&mut self.scan_search_query)
                    .hint_text("Filtrer par nom ou menace..."),
            );
            for (flt, lbl) in [
                (ScanFilter::AllFlagged, "Tous signalés"),
                (ScanFilter::InfectedOnly, "Infectés"),
                (ScanFilter::CracksAndRiskware, "Cracks & Suspects"),
                (ScanFilter::Sanitizable, "Assainissables"),
                (ScanFilter::AutoReplaceable, "Remplaçables"),
            ] {
                let variant = if self.scan_filter == flt {
                    ButtonVariant::Primary
                } else {
                    ButtonVariant::Subtle
                };
                if action_button(ui, lbl, variant) {
                    self.scan_filter = flt;
                }
            }
        });

        ui.add_space(8.0);

        let q_lower = self.scan_search_query.trim().to_ascii_lowercase();
        let filtered: Vec<FileAnalysisReport> = summary
            .flagged_reports
            .iter()
            .filter(|r| match self.scan_filter {
                ScanFilter::AllFlagged => true,
                ScanFilter::InfectedOnly => r.verdict == ThreatVerdict::InfectedOrMalicious,
                ScanFilter::CracksAndRiskware => {
                    matches!(
                        r.verdict,
                        ThreatVerdict::RiskwareOrCrack | ThreatVerdict::Suspicious
                    )
                }
                ScanFilter::Sanitizable => r.can_sanitize_surgically,
                ScanFilter::AutoReplaceable => r.can_auto_replace,
            })
            .filter(|r| {
                if q_lower.is_empty() {
                    true
                } else {
                    r.file_name.to_ascii_lowercase().contains(&q_lower)
                        || r.path.to_ascii_lowercase().contains(&q_lower)
                        || r.software_info
                            .display_name
                            .to_ascii_lowercase()
                            .contains(&q_lower)
                }
            })
            .cloned()
            .collect();

        if filtered.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("Aucun fichier ne correspond à ce filtre — votre sélection est propre !")
                        .color(STATUS_SAFE)
                        .strong(),
                );
            });
            return;
        }

        // Auto-select first item if current selection is absent
        if self
            .selected_scan_path
            .as_ref()
            .map(|sel| !filtered.iter().any(|f| &f.path == sel))
            .unwrap_or(true)
        {
            self.selected_scan_path = Some(filtered[0].path.clone());
        }

        let selected_report = self
            .selected_scan_path
            .as_ref()
            .and_then(|sel| filtered.iter().find(|r| &r.path == sel))
            .cloned();

        // Master-Detail Two-Column Split inside remaining area
        let total_w = ui.available_width();
        let list_w = (total_w * 0.43).clamp(290.0, 540.0);
        let detail_w = (total_w - list_w - 14.0).max(320.0);
        let rem_h = ui.available_height().max(340.0);

        ui.horizontal_top(|ui| {
            // LEFT MASTER PANE: Flagged files list
            ui.allocate_ui_with_layout(
                Vec2::new(list_w, rem_h),
                Layout::top_down(egui::Align::Min),
                |ui| {
                    card_frame().show(ui, |ui| {
                        ui.set_width(list_w - 32.0);
                        ui.label(
                            RichText::new(format!("Éléments Signalés ({})", filtered.len()))
                                .size(14.0)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        ScrollArea::vertical()
                            .id_salt("scan_master_scroll")
                            .max_height(rem_h - 68.0)
                            .show(ui, |ui| {
                                for item in &filtered {
                                    let is_sel = self.selected_scan_path.as_deref()
                                        == Some(item.path.as_str());
                                    let v_col = verdict_color(item.verdict);
                                    let bg = if is_sel { BG_SELECTED } else { BG_ELEVATED };
                                    let border = if is_sel { ACCENT_CYAN } else { BORDER_SUBTLE };

                                    let resp = sub_card_frame(border, bg).show(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(&item.file_name)
                                                    .strong()
                                                    .color(Color32::WHITE),
                                            );
                                            ui.with_layout(
                                                Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    status_pill(
                                                        ui,
                                                        item.verdict.label_fr(),
                                                        v_col,
                                                        false,
                                                    );
                                                },
                                            );
                                        });
                                        ui.label(
                                            RichText::new(&item.software_info.display_name)
                                                .size(12.0)
                                                .color(ACCENT_CYAN),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "Score {}/100 • {} • {}",
                                                item.risk_score,
                                                format_bytes_fr(item.size_bytes),
                                                item.detected_magic
                                            ))
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                        );
                                    });
                                    let click_resp = ui.interact(
                                        resp.response.rect,
                                        ui.scope_id().with(&item.path),
                                        Sense::click(),
                                    );
                                    if click_resp.hovered() {
                                        ui.ctx()
                                            .set_cursor_icon(egui::CursorIcon::PointingHand);
                                    }
                                    if click_resp.clicked() {
                                        self.selected_scan_path = Some(item.path.clone());
                                    }
                                    ui.add_space(5.0);
                                }
                            });
                    });
                },
            );

            ui.add_space(6.0);

            // RIGHT DETAIL PANE: Deep Forensic Inspector
            ui.allocate_ui_with_layout(
                Vec2::new(detail_w, rem_h),
                Layout::top_down(egui::Align::Min),
                |ui| {
                    if let Some(rep) = selected_report {
                        self.render_forensic_inspector_card(ui, &rep, detail_w, rem_h);
                    }
                },
            );
        });
    }

    fn render_forensic_inspector_card(
        &mut self,
        ui: &mut Ui,
        rep: &FileAnalysisReport,
        width: f32,
        height: f32,
    ) {
        let egui_ctx = ui.ctx().clone();
        card_frame().show(ui, |ui| {
            ui.set_width((width - 34.0).max(260.0));
            ScrollArea::vertical()
                .id_salt("forensic_detail_scroll")
                .max_height(height - 36.0)
                .show(ui, |ui| {
                    // Header + Verdict
                    ui.horizontal_wrapped(|ui| {
                        status_pill(ui, rep.verdict.label_fr(), verdict_color(rep.verdict), true);
                        status_pill(
                            ui,
                            &format!("Score Risque : {}/100", rep.risk_score),
                            if rep.risk_score >= 80 {
                                STATUS_DANGER
                            } else {
                                STATUS_WARN
                            },
                            false,
                        );
                        if rep.can_sanitize_surgically {
                            status_pill(ui, "Assainissement Chirurgical Possible", STATUS_PURPLE, false);
                        }
                    });
                    ui.add_space(4.0);
                    ui.label(RichText::new(&rep.file_name).size(17.5).strong());
                    ui.label(
                        RichText::new(&rep.path)
                            .monospace()
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );

                    ui.add_space(10.0);

                    // Action Buttons Toolbar
                    ui.horizontal_wrapped(|ui| {
                        if rep.can_sanitize_surgically {
                            if action_button(
                                ui,
                                "Assainir chirurgicalement",
                                ButtonVariant::PurpleSanitize,
                            ) {
                                self.run_async_sanitize(egui_ctx.clone(), rep.path.clone());
                            }
                        } else if action_button(
                            ui,
                            "Isoler & Préparer Remplacement",
                            ButtonVariant::PurpleSanitize,
                        ) {
                            self.run_async_sanitize(egui_ctx.clone(), rep.path.clone());
                        }

                        if rep.can_auto_replace
                            && action_button(
                                ui,
                                "Remplacer par version saine (Auto)",
                                ButtonVariant::EmeraldReplace,
                            )
                        {
                            self.run_async_replace(egui_ctx.clone(), rep.path.clone(), None);
                        }

                        if action_button(ui, "Choisir fichier sain...", ButtonVariant::Subtle) {
                            if let Some(donor) = rfd::FileDialog::new()
                                .set_title("Sélectionner un exécutable/fichier sain de remplacement")
                                .pick_file()
                            {
                                self.run_async_replace(
                                    egui_ctx.clone(),
                                    rep.path.clone(),
                                    Some(donor),
                                );
                            }
                        }

                        if action_button(ui, "Mettre en Quarantaine AEAD", ButtonVariant::CrimsonDanger)
                        {
                            self.quarantine_immediately(rep);
                        }
                    });

                    if let Some(ref strat) = rep.sanitize_strategy_fr {
                        ui.add_space(6.0);
                        sub_card_frame(with_alpha(STATUS_PURPLE, 110), Color32::from_rgb(28, 19, 43))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.label(
                                    RichText::new(format!("Stratégie d'assainissement : {strat}"))
                                        .size(12.0)
                                        .color(Color32::from_rgb(233, 213, 255)),
                                );
                            });
                    }

                    ui.add_space(12.0);

                    // Block 1: Software Purpose & Replaceability
                    sub_card_frame(BORDER_SUBTLE, BG_ELEVATED).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            RichText::new("À quoi sert ce fichier & Facilité de remplacement")
                                .size(13.5)
                                .strong()
                                .color(ACCENT_CYAN),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "{}  •  Éditeur : {}",
                                rep.software_info.display_name, rep.software_info.publisher
                            ))
                            .strong(),
                        );
                        ui.label(
                            RichText::new(&rep.software_info.purpose_fr)
                                .size(12.5)
                                .color(TEXT_SECONDARY),
                        );
                        ui.add_space(6.0);
                        status_pill(
                            ui,
                            rep.software_info.replaceability.label_fr(),
                            replaceability_color(rep.software_info.replaceability),
                            false,
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(&rep.software_info.replacement_advice_fr)
                                .size(12.0)
                                .color(Color32::from_rgb(167, 243, 208)),
                        );

                        ui.horizontal_wrapped(|ui| {
                            if let Some(ref wid) = rep.software_info.winget_id {
                                ui.label(
                                    RichText::new(format!("Paquet WinGet : {wid}"))
                                        .monospace()
                                        .color(ACCENT_CYAN),
                                );
                                if action_button(ui, "Copier ID WinGet", ButtonVariant::Subtle) {
                                    ui.ctx().copy_text(wid.clone());
                                    self.push_toast(
                                        format!("ID WinGet « {wid} » copié dans le presse-papiers."),
                                        ACCENT_CYAN,
                                    );
                                }
                            }
                            if let Some(ref url) = rep.software_info.official_url {
                                ui.hyperlink_to("Ouvrir le site officiel éditeur", url);
                            }
                        });
                    });

                    ui.add_space(10.0);

                    // Block 2: Cryptographic & Binary Telemetry
                    sub_card_frame(BORDER_SUBTLE, BG_ELEVATED).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            RichText::new("Signature & Empreinte Binaire")
                                .size(13.5)
                                .strong()
                                .color(ACCENT_CYAN),
                        );
                        ui.add_space(4.0);
                        let sig_col = match rep.signature {
                            SignatureStatus::ValidSigned => STATUS_SAFE,
                            SignatureStatus::BrokenDigest => STATUS_DANGER,
                            SignatureStatus::UntrustedSigner(_) => STATUS_WARN,
                            _ => TEXT_SECONDARY,
                        };
                        ui.label(
                            RichText::new(format!("Signature : {}", rep.signature.label_fr()))
                                .color(sig_col)
                                .strong(),
                        );
                        ui.label(
                            RichText::new(format!(
                                "Format Magic : {}  •  Taille : {} ({} octets)",
                                rep.detected_magic,
                                format_bytes_fr(rep.size_bytes),
                                rep.size_bytes
                            ))
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                        );

                        if let Some(ref sha) = rep.sha256 {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!("SHA-256 : {sha}"))
                                        .monospace()
                                        .size(11.0)
                                        .color(TEXT_MUTED),
                                );
                                if action_button(ui, "Copier SHA-256", ButtonVariant::Subtle) {
                                    ui.ctx().copy_text(sha.clone());
                                    self.push_toast("Empreinte SHA-256 copiée.", ACCENT_CYAN);
                                }
                            });
                        }

                        ui.add_space(4.0);
                        let ent_ratio = (rep.overall_entropy as f32 / 8.0).clamp(0.0, 1.0);
                        let ent_col = if rep.overall_entropy > 7.35 {
                            STATUS_DANGER
                        } else if rep.overall_entropy > 6.6 {
                            STATUS_WARN
                        } else {
                            STATUS_SAFE
                        };
                        ui.label(
                            RichText::new(format!(
                                "Entropie de Shannon globale : {:.2} / 8.00 bits/octet",
                                rep.overall_entropy
                            ))
                            .size(12.0),
                        );
                        meter_bar(ui, ent_ratio, ent_col, 7.0);
                    });

                    // Block 3: PE Sections Table (if PE executable)
                    if !rep.pe_sections.is_empty() {
                        ui.add_space(10.0);
                        sub_card_frame(BORDER_SUBTLE, BG_ELEVATED).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                RichText::new(format!(
                                    "Structure Interne PE ({} sections analysées)",
                                    rep.pe_sections.len()
                                ))
                                .size(13.5)
                                .strong()
                                .color(ACCENT_CYAN),
                            );
                            ui.add_space(4.0);
                            egui::Grid::new("pe_sections_grid")
                                .striped(true)
                                .spacing(Vec2::new(12.0, 5.0))
                                .show(ui, |ui| {
                                    ui.label(RichText::new("Section").strong().size(11.5));
                                    ui.label(RichText::new("Taille Brute").strong().size(11.5));
                                    ui.label(RichText::new("Entropie").strong().size(11.5));
                                    ui.label(RichText::new("Permissions & EP").strong().size(11.5));
                                    ui.end_row();

                                    for s in &rep.pe_sections {
                                        ui.label(RichText::new(&s.name).monospace());
                                        ui.label(
                                            RichText::new(format_bytes_fr(s.raw_size as u64))
                                                .size(11.5),
                                        );
                                        let ecol = if s.entropy > 7.4 {
                                            STATUS_DANGER
                                        } else {
                                            TEXT_SECONDARY
                                        };
                                        ui.label(
                                            RichText::new(format!("{:.2}/8", s.entropy))
                                                .monospace()
                                                .color(ecol),
                                        );
                                        let mut flags = Vec::new();
                                        if s.is_executable && s.is_writable {
                                            flags.push("W+X (Suspect!)");
                                        } else if s.is_executable {
                                            flags.push("EXEC");
                                        } else if s.is_writable {
                                            flags.push("WRITE");
                                        }
                                        if s.contains_entry_point {
                                            flags.push("ENTRY POINT");
                                        }
                                        ui.label(
                                            RichText::new(flags.join(" • "))
                                                .size(11.0)
                                                .color(if s.is_executable && s.is_writable {
                                                    STATUS_DANGER
                                                } else {
                                                    ACCENT_CYAN
                                                }),
                                        );
                                        ui.end_row();
                                    }
                                });
                        });
                    }

                    // Block 4: Detailed Forensic Findings
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new(format!(
                            "Détections Forensiques ({})",
                            rep.findings.len()
                        ))
                        .size(14.0)
                        .strong(),
                    );
                    ui.add_space(4.0);
                    for f in &rep.findings {
                        let sev_col = match f.severity {
                            crate::models::Severity::Critical => STATUS_DANGER,
                            crate::models::Severity::High => STATUS_WARN,
                            crate::models::Severity::Medium => Color32::from_rgb(234, 179, 8),
                            _ => ACCENT_CYAN,
                        };
                        sub_card_frame(with_alpha(sev_col, 110), BG_INPUT).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                status_pill(ui, f.severity.label_fr(), sev_col, false);
                                ui.label(RichText::new(&f.title).strong());
                            });
                            ui.label(
                                RichText::new(&f.details)
                                    .size(12.0)
                                    .color(TEXT_SECONDARY),
                            );
                        });
                        ui.add_space(5.0);
                    }
                });
        });
    }

    // ========================================================================
    // VIEW 3: COFFRE CHIFFRE AEAD, LISTE DES FICHIERS SUPPRIMES & REMPLACEMENT SAIN
    // ========================================================================
    fn render_vault_and_replacement_view(&mut self, ui: &mut Ui) {
        let egui_ctx = ui.ctx().clone();
        section_heading(
            ui,
            "Liste des Fichiers Isolés / Supprimés, Utilité & Remplacement Sain",
            "Conserve l'historique complet de chaque fichier supprimé, mis en coffre chiffré (ChaCha20-Poly1305), assaini ou remplacé — avec son rôle exact et comment le remplacer facilement.",
        );

        let all_entries = self.vault.list_entries();

        ui.horizontal_wrapped(|ui| {
            ui.add_sized(
                Vec2::new(250.0, 28.0),
                egui::TextEdit::singleline(&mut self.vault_search_query)
                    .hint_text("Rechercher un fichier ou logiciel..."),
            );
            for (flt, lbl) in [
                (VaultFilter::All, "Tout l'inventaire"),
                (VaultFilter::InVault, "En Coffre"),
                (VaultFilter::Sanitized, "Assainis"),
                (VaultFilter::Replaced, "Remplacés"),
                (VaultFilter::DeletedHistory, "Supprimés définitivement"),
            ] {
                let variant = if self.vault_filter == flt {
                    ButtonVariant::Primary
                } else {
                    ButtonVariant::Subtle
                };
                if action_button(ui, lbl, variant) {
                    self.vault_filter = flt;
                }
            }
        });

        ui.add_space(10.0);

        let q = self.vault_search_query.trim().to_ascii_lowercase();
        let filtered: Vec<QuarantineEntry> = all_entries
            .into_iter()
            .filter(|e| match self.vault_filter {
                VaultFilter::All => true,
                VaultFilter::InVault => matches!(
                    e.state,
                    LedgerActionState::QuarantinedInVault
                        | LedgerActionState::BackedUpOriginalStillPresent
                ),
                VaultFilter::Sanitized => e.state == LedgerActionState::SanitizedInPlace,
                VaultFilter::Replaced => e.state == LedgerActionState::ReplacedWithCleanCopy,
                VaultFilter::DeletedHistory => e.state == LedgerActionState::PermanentlyDeleted,
            })
            .filter(|e| {
                if q.is_empty() {
                    true
                } else {
                    e.file_name.to_ascii_lowercase().contains(&q)
                        || e.original_path.to_ascii_lowercase().contains(&q)
                        || e.software_info
                            .display_name
                            .to_ascii_lowercase()
                            .contains(&q)
                }
            })
            .collect();

        if filtered.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(28.0);
                    ui.label(
                        RichText::new("Aucun fichier dans cette catégorie de l'inventaire")
                            .size(15.5)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(
                            "Dès qu'un fichier corrompu sera mis en quarantaine, assaini, remplacé ou supprimé, sa fiche d'identité complète apparaîtra ici.",
                        )
                        .color(TEXT_SECONDARY),
                    );
                    ui.add_space(28.0);
                });
            });
            return;
        }

        ScrollArea::vertical()
            .id_salt("vault_ledger_scroll")
            .show(ui, |ui| {
                for entry in filtered {
                    let state_col = match entry.state {
                        LedgerActionState::BackedUpOriginalStillPresent => STATUS_WARN,
                        LedgerActionState::QuarantinedInVault => STATUS_WARN,
                        LedgerActionState::SanitizedInPlace => STATUS_PURPLE,
                        LedgerActionState::ReplacedWithCleanCopy => STATUS_SAFE,
                        LedgerActionState::PermanentlyDeleted => STATUS_DANGER,
                        LedgerActionState::RestoredToDisk => ACCENT_CYAN,
                    };

                    card_frame().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            status_pill(ui, entry.state.label_fr(), state_col, true);
                            status_pill(
                                ui,
                                entry.verdict.label_fr(),
                                verdict_color(entry.verdict),
                                false,
                            );
                            ui.label(
                                RichText::new(&entry.file_name)
                                    .size(16.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                            ui.label(
                                RichText::new(format!("({})", format_bytes_fr(entry.size_bytes)))
                                    .color(TEXT_MUTED),
                            );
                        });

                        ui.label(
                            RichText::new(format!("Emplacement d'origine : {}", entry.original_path))
                                .monospace()
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                        );
                        ui.label(
                            RichText::new(format!("Raison : {}", entry.primary_reason_fr))
                                .size(12.0)
                                .color(Color32::from_rgb(252, 165, 165)),
                        );

                        if let Some(ref rep_path) = entry.replacement_path {
                            ui.label(
                                RichText::new(format!(
                                    "Nouveau fichier sain déposé : {rep_path}"
                                ))
                                .size(12.5)
                                .strong()
                                .color(STATUS_SAFE),
                            );
                        }

                        ui.add_space(8.0);

                        // Two-column explanation grid: Purpose vs Easy Replacement
                        sub_card_frame(BORDER_SUBTLE, BG_ELEVATED).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                RichText::new(format!(
                                    "À quoi servait ce fichier ? — {} ({})",
                                    entry.software_info.display_name, entry.software_info.publisher
                                ))
                                .strong()
                                .color(ACCENT_CYAN),
                            );
                            ui.label(
                                RichText::new(&entry.software_info.purpose_fr)
                                    .size(12.5)
                                    .color(TEXT_PRIMARY),
                            );
                            ui.add_space(6.0);
                            status_pill(
                                ui,
                                entry.software_info.replaceability.label_fr(),
                                replaceability_color(entry.software_info.replaceability),
                                false,
                            );
                            ui.label(
                                RichText::new(&entry.software_info.replacement_advice_fr)
                                    .size(12.0)
                                    .color(Color32::from_rgb(167, 243, 208)),
                            );

                            ui.horizontal_wrapped(|ui| {
                                if let Some(ref wid) = entry.software_info.winget_id {
                                    ui.label(
                                        RichText::new(format!("WinGet : {wid}"))
                                            .monospace()
                                            .color(ACCENT_CYAN),
                                    );
                                }
                                if let Some(ref url) = entry.software_info.official_url {
                                    ui.hyperlink_to("Téléchargement officiel éditeur", url);
                                }
                            });
                        });

                        ui.add_space(8.0);

                        // Action Buttons for this Ledger Entry
                        let has_vault_blob = entry.vault_file_name.is_some();
                        let can_auto_rep = entry.software_info.winget_id.is_some()
                            || !entry.software_info.local_donor_filenames.is_empty();

                        ui.horizontal_wrapped(|ui| {
                            if can_auto_rep
                                && action_button(
                                    ui,
                                    "Remplacer automatiquement par version saine (Signée / WinGet)",
                                    ButtonVariant::EmeraldReplace,
                                )
                            {
                                self.run_async_replace(egui_ctx.clone(), entry.id.clone(), None);
                            }

                            if action_button(
                                ui,
                                "Remplacer via un fichier sain choisi...",
                                ButtonVariant::Subtle,
                            ) {
                                if let Some(donor) = rfd::FileDialog::new()
                                    .set_title("Choisir un fichier sain vérifié")
                                    .pick_file()
                                {
                                    self.run_async_replace(
                                        egui_ctx.clone(),
                                        entry.id.clone(),
                                        Some(donor),
                                    );
                                }
                            }

                            if has_vault_blob {
                                if action_button(
                                    ui,
                                    "Supprimer définitivement du coffre (garder la fiche)",
                                    ButtonVariant::CrimsonDanger,
                                ) {
                                    match self.vault.delete_vault_payload_permanently(&entry.id) {
                                        Ok(e) => self.push_toast(
                                            format!(
                                                "Charge malveillante de « {} » purgée définitivement (fiche d'aide conservée).",
                                                e.file_name
                                            ),
                                            STATUS_SAFE,
                                        ),
                                        Err(err) => self.push_toast(err, STATUS_DANGER),
                                    }
                                }

                                if action_button(ui, "Restaurer l'original", ButtonVariant::Subtle) {
                                    match self.vault.restore_from_vault(&entry.id, None) {
                                        Ok(dest) => self.push_toast(
                                            format!("Fichier restauré vers {}", dest.display()),
                                            STATUS_WARN,
                                        ),
                                        Err(err) => self.push_toast(err, STATUS_DANGER),
                                    }
                                }
                            }
                        });
                    });
                    ui.add_space(10.0);
                }
            });
    }

    // ========================================================================
    // VIEW 4: JOURNAL DU BOUCLIER TEMPS-REEL
    // ========================================================================
    fn render_realtime_log_view(&mut self, ui: &mut Ui) {
        section_heading(
            ui,
            "Journal du Bouclier d'Interception Temps-Réel",
            "Surveillance périodique (~35 ms, best-effort) en complément du verrouillage OS pour stopper tout exécutable, utilitaire embarqué constructeur ou script lancé depuis un support isolé.",
        );

        let events = self
            .isolation
            .state
            .lock()
            .map(|s| s.blocked_events.clone())
            .unwrap_or_default();

        if events.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(28.0);
                    status_pill(ui, "Bouclier Actif • 0 Violation", STATUS_SAFE, true);
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(
                            "Aucune exécution non autorisée n'a eu lieu depuis l'ouverture de la session.",
                        )
                        .size(14.5)
                        .strong(),
                    );
                    ui.label(
                        RichText::new(
                            "Les tentatives bloquées (double-clic accidentel, logiciel SSD constructeur, script PowerShell/CMD/VBS, raccourci .lnk) s'enregistrent instantanément ici.",
                        )
                        .color(TEXT_SECONDARY),
                    );
                    ui.add_space(28.0);
                });
            });
            return;
        }

        ScrollArea::vertical()
            .id_salt("blocked_log_scroll")
            .show(ui, |ui| {
                for ev in events {
                    sub_card_frame(with_alpha(STATUS_DANGER, 130), BG_CARD).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            status_pill(
                                ui,
                                if ev.terminated {
                                    "TERMINÉ & BLOQUÉ"
                                } else {
                                    "INTERCEPTÉ"
                                },
                                STATUS_DANGER,
                                true,
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{}  (PID {})  —  Lecteur isolé {}",
                                    ev.process_name, ev.pid, ev.isolated_drive
                                ))
                                .size(14.5)
                                .strong(),
                            );
                            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    RichText::new(
                                        ev.timestamp.format("%d/%m/%Y %H:%M:%S UTC").to_string(),
                                    )
                                    .monospace()
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                                );
                            });
                        });
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(&ev.reason_fr)
                                .color(Color32::from_rgb(252, 165, 165)),
                        );
                        ui.label(
                            RichText::new(format!("Image : {}", ev.image_path))
                                .monospace()
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                        );
                        if !ev.command_line.is_empty() {
                            ui.label(
                                RichText::new(format!("Commande : {}", ev.command_line))
                                    .monospace()
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                    ui.add_space(8.0);
                }
            });
    }

    // ========================================================================
    // VIEW 5: RAPPORTS & NOTES DE VERSION
    // ========================================================================
    fn render_reports_and_about_view(&mut self, ui: &mut Ui) {
        section_heading(
            ui,
            "Rapports d'Audit & Notes de Version",
            "Exportation de l'inventaire (Markdown / HTML) et informations techniques sur la version installée.",
        );

        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Exporter un rapport complet")
                    .size(15.5)
                    .strong(),
            );
            ui.label(
                RichText::new(
                    "Génère un fichier Markdown et une page HTML récapitulant les fichiers mis en quarantaine, supprimés, assainis ou remplacés.",
                )
                .color(TEXT_SECONDARY),
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if action_button(
                    ui,
                    "Exporter les rapports (MD + HTML)",
                    ButtonVariant::Primary,
                ) {
                    let entries = self.vault.list_entries();
                    let blocked = self
                        .isolation
                        .state
                        .lock()
                        .map(|s| s.blocked_events.clone())
                        .unwrap_or_default();
                    let last_scan = self.last_scan.lock().ok().and_then(|s| s.clone());
                    match export_reports(&self.vault.data_dir, &entries, &blocked, last_scan.as_ref())
                    {
                        Ok((_, html)) => {
                            self.push_toast(
                                format!("Rapports enregistrés : {}", html.display()),
                                STATUS_SAFE,
                            );
                        }
                        Err(e) => self.push_toast(e, STATUS_DANGER),
                    }
                }

                if action_button(
                    ui,
                    "Ouvrir le dossier fortress_data",
                    ButtonVariant::Subtle,
                ) {
                    open_in_file_manager(&self.vault.data_dir);
                }
            });
        });

        ui.add_space(12.0);

        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                status_pill(ui, "v1.1.0", ACCENT_CYAN, false);
                status_pill(ui, "Licence MIT", STATUS_SAFE, false);
                status_pill(
                    ui,
                    if cfg!(target_os = "linux") {
                        "Linux x86_64"
                    } else {
                        "Windows x64"
                    },
                    STATUS_PURPLE,
                    false,
                );
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new("Notes de version — 1.1.0")
                    .size(14.5)
                    .strong(),
            );
            ui.label(
                RichText::new(
                    "- Support natif Linux (x86_64, X11 & Wayland) en complément de Windows (x64).\n\
                     - Détection des bus USB/SD/SSD via sysfs sous Linux et IOCTL_STORAGE_QUERY_PROPERTY sous Windows.\n\
                     - Isolation active Linux : sentinelle /proc (SIGSTOP/SIGKILL, ~35 ms best-effort), blocage sh/bash/python/wine/ld-linux et remontage noyau noexec en root.\n\
                     - Analyse des binaires ELF Linux (segments W+X, usurpation d'extension, indicateurs LD_PRELOAD/memfd_create) et assainissement chirurgical des scripts .sh / .desktop.\n\
                     - Intégration optionnelle ClamAV (clamscan) sous Linux et Microsoft Defender sous Windows.",
                )
                .size(12.5)
                .color(TEXT_SECONDARY),
            );
        });
    }
}

impl eframe::App for FortressDesktopApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Periodic refresh of connected volumes & active guard indicators
        if self.last_drive_poll.elapsed() >= Duration::from_millis(650) {
            self.cached_drives = self.isolation.get_drives_snapshot();
            self.last_drive_poll = Instant::now();
        }
        ui.ctx()
            .request_repaint_after(Duration::from_millis(500));

        let (mut auto_iso, guard_active, blocked_len) = self
            .isolation
            .state
            .lock()
            .map(|s| {
                (
                    s.auto_isolate_external,
                    s.guard_active,
                    s.blocked_events.len(),
                )
            })
            .unwrap_or((true, true, 0));

        let isolated_cnt = self.cached_drives.iter().filter(|d| d.is_isolated).count();
        let flagged_cnt = self
            .last_scan
            .lock()
            .ok()
            .and_then(|s| s.as_ref().map(|x| x.flagged_reports.len()))
            .unwrap_or(0);
        let ledger_cnt = self.vault.list_entries().len();

        // ====================================================================
        // LEFT NAVIGATION SIDEBAR
        // ====================================================================
        egui::Panel::left("fortress_sidebar")
            .resizable(false)
            .default_size(252.0)
            .min_size(252.0)
            .max_size(252.0)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(14, 16)),
            )
            .show(ui, |ui| {
                // Brand Header
                ui.horizontal(|ui| {
                    draw_animated_shield_brand(ui, guard_active);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("USB FORTRESS")
                                .size(16.0)
                                .strong()
                                .color(Color32::WHITE),
                        );
                        ui.label(
                            RichText::new("v1.1.0")
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    });
                });

                ui.add_space(18.0);
                ui.label(
                    RichText::new("PROTECTION & ANALYSE")
                        .size(10.5)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.add_space(4.0);

                if sidebar_nav_button(
                    ui,
                    NavIcon::Drives,
                    "Supports & Isolation",
                    Some((isolated_cnt, STATUS_DANGER)),
                    self.active_tab == ActiveTab::DrivesAndShield,
                ) {
                    self.active_tab = ActiveTab::DrivesAndShield;
                }
                ui.add_space(4.0);

                if sidebar_nav_button(
                    ui,
                    NavIcon::Forensics,
                    "Analyse Forensique",
                    Some((flagged_cnt, STATUS_WARN)),
                    self.active_tab == ActiveTab::ForensicScanner,
                ) {
                    self.active_tab = ActiveTab::ForensicScanner;
                }
                ui.add_space(4.0);

                if sidebar_nav_button(
                    ui,
                    NavIcon::Vault,
                    "Coffre & Remplacement",
                    Some((ledger_cnt, STATUS_PURPLE)),
                    self.active_tab == ActiveTab::VaultAndReplacement,
                ) {
                    self.active_tab = ActiveTab::VaultAndReplacement;
                }
                ui.add_space(4.0);

                if sidebar_nav_button(
                    ui,
                    NavIcon::ShieldLog,
                    "Bouclier Temps-Réel",
                    Some((blocked_len, STATUS_DANGER)),
                    self.active_tab == ActiveTab::RealtimeLog,
                ) {
                    self.active_tab = ActiveTab::RealtimeLog;
                }

                ui.add_space(14.0);
                ui.label(
                    RichText::new("AUDIT & GOUVERNANCE")
                        .size(10.5)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.add_space(4.0);

                if sidebar_nav_button(
                    ui,
                    NavIcon::Reports,
                    "Rapports & Infos",
                    None,
                    self.active_tab == ActiveTab::ReportsAndAbout,
                ) {
                    self.active_tab = ActiveTab::ReportsAndAbout;
                }

                // Bottom Sidebar Protection Summary Box
                ui.with_layout(Layout::bottom_up(egui::Align::Min), |ui| {
                    sub_card_frame(
                        with_alpha(
                            if guard_active {
                                STATUS_SAFE
                            } else {
                                STATUS_WARN
                            },
                            110,
                        ),
                        BG_CARD,
                    )
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let prev = auto_iso;
                            toggle_switch(ui, &mut auto_iso, "sidebar_auto_iso");
                            if auto_iso != prev {
                                self.isolation.set_auto_isolate(auto_iso);
                                self.cached_drives = self.isolation.get_drives_snapshot();
                            }
                            ui.label(
                                RichText::new("Isolation Auto USB")
                                    .size(12.5)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                        });
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(if auto_iso {
                                "Verrouillage automatique dès l'insertion d'un support externe."
                            } else {
                                "Mode manuel : isolez chaque lecteur à la demande."
                            })
                            .size(11.0)
                            .color(TEXT_SECONDARY),
                        );
                    });
                });
            });

        // ====================================================================
        // TOP TELEMETRY HEADER BAR
        // ====================================================================
        egui::Panel::top("fortress_topbar")
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(BG_TOPBAR)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(20, 10)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    status_pill(
                        ui,
                        if guard_active {
                            "Sentinelle Active • Surveillance Processus & Scripts (~35 ms, best-effort)"
                        } else {
                            "Sentinelle en Pause"
                        },
                        if guard_active {
                            STATUS_SAFE
                        } else {
                            STATUS_WARN
                        },
                        true,
                    );

                    if isolated_cnt > 0 {
                        status_pill(
                            ui,
                            &format!("{isolated_cnt} Support(s) Isolé(s)"),
                            STATUS_DANGER,
                            true,
                        );
                    }

                    if let Ok(busy) = self.busy_task_label.lock() {
                        if let Some(ref lbl) = *busy {
                            ui.spinner();
                            ui.label(RichText::new(lbl).size(12.5).color(ACCENT_CYAN).strong());
                        }
                    }

                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{} volume(s) monté(s)", self.cached_drives.len()))
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });

        // ====================================================================
        // BOTTOM TOAST / STATUS BAR
        // ====================================================================
        let active_toast = {
            let mut lock = self.toast_queue.lock().ok();
            if let Some(ref mut opt) = lock {
                if let Some(ref t) = **opt {
                    if t.created_at.elapsed() > Duration::from_secs(8) {
                        **opt = None;
                    }
                }
                opt.clone()
            } else {
                None
            }
        };

        if let Some(toast) = active_toast {
            egui::Panel::bottom("fortress_toast_bar")
                .show_separator_line(false)
                .frame(
                    Frame::new()
                        .fill(with_alpha(toast.color, 32))
                        .stroke(Stroke::new(1.0, toast.color))
                        .inner_margin(Margin::symmetric(20, 8)),
                )
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        status_pill(ui, "Notification", toast.color, true);
                        ui.label(RichText::new(&toast.message).strong().color(Color32::WHITE));
                    });
                });
        }

        // ====================================================================
        // MAIN CENTRAL CONTENT WORKSPACE
        // ====================================================================
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(22, 18)),
            )
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("main_view_outer_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.active_tab {
                        ActiveTab::DrivesAndShield => self.render_drives_view(ui),
                        ActiveTab::ForensicScanner => self.render_forensic_scanner_view(ui),
                        ActiveTab::VaultAndReplacement => self.render_vault_and_replacement_view(ui),
                        ActiveTab::RealtimeLog => self.render_realtime_log_view(ui),
                        ActiveTab::ReportsAndAbout => self.render_reports_and_about_view(ui),
                    });
            });
    }
}

fn verdict_color(v: ThreatVerdict) -> Color32 {
    match v {
        ThreatVerdict::InfectedOrMalicious => STATUS_DANGER,
        ThreatVerdict::RiskwareOrCrack => STATUS_WARN,
        ThreatVerdict::Suspicious => Color32::from_rgb(234, 179, 8),
        ThreatVerdict::Clean => STATUS_SAFE,
    }
}

fn replaceability_color(r: ReplaceabilityTier) -> Color32 {
    match r {
        ReplaceabilityTier::EasyFreeOfficial => STATUS_SAFE,
        ReplaceabilityTier::HardwareVendorDriver => ACCENT_CYAN,
        ReplaceabilityTier::CommercialLicensed => STATUS_WARN,
        ReplaceabilityTier::RiskyCrackOrHacktool => STATUS_DANGER,
        ReplaceabilityTier::PersonalOrUnique => STATUS_PURPLE,
    }
}

/// Launches the native Windows desktop GUI window (no web browser, no localhost server!).
pub fn run_native_desktop_gui(
    isolation: Arc<IsolationManager>,
    vault: Arc<VaultManager>,
) -> Result<(), String> {
    let icon = build_app_icon();
    let viewport = egui::ViewportBuilder::default()
        .with_title("USB Fortress v1.1.0 — Isolation & Assainissement Forensique")
        .with_inner_size([1280.0, 820.0])
        .with_min_inner_size([960.0, 620.0])
        .with_icon(Arc::new(icon));

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let iso_for_cleanup = Arc::clone(&isolation);
    let res = eframe::run_native(
        "USB Fortress",
        native_options,
        Box::new(move |cc| Ok(Box::new(FortressDesktopApp::new(cc, isolation, vault)))),
    );

    iso_for_cleanup.stop_and_cleanup();
    IsolationManager::cleanup_all_os_locks();

    res.map_err(|e| format!("Erreur d'affichage fenêtre native Windows : {e}"))
}
