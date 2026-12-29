#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

pub mod analyzer;
pub mod catalog;
pub mod gui;
pub mod isolation;
pub mod models;
pub mod report;
pub mod sanitizer;
pub mod theme;
pub mod win_ffi;

#[cfg(test)]
mod tests;

use crate::analyzer::{analyze_file, scan_directory_or_drive, ScanOptions};
use crate::gui::run_native_desktop_gui;
use crate::isolation::IsolationManager;
use crate::models::{LedgerActionState, ThreatVerdict};
use crate::report::export_reports;
use crate::sanitizer::{replace_with_clean_file, sanitize_file, VaultManager};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;

#[link(name = "kernel32")]
extern "system" {
    fn SetConsoleCtrlHandler(
        handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
    fn AttachConsole(dw_process_id: u32) -> i32;
    fn GetStdHandle(n_std_handle: u32) -> isize;
}

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    IsolationManager::cleanup_all_srp_policies();
    std::process::exit(0);
}

/// When compiled as a native Windows GUI app (`windows_subsystem = "windows"`),
/// attaches to the parent terminal ONLY when invoked with CLI arguments and no stdout pipe is already redirected.
fn attach_parent_console_if_cli() {
    if std::env::args_os().len() > 1 {
        const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // -11i32 as u32
        const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
        unsafe {
            let h_out = GetStdHandle(STD_OUTPUT_HANDLE);
            if h_out == 0 || h_out == -1 {
                let _ = AttachConsole(ATTACH_PARENT_PROCESS);
            }
        }
    }
}

#[derive(Parser)]
#[command(
    name = "usb_fortress",
    version = "1.0.0",
    about = "Application bureau Windows native en Rust : isolation par defaut des supports USB externes, blocage d'execution (programmes, outils SSD embarques, scripts), analyse forensique, assainissement chirurgical et remplacement par fichiers sains."
)]
struct Cli {
    /// Dossier local de stockage du coffre de quarantaine XOR et des rapports
    #[arg(long, default_value = "fortress_data")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Ouvre l'application bureau Windows native + le bouclier d'isolation temps-reel (Mode par defaut)
    #[command(visible_alias = "ui")]
    Gui {
        /// Lettres de lecteurs supplementaires a isoler immediatement au lancement (ex: E)
        #[arg(long)]
        isolate: Vec<char>,
    },
    /// Lance uniquement la sentinelle d'isolation et de blocage d'execution en console
    Guard {
        /// Lettres de lecteurs supplementaires a isoler immediatement (ex: E)
        #[arg(long)]
        isolate: Vec<char>,
    },
    /// Liste tous les lecteurs detectes avec leur bus materiel (USB, NVMe, SATA...)
    Drives,
    /// Analyse chaque fichier d'un disque ou dossier en profondeur (PE, Floxif, Authenticode, Scripts, LNK, ZIP)
    Scan {
        /// Chemin du lecteur ou dossier a analyser (ex: E:\)
        path: PathBuf,
        /// Desactive l'appel complementaire au moteur Microsoft Defender CLI
        #[arg(long)]
        no_defender: bool,
        /// Met automatiquement en quarantaine les fichiers infectes detectes
        #[arg(long)]
        auto_quarantine: bool,
        /// Tente d'assainir automatiquement les fichiers eligibles (.zip, .lnk, .reg, scripts, ADS, overlay)
        #[arg(long)]
        auto_sanitize: bool,
    },
    /// Assainit chirurgicalement un fichier specifique (sauvegarde l'original dans le coffre XOR)
    Sanitize {
        path: PathBuf,
    },
    /// Remplace un fichier corrompu/infecte (ou un ID de quarantaine) par un fichier sain verifie (Donneur local signe ou Microsoft WinGet)
    Replace {
        /// Chemin du fichier corrompu OU identifiant UUID dans le registre de quarantaine
        target: String,
        /// Chemin optionnel vers un fichier sain de remplacement explicite
        #[arg(long)]
        donor: Option<PathBuf>,
    },
    /// Affiche la liste des fichiers supprimes/isoles/assainis, a quoi ils servaient et comment les remplacer facilement
    Ledger,
    /// Genere les rapports complets Markdown et HTML
    Report,
}

fn main() {
    attach_parent_console_if_cli();
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
    IsolationManager::cleanup_all_srp_policies();

    let cli = Cli::parse();
    let vault = Arc::new(
        VaultManager::new(cli.data_dir.clone()).unwrap_or_else(|e| {
            eprintln!("Erreur fatale initialisation du coffre : {e}");
            std::process::exit(1);
        }),
    );

    match cli.command.unwrap_or(Commands::Gui { isolate: vec![] }) {
        Commands::Gui { isolate } => {
            let iso_mgr = Arc::new(IsolationManager::new(true));
            for letter in isolate {
                let _ = iso_mgr.isolate_drive(letter);
            }
            iso_mgr.start_background_guard();

            if let Err(e) = run_native_desktop_gui(iso_mgr, vault) {
                eprintln!("Erreur application bureau : {e}");
                IsolationManager::cleanup_all_srp_policies();
                std::process::exit(1);
            }
        }
        Commands::Guard { isolate } => {
            let iso_mgr = IsolationManager::new(true);
            for letter in isolate {
                if let Err(e) = iso_mgr.isolate_drive(letter) {
                    eprintln!("Avertissement isolation {letter}: {e}");
                }
            }
            iso_mgr.start_background_guard();

            let drives = iso_mgr.get_drives_snapshot();
            println!("=== SENTINELLE D'ISOLATION USB FORTRESS ACTIVE ===");
            for d in drives {
                println!(
                    "  {} [{}] ({}) -> {}",
                    d.root_path,
                    d.volume_label,
                    d.bus_kind.label_fr(),
                    if d.is_isolated {
                        "ISOLE (Toute execution bloquee)"
                    } else {
                        "Interne / Autorise"
                    }
                );
            }
            println!("Surveillance temps-reel en cours (Ctrl+C pour arreter)...");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        Commands::Drives => {
            let iso_mgr = IsolationManager::new(false);
            for d in iso_mgr.get_drives_snapshot() {
                println!(
                    "{} | {:<18} | {:<6} | {:<15} | Candidat Externe: {}",
                    d.root_path,
                    if d.volume_label.is_empty() {
                        "(Sans nom)"
                    } else {
                        &d.volume_label
                    },
                    d.file_system,
                    d.bus_kind.label_fr(),
                    if d.is_external_candidate { "OUI" } else { "NON" }
                );
            }
        }
        Commands::Scan {
            path,
            no_defender,
            auto_quarantine,
            auto_sanitize,
        } => {
            let iso_mgr = IsolationManager::new(true);
            if let Some(first_char) = path.to_string_lossy().chars().next() {
                if path.to_string_lossy().chars().nth(1) == Some(':')
                    && !first_char.eq_ignore_ascii_case(&IsolationManager::system_drive_letter())
                {
                    let _ = iso_mgr.isolate_drive(first_char);
                }
            }
            iso_mgr.start_background_guard();

            println!("Analyse forensique approfondie de {} en cours...", path.display());
            let opts = ScanOptions {
                use_defender_cli: !no_defender,
                compute_hashes_for_all: false,
                inspect_zip_contents: true,
            };

            if path.is_file() {
                let rep = analyze_file(&path, opts);
                println!(
                    "\nFichier : {}\nFormat  : {} | Entropie : {}/8.0\nSign.   : {}\nVerdict : {} (Score {})",
                    rep.path,
                    rep.detected_magic,
                    rep.overall_entropy,
                    rep.signature.label_fr(),
                    rep.verdict.label_fr(),
                    rep.risk_score
                );
                println!(
                    "Role    : {} ({})\nRempl.  : {} -> {}",
                    rep.software_info.purpose_fr,
                    rep.software_info.display_name,
                    rep.software_info.replaceability.label_fr(),
                    rep.software_info.replacement_advice_fr
                );
                for f in &rep.findings {
                    println!("  - [{}] {} : {}", f.severity.label_fr(), f.title, f.details);
                }
                if auto_sanitize && rep.can_sanitize_surgically {
                    let out = sanitize_file(&path, &vault);
                    println!("  => ASSAINISSEMENT : {}", out.summary_fr);
                } else if auto_quarantine && rep.verdict == ThreatVerdict::InfectedOrMalicious {
                    if let Ok(e) = vault.quarantine_from_report(
                        &rep,
                        true,
                        LedgerActionState::QuarantinedInVault,
                        "Mise en quarantaine automatique pendant le scan CLI.".to_string(),
                    ) {
                        println!("  => QUARANTAINE : Isolé sous ID {}", e.id);
                    }
                }
                iso_mgr.stop_and_cleanup();
                return;
            }

            let summary = scan_directory_or_drive(&path, opts);
            println!("\n=== RESULTATS DE L'ANALYSE ({}) ===", summary.target_path);
            println!(
                "Total inspectes : {} | Sains : {} | Infectes : {} | Cracks/Risques : {} | Suspects : {}",
                summary.total_files_scanned,
                summary.clean_count,
                summary.infected_count,
                summary.riskware_count,
                summary.suspicious_count
            );

            for rep in &summary.flagged_reports {
                println!(
                    "\n------------------------------------------------------------------\n[{}] {} (Score {})",
                    rep.verdict.label_fr(),
                    rep.path,
                    rep.risk_score
                );
                println!("  Signature : {}", rep.signature.label_fr());
                println!("  A quoi il sert : {}", rep.software_info.purpose_fr);
                println!(
                    "  Remplacement   : {} | {}",
                    rep.software_info.replaceability.label_fr(),
                    rep.software_info.replacement_advice_fr
                );
                for f in &rep.findings {
                    println!("  * [{}] {} : {}", f.severity.label_fr(), f.title, f.details);
                }

                let p = PathBuf::from(&rep.path);
                if auto_sanitize && rep.can_sanitize_surgically {
                    let out = sanitize_file(&p, &vault);
                    println!("  => [ASSAINI] {}", out.summary_fr);
                } else if auto_quarantine && rep.verdict == ThreatVerdict::InfectedOrMalicious {
                    if let Ok(e) = vault.quarantine_from_report(
                        rep,
                        true,
                        LedgerActionState::QuarantinedInVault,
                        "Mise en quarantaine automatique pendant le scan CLI.".to_string(),
                    ) {
                        println!("  => [QUARANTAINE] Isolé en coffre XOR (ID {})", e.id);
                    }
                }
            }

            let entries = vault.list_entries();
            if let Ok((md, html)) = export_reports(&vault.data_dir, &entries, &[], Some(&summary)) {
                println!(
                    "\nRapports sauvegardes :\n  - {}\n  - {}",
                    md.display(),
                    html.display()
                );
            }
            iso_mgr.stop_and_cleanup();
        }
        Commands::Sanitize { path } => {
            let out = sanitize_file(&path, &vault);
            println!("Statut : {}", if out.success { "SUCCES" } else { "ECHEC" });
            println!("Resume : {}", out.summary_fr);
            for d in &out.details_fr {
                println!("  - {d}");
            }
            if out.recommends_clean_replacement {
                println!(
                    "Conseil : Lancez `usb_fortress replace \"{}\"` pour obtenir un binaire sain verifie.",
                    out.ledger_entry_id.as_deref().unwrap_or(&out.original_path)
                );
            }
        }
        Commands::Replace { target, donor } => {
            let out = replace_with_clean_file(&target, &vault, donor.as_deref());
            println!("Statut : {}", if out.success { "SUCCES" } else { "ECHEC" });
            println!("Source : {}", out.source_used_fr);
            println!("Resume : {}", out.summary_fr);
            if let Some(p) = out.new_clean_path {
                println!("Fichier sain depose : {p}");
            }
        }
        Commands::Ledger => {
            let entries = vault.list_entries();
            println!(
                "=== INVENTAIRE DES FICHIERS SUPPRIMES / ISOLES / ASSAINIS ({}) ===",
                entries.len()
            );
            for (i, e) in entries.iter().enumerate() {
                println!(
                    "\n{}. {} [ID: {}]\n   Chemin d'origine : {}\n   Etat             : {}\n   Menace           : {} ({})\n   A quoi il servait: {} ({})\n   Remplacement     : {} -> {}",
                    i + 1,
                    e.file_name,
                    e.id,
                    e.original_path,
                    e.state.label_fr(),
                    e.verdict.label_fr(),
                    e.primary_reason_fr,
                    e.software_info.purpose_fr,
                    e.software_info.display_name,
                    e.software_info.replaceability.label_fr(),
                    e.software_info.replacement_advice_fr
                );
            }
        }
        Commands::Report => {
            let entries = vault.list_entries();
            match export_reports(&vault.data_dir, &entries, &[], None) {
                Ok((md, html)) => {
                    println!(
                        "Rapports generes avec succes :\n  - Markdown : {}\n  - HTML     : {}",
                        md.display(),
                        html.display()
                    );
                }
                Err(e) => eprintln!("Erreur generation rapport : {e}"),
            }
        }
    }
}
