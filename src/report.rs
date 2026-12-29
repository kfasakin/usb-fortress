use crate::models::{BlockedExecutionEvent, DriveScanSummary, QuarantineEntry};
use chrono::Local;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Generates a rich French Markdown & standalone HTML inventory report of:
/// - All quarantined, sanitized, replaced, and permanently deleted files
/// - Exact explanation of what each file served for ("À quoi il servait")
/// - How easily it can be replaced ("Facilité de remplacement" + Winget / official URL)
/// - Recent blocked execution attempts & latest scan results.
pub fn export_reports(
    output_dir: &Path,
    entries: &[QuarantineEntry],
    blocked_events: &[BlockedExecutionEvent],
    last_scan: Option<&DriveScanSummary>,
) -> Result<(PathBuf, PathBuf), String> {
    fs::create_dir_all(output_dir)
        .map_err(|e| format!("Impossible de créer le dossier de rapports: {e}"))?;

    let md_path = output_dir.join("RAPPORT_SECURITE_USB_FORTRESS.md");
    let html_path = output_dir.join("RAPPORT_SECURITE_USB_FORTRESS.html");

    let md_content = build_markdown_report(entries, blocked_events, last_scan);
    let html_content = build_html_report(entries, blocked_events, last_scan);

    fs::write(&md_path, md_content)
        .map_err(|e| format!("Erreur écriture rapport Markdown: {e}"))?;
    fs::write(&html_path, html_content)
        .map_err(|e| format!("Erreur écriture rapport HTML: {e}"))?;

    Ok((md_path, html_path))
}

pub fn build_markdown_report(
    entries: &[QuarantineEntry],
    blocked_events: &[BlockedExecutionEvent],
    last_scan: Option<&DriveScanSummary>,
) -> String {
    let mut md = String::new();
    let now = Local::now().format("%d/%m/%Y à %H:%M:%S");

    let _ = writeln!(md, "# Rapport de Sécurité & Inventaire — USB Fortress");
    let _ = writeln!(md, "*Généré le {now}*\n");

    if let Some(scan) = last_scan {
        let _ = writeln!(md, "## 1. Résumé de la dernière analyse approfondie");
        let _ = writeln!(md, "- **Cible analysée :** `{}`", scan.target_path);
        let _ = writeln!(md, "- **Fichiers inspectés :** {}", scan.total_files_scanned);
        let _ = writeln!(md, "- **Sains :** {}", scan.clean_count);
        let _ = writeln!(
            md,
            "- **Infectés / Malveillants :** {}",
            scan.infected_count
        );
        let _ = writeln!(
            md,
            "- **Cracks / Outils à risque :** {}",
            scan.riskware_count
        );
        let _ = writeln!(md, "- **Suspects :** {}\n", scan.suspicious_count);
    }

    let _ = writeln!(
        md,
        "## 2. Liste des fichiers supprimés, mis en quarantaine, assainis ou remplacés ({})",
        entries.len()
    );

    if entries.is_empty() {
        let _ = writeln!(
            md,
            "*Aucun fichier supprimé ou placé en quarantaine pour le moment.*\n"
        );
    } else {
        for (idx, e) in entries.iter().enumerate() {
            let _ = writeln!(md, "### {}. `{}`", idx + 1, e.file_name);
            let _ = writeln!(md, "- **Chemin d'origine :** `{}`", e.original_path);
            let _ = writeln!(md, "- **État actuel :** **{}**", e.state.label_fr());
            let _ = writeln!(
                md,
                "- **Verdict & Raison :** {} — {} (Score risque : {}/100)",
                e.verdict.label_fr(),
                e.primary_reason_fr,
                e.risk_score
            );
            let _ = writeln!(md, "- **SHA-256 :** `{}`", e.sha256);
            let _ = writeln!(
                md,
                "- **À quoi servait ce fichier :** {} (*{}*, éditeur : *{}*)",
                e.software_info.purpose_fr, e.software_info.display_name, e.software_info.publisher
            );
            let _ = writeln!(
                md,
                "- **Peut-on le remplacer facilement ?** **{}**",
                e.software_info.replaceability.label_fr()
            );
            let _ = writeln!(
                md,
                "- **Conseil de remplacement :** {}",
                e.software_info.replacement_advice_fr
            );
            if let Some(ref wid) = e.software_info.winget_id {
                let _ = writeln!(
                    md,
                    "- **Commande de remplacement sain (WinGet) :** `winget download --id {wid}`"
                );
            }
            if let Some(ref url) = e.software_info.official_url {
                let _ = writeln!(md, "- **Site officiel :** {url}");
            }
            if let Some(ref rep) = e.replacement_path {
                let _ = writeln!(md, "- **Nouveau fichier sain déposé :** `{rep}`");
            }
            let _ = writeln!(md, "- **Notes d'action :** {}\n", e.action_notes_fr);
        }
    }

    let _ = writeln!(
        md,
        "## 3. Tentatives d'exécution bloquées sur supports isolés ({})",
        blocked_events.len()
    );
    if blocked_events.is_empty() {
        let _ = writeln!(md, "*Aucune tentative d'exécution non autorisée détectée.*");
    } else {
        for ev in blocked_events.iter().take(50) {
            let _ = writeln!(
                md,
                "- `[{}]` **{}** (PID {}) sur `{}` — {} (`{}`)",
                ev.timestamp.format("%H:%M:%S"),
                ev.process_name,
                ev.pid,
                ev.isolated_drive,
                ev.reason_fr,
                ev.command_line
            );
        }
    }

    md
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn build_html_report(
    entries: &[QuarantineEntry],
    blocked_events: &[BlockedExecutionEvent],
    last_scan: Option<&DriveScanSummary>,
) -> String {
    let now = Local::now().format("%d/%m/%Y à %H:%M:%S");
    let mut rows = String::new();

    for e in entries {
        let badge_color = match e.verdict {
            crate::models::ThreatVerdict::InfectedOrMalicious => "#ef4444",
            crate::models::ThreatVerdict::RiskwareOrCrack => "#f59e0b",
            crate::models::ThreatVerdict::Suspicious => "#eab308",
            crate::models::ThreatVerdict::Clean => "#10b981",
        };

        let winget_badge = e
            .software_info
            .winget_id
            .as_ref()
            .map(|w| {
                format!(
                    "<div style='margin-top:6px;font-family:monospace;font-size:12px;color:#38bdf8;'>winget: {}</div>",
                    html_escape(w)
                )
            })
            .unwrap_or_default();

        let url_link = e
            .software_info
            .official_url
            .as_ref()
            .map(|u| {
                format!(
                    "<div style='margin-top:4px;'><a href='{}' style='color:#60a5fa;' target='_blank'>Site officiel éditeur</a></div>",
                    html_escape(u)
                )
            })
            .unwrap_or_default();

        let _ = write!(
            rows,
            r#"<tr>
                <td>
                    <strong>{}</strong><br>
                    <small style="color:#94a3b8;word-break:break-all;">{}</small><br>
                    <span style="display:inline-block;margin-top:6px;padding:2px 8px;border-radius:12px;background:{};color:#fff;font-size:12px;">{}</span>
                </td>
                <td>
                    <strong>{}</strong><br>
                    <small style="color:#cbd5e1;">{}</small>
                </td>
                <td>
                    <strong>{}</strong> ({})<br>
                    <span style="color:#cbd5e1;">{}</span>
                </td>
                <td>
                    <strong>{}</strong><br>
                    <span style="color:#cbd5e1;">{}</span>
                    {}{}
                </td>
            </tr>"#,
            html_escape(&e.file_name),
            html_escape(&e.original_path),
            badge_color,
            html_escape(e.verdict.label_fr()),
            html_escape(e.state.label_fr()),
            html_escape(&e.primary_reason_fr),
            html_escape(&e.software_info.display_name),
            html_escape(&e.software_info.publisher),
            html_escape(&e.software_info.purpose_fr),
            html_escape(e.software_info.replaceability.label_fr()),
            html_escape(&e.software_info.replacement_advice_fr),
            winget_badge,
            url_link
        );
    }

    if rows.is_empty() {
        rows = "<tr><td colspan='4' style='text-align:center;color:#94a3b8;'>Aucun fichier en quarantaine ou supprimé.</td></tr>".to_string();
    }

    let scan_box = if let Some(s) = last_scan {
        format!(
            r#"<div class="card">
                <h2>Dernière analyse : <code>{}</code></h2>
                <p>Fichiers inspectés : <strong>{}</strong> | Sains : <strong style="color:#10b981;">{}</strong> | Infectés : <strong style="color:#ef4444;">{}</strong> | Cracks/Risques : <strong style="color:#f59e0b;">{}</strong> | Suspects : <strong style="color:#eab308;">{}</strong></p>
            </div>"#,
            html_escape(&s.target_path),
            s.total_files_scanned,
            s.clean_count,
            s.infected_count,
            s.riskware_count,
            s.suspicious_count
        )
    } else {
        String::new()
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>Rapport USB Fortress</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background:#0f172a; color:#f1f5f9; margin:0; padding:32px; }}
  h1 {{ color:#38bdf8; margin-bottom:4px; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:12px; padding:20px; margin-top:20px; }}
  table {{ width:100%; border-collapse:collapse; margin-top:12px; font-size:14px; }}
  th, td {{ border-bottom:1px solid #334155; padding:12px; text-align:left; vertical-align:top; }}
  th {{ background:#0f172a; color:#94a3b8; font-weight:600; }}
  code {{ background:#0f172a; padding:2px 6px; border-radius:4px; color:#38bdf8; }}
</style>
</head>
<body>
  <h1>Rapport de Sécurité & Inventaire — USB Fortress</h1>
  <p style="color:#94a3b8;">Généré le {now} • Tentatives d'exécution bloquées : <strong>{}</strong></p>
  {scan_box}
  <div class="card">
    <h2>Inventaire des fichiers supprimés, isolés, assainis ou remplacés ({})</h2>
    <table>
      <thead>
        <tr>
          <th style="width:24%;">Fichier & Verdict</th>
          <th style="width:20%;">Action & Raison</th>
          <th style="width:28%;">À quoi il servait</th>
          <th style="width:28%;">Facilité de remplacement</th>
        </tr>
      </thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
</body>
</html>"#,
        blocked_events.len(),
        entries.len()
    )
}
