use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Frame, Margin, Pos2, Rect, Response, RichText,
    Sense, Stroke, StrokeKind, TextStyle, Ui, Vec2, Visuals,
};

// ============================================================================
// CYBER-FORENSIC OBSIDIAN DESIGN TOKENS
// ============================================================================
pub const BG_CANVAS: Color32 = Color32::from_rgb(9, 13, 22);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(13, 18, 30);
pub const BG_TOPBAR: Color32 = Color32::from_rgb(12, 17, 29);
pub const BG_CARD: Color32 = Color32::from_rgb(17, 24, 39);
pub const BG_ELEVATED: Color32 = Color32::from_rgb(24, 34, 54);
pub const BG_INPUT: Color32 = Color32::from_rgb(11, 16, 27);
pub const BG_SELECTED: Color32 = Color32::from_rgb(22, 43, 77);

pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(36, 49, 74);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(53, 72, 107);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(148, 163, 184);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);

pub const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(14, 165, 233);
pub const STATUS_SAFE: Color32 = Color32::from_rgb(16, 185, 129);
pub const STATUS_WARN: Color32 = Color32::from_rgb(245, 158, 11);
pub const STATUS_DANGER: Color32 = Color32::from_rgb(244, 63, 94);
pub const STATUS_PURPLE: Color32 = Color32::from_rgb(168, 85, 247);

pub fn with_alpha(c: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), alpha)
}

/// Applies the cohesive dark Obsidian/Cyber-Forensic visual language across all native widgets.
pub fn apply_fortress_theme(ctx: &egui::Context) {
    let mut style = (*ctx.global_style()).clone();

    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(19.0, FontFamily::Proportional),
        ),
        (TextStyle::Body, FontId::new(13.5, FontFamily::Proportional)),
        (
            TextStyle::Button,
            FontId::new(13.0, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(11.5, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(12.0, FontFamily::Monospace),
        ),
    ]
    .into();

    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.scroll.bar_width = 7.0;

    let mut visuals = Visuals::dark();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_CARD;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_ELEVATED;
    visuals.override_text_color = Some(TEXT_PRIMARY);

    visuals.selection.bg_fill = with_alpha(ACCENT_BLUE, 75);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT_CYAN);
    visuals.hyperlink_color = ACCENT_CYAN;

    let cr = CornerRadius::same(7);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_SECONDARY);
    visuals.widgets.noninteractive.corner_radius = cr;

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = cr;

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(32, 46, 74);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(32, 46, 74);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT_CYAN);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = cr;

    visuals.widgets.active.bg_fill = BG_SELECTED;
    visuals.widgets.active.weak_bg_fill = BG_SELECTED;
    visuals.widgets.active.bg_stroke = Stroke::new(1.2, ACCENT_CYAN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.active.corner_radius = cr;

    style.visuals = visuals;
    ctx.set_global_style(style);
}

/// Generates a crisp 64x64 RGBA Shield & Lock application icon for the Windows titlebar & taskbar.
pub fn build_app_icon() -> egui::IconData {
    let w = 64usize;
    let h = 64usize;
    let mut rgba = vec![0u8; w * h * 4];

    for y in 0..h {
        for x in 0..w {
            let fx = (x as f32 - 31.5) / 31.5;
            let fy = (y as f32 - 31.5) / 31.5;

            // Rounded square outer badge
            let max_c = fx.abs().max(fy.abs());
            let corner_dist = ((fx.abs() - 0.65).max(0.0).powi(2)
                + (fy.abs() - 0.65).max(0.0).powi(2))
            .sqrt();
            let inside_badge = max_c <= 0.94 && corner_dist <= 0.30;

            let idx = (y * w + x) * 4;
            if !inside_badge {
                continue;
            }

            // Shield contour math
            let sy = (y as f32 - 12.0) / 42.0; // 0.0 at top, 1.0 at bottom tip
            let half_width = if sy < 0.0 || sy > 1.0 {
                -1.0
            } else if sy < 0.45 {
                0.56
            } else {
                0.56 * (1.0 - ((sy - 0.45) / 0.55).powf(1.35))
            };
            let abs_x = fx.abs();
            let inside_shield = sy >= 0.0 && sy <= 1.0 && abs_x <= half_width;
            let shield_border = inside_shield && (abs_x >= half_width - 0.085 || sy <= 0.075);

            // Inner keyhole / lock core
            let lock_body = sy >= 0.42 && sy <= 0.68 && abs_x <= 0.19;
            let lock_shackle = sy >= 0.25
                && sy <= 0.43
                && abs_x <= 0.13
                && (abs_x >= 0.07 || sy <= 0.31);

            let (r, g, b) = if lock_body || lock_shackle {
                (56, 189, 248) // Glowing cyan lock
            } else if shield_border {
                (16, 185, 129) // Emerald-cyan shield rim
            } else if inside_shield {
                (19, 34, 60) // Deep cobalt shield interior
            } else {
                (11, 16, 28) // Obsidian badge background
            };

            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = 255;
        }
    }

    egui::IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    }
}

// ============================================================================
// STANDARDIZED CARD FRAMES
// ============================================================================
pub fn card_frame() -> Frame {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(16))
}

pub fn sub_card_frame(border_color: Color32, bg_color: Color32) -> Frame {
    Frame::new()
        .fill(bg_color)
        .stroke(Stroke::new(1.0, border_color))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::same(13))
}

// ============================================================================
// CUSTOM VECTOR GRAPHICS & BESPOKE UI COMPONENTS
// ============================================================================
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavIcon {
    Drives,
    Forensics,
    Vault,
    ShieldLog,
    Reports,
}

fn paint_nav_icon(painter: &egui::Painter, center: Pos2, icon: NavIcon, color: Color32) {
    let s = Stroke::new(1.6, color);
    match icon {
        NavIcon::Drives => {
            let r = Rect::from_center_size(center, Vec2::new(15.0, 11.0));
            painter.rect_stroke(r, CornerRadius::same(2), s, StrokeKind::Inside);
            painter.line_segment(
                [
                    Pos2::new(r.left() + 3.0, center.y + 2.0),
                    Pos2::new(r.right() - 6.0, center.y + 2.0),
                ],
                s,
            );
            painter.circle_filled(Pos2::new(r.right() - 3.2, center.y + 2.0), 1.4, color);
        }
        NavIcon::Forensics => {
            let c = Pos2::new(center.x - 1.5, center.y - 1.5);
            painter.circle_stroke(c, 5.2, s);
            painter.line_segment(
                [
                    Pos2::new(c.x + 3.8, c.y + 3.8),
                    Pos2::new(center.x + 6.8, center.y + 6.8),
                ],
                Stroke::new(2.0, color),
            );
        }
        NavIcon::Vault => {
            let r = Rect::from_center_size(Pos2::new(center.x, center.y + 2.2), Vec2::new(13.0, 9.5));
            painter.rect_stroke(r, CornerRadius::same(2), s, StrokeKind::Inside);
            painter.circle_filled(r.center(), 1.5, color);
            // Lock shackle
            let top_c = Pos2::new(center.x, r.top());
            painter.line_segment(
                [Pos2::new(top_c.x - 3.2, top_c.y), Pos2::new(top_c.x - 3.2, top_c.y - 3.8)],
                s,
            );
            painter.line_segment(
                [Pos2::new(top_c.x + 3.2, top_c.y), Pos2::new(top_c.x + 3.2, top_c.y - 3.8)],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(top_c.x - 3.2, top_c.y - 3.8),
                    Pos2::new(top_c.x + 3.2, top_c.y - 3.8),
                ],
                s,
            );
        }
        NavIcon::ShieldLog => {
            let top = Pos2::new(center.x, center.y - 7.0);
            let tl = Pos2::new(center.x - 6.0, center.y - 4.5);
            let tr = Pos2::new(center.x + 6.0, center.y - 4.5);
            let bl = Pos2::new(center.x - 5.0, center.y + 2.0);
            let br = Pos2::new(center.x + 5.0, center.y + 2.0);
            let bot = Pos2::new(center.x, center.y + 7.2);
            painter.add(egui::Shape::closed_line(vec![top, tr, br, bot, bl, tl], s));
        }
        NavIcon::Reports => {
            let r = Rect::from_center_size(center, Vec2::new(12.0, 15.0));
            painter.rect_stroke(r, CornerRadius::same(2), s, StrokeKind::Inside);
            for dy in [-3.2, 0.0, 3.2] {
                painter.line_segment(
                    [
                        Pos2::new(r.left() + 2.8, center.y + dy),
                        Pos2::new(r.right() - 2.8, center.y + dy),
                    ],
                    Stroke::new(1.3, color),
                );
            }
        }
    }
}

/// Animated Cyber-Shield Emblem drawn with vector shapes in the sidebar header.
pub fn draw_animated_shield_brand(ui: &mut Ui, active: bool) {
    let time = ui.input(|i| i.time) as f32;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(40.0, 40.0), Sense::hover());
    let painter = ui.painter();
    let c = rect.center();

    let base_col = if active { STATUS_SAFE } else { STATUS_WARN };
    if active {
        let pulse = ((time * 2.4).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
        let radius = 14.0 + pulse * 5.5;
        let alpha = ((1.0 - pulse) * 75.0) as u8;
        painter.circle_stroke(c, radius, Stroke::new(1.5, with_alpha(ACCENT_CYAN, alpha)));
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(45));
    }

    painter.circle_filled(c, 16.0, with_alpha(ACCENT_BLUE, 28));
    painter.circle_stroke(c, 16.0, Stroke::new(1.2, with_alpha(ACCENT_CYAN, 90)));

    let pts = vec![
        Pos2::new(c.x, c.y - 9.5),
        Pos2::new(c.x + 8.0, c.y - 6.2),
        Pos2::new(c.x + 6.8, c.y + 2.5),
        Pos2::new(c.x, c.y + 9.8),
        Pos2::new(c.x - 6.8, c.y + 2.5),
        Pos2::new(c.x - 8.0, c.y - 6.2),
    ];
    painter.add(egui::Shape::convex_polygon(
        pts.clone(),
        with_alpha(base_col, 42),
        Stroke::new(1.8, ACCENT_CYAN),
    ));
    painter.circle_filled(c, 2.6, base_col);
}

/// Custom Sidebar Navigation Row with vector icon, active left indicator bar, and counter pill.
pub fn sidebar_nav_button(
    ui: &mut Ui,
    icon: NavIcon,
    label: &str,
    badge: Option<(usize, Color32)>,
    selected: bool,
) -> bool {
    let desired = Vec2::new(ui.available_width(), 38.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let painter = ui.painter();
    if selected {
        painter.rect(
            rect,
            CornerRadius::same(8),
            BG_SELECTED,
            Stroke::new(1.0, with_alpha(ACCENT_CYAN, 110)),
            StrokeKind::Inside,
        );
        // Active left accent bar
        let bar = Rect::from_min_size(
            Pos2::new(rect.left(), rect.top() + 7.0),
            Vec2::new(3.5, rect.height() - 14.0),
        );
        painter.rect_filled(bar, CornerRadius::same(2), ACCENT_CYAN);
    } else if resp.hovered() {
        painter.rect_filled(rect, CornerRadius::same(8), BG_ELEVATED);
    }

    let fg = if selected {
        Color32::WHITE
    } else if resp.hovered() {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };

    paint_nav_icon(
        painter,
        Pos2::new(rect.left() + 20.0, rect.center().y),
        icon,
        if selected { ACCENT_CYAN } else { fg },
    );

    painter.text(
        Pos2::new(rect.left() + 38.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::new(13.5, FontFamily::Proportional),
        fg,
    );

    if let Some((count, col)) = badge {
        if count > 0 {
            let text = if count > 99 {
                "99+".to_string()
            } else {
                count.to_string()
            };
            let pill_w = 24.0 + (text.len().saturating_sub(1) as f32 * 5.5);
            let pill_rect = Rect::from_center_size(
                Pos2::new(rect.right() - pill_w * 0.5 - 8.0, rect.center().y),
                Vec2::new(pill_w, 19.0),
            );
            painter.rect(
                pill_rect,
                CornerRadius::same(9),
                with_alpha(col, 42),
                Stroke::new(1.0, with_alpha(col, 150)),
                StrokeKind::Inside,
            );
            painter.text(
                pill_rect.center(),
                egui::Align2::CENTER_CENTER,
                text,
                FontId::new(11.0, FontFamily::Proportional),
                col,
            );
        }
    }

    resp.clicked()
}

/// Sleek Windows-11 / iOS style animated pill toggle switch.
pub fn toggle_switch(ui: &mut Ui, on: &mut bool, id_salt: &str) -> Response {
    let size = Vec2::new(38.0, 20.0);
    let (rect, mut response) = ui.allocate_exact_size(size, Sense::click());
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }

    let switch_id = ui.scope_id().with(id_salt).with(rect.min.x as i32);
    let how_on = ui.ctx().animate_bool_responsive(switch_id, *on);
    let bg = if *on {
        ACCENT_BLUE
    } else {
        Color32::from_rgb(38, 50, 74)
    };
    let border = if *on { ACCENT_CYAN } else { BORDER_STRONG };

    let radius = 0.5 * rect.height();
    ui.painter().rect(
        rect,
        CornerRadius::same(radius as u8),
        bg,
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
    let center = Pos2::new(circle_x, rect.center().y);
    ui.painter().circle_filled(center, radius - 3.0, Color32::WHITE);
    response
}

/// Renders a crisp rounded status pill badge.
pub fn status_pill(ui: &mut Ui, text: &str, color: Color32, with_dot: bool) {
    let font = FontId::new(11.5, FontFamily::Proportional);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font, color);
    let dot_space = if with_dot { 12.0 } else { 0.0 };
    let size = Vec2::new(galley.size().x + 16.0 + dot_space, 22.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());

    ui.painter().rect(
        rect,
        CornerRadius::same(11),
        with_alpha(color, 34),
        Stroke::new(1.0, with_alpha(color, 130)),
        StrokeKind::Inside,
    );

    let mut text_x = rect.left() + 8.0;
    if with_dot {
        ui.painter()
            .circle_filled(Pos2::new(rect.left() + 9.5, rect.center().y), 3.2, color);
        text_x += 10.5;
    }
    ui.painter().galley(
        Pos2::new(text_x, rect.center().y - galley.size().y * 0.5),
        galley,
        color,
    );
}

#[derive(Debug, Clone, Copy)]
pub enum ButtonVariant {
    Primary,
    PurpleSanitize,
    EmeraldReplace,
    CrimsonDanger,
    Subtle,
}

/// Styled semantic button with unified height, border sheen, and hover brightness.
pub fn action_button(ui: &mut Ui, label: &str, variant: ButtonVariant) -> bool {
    let (bg, border, fg) = match variant {
        ButtonVariant::Primary => (
            Color32::from_rgb(3, 105, 161),
            ACCENT_CYAN,
            Color32::WHITE,
        ),
        ButtonVariant::PurpleSanitize => (
            Color32::from_rgb(107, 33, 168),
            STATUS_PURPLE,
            Color32::WHITE,
        ),
        ButtonVariant::EmeraldReplace => (
            Color32::from_rgb(4, 120, 87),
            STATUS_SAFE,
            Color32::WHITE,
        ),
        ButtonVariant::CrimsonDanger => (
            Color32::from_rgb(159, 18, 57),
            STATUS_DANGER,
            Color32::WHITE,
        ),
        ButtonVariant::Subtle => (BG_ELEVATED, BORDER_STRONG, TEXT_PRIMARY),
    };

    let font = FontId::new(12.5, FontFamily::Proportional);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font, fg);
    let size = Vec2::new(galley.size().x + 22.0, 29.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());

    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let fill = if resp.is_pointer_button_down_on() {
        Color32::from_rgb(
            bg.r().saturating_sub(18),
            bg.g().saturating_sub(18),
            bg.b().saturating_sub(18),
        )
    } else if resp.hovered() {
        Color32::from_rgb(
            bg.r().saturating_add(22),
            bg.g().saturating_add(22),
            bg.b().saturating_add(22),
        )
    } else {
        bg
    };

    ui.painter().rect(
        rect,
        CornerRadius::same(7),
        fill,
        Stroke::new(if resp.hovered() { 1.3 } else { 1.0 }, border),
        StrokeKind::Inside,
    );
    ui.painter().galley(
        Pos2::new(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        fg,
    );
    resp.clicked()
}

/// Sleek horizontal gauge bar for disk capacity or Shannon entropy (`0.0 .. 1.0`).
pub fn meter_bar(ui: &mut Ui, fraction: f32, fill_color: Color32, height: f32) {
    let frac = fraction.clamp(0.0, 1.0);
    let desired = Vec2::new(ui.available_width(), height);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());

    let cr = CornerRadius::same((height * 0.5) as u8);
    ui.painter().rect(
        rect,
        cr,
        BG_INPUT,
        Stroke::new(1.0, BORDER_SUBTLE),
        StrokeKind::Inside,
    );

    if frac > 0.005 {
        let fill_w = (rect.width() * frac).max(height);
        let fill_rect = Rect::from_min_size(rect.min, Vec2::new(fill_w.min(rect.width()), height));
        ui.painter().rect_filled(fill_rect, cr, fill_color);
    }
}

/// Top-accented KPI metric card.
pub fn kpi_metric_card(
    ui: &mut Ui,
    width: f32,
    title: &str,
    value: &str,
    subtitle: &str,
    accent: Color32,
) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, 78.0),
        egui::Layout::top_down(egui::Align::Min),
        |ui| {
            let f = Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(14, 11));
            let resp = f.show(ui, |ui| {
                ui.set_min_width((width - 30.0).max(60.0));
                ui.label(RichText::new(title).size(11.5).color(TEXT_SECONDARY));
                ui.add_space(2.0);
                ui.label(RichText::new(value).size(22.0).strong().color(accent));
                ui.label(RichText::new(subtitle).size(11.0).color(TEXT_MUTED));
            });
            // Top colored accent stripe
            let r = resp.response.rect;
            let stripe = Rect::from_min_size(
                Pos2::new(r.left() + 10.0, r.top()),
                Vec2::new((r.width() - 20.0).max(10.0), 2.5),
            );
            ui.painter()
                .rect_filled(stripe, CornerRadius::same(2), accent);
        },
    );
}

pub fn section_heading(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(18.5).strong().color(TEXT_PRIMARY));
    ui.label(RichText::new(subtitle).size(12.5).color(TEXT_SECONDARY));
    ui.add_space(8.0);
}

pub fn format_bytes_fr(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} To", b / TB)
    } else if b >= GB {
        format!("{:.2} Go", b / GB)
    } else if b >= MB {
        format!("{:.2} Mo", b / MB)
    } else if b >= KB {
        format!("{:.1} Ko", b / KB)
    } else {
        format!("{bytes} o")
    }
}
