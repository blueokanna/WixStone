use std::sync::Arc;

use eframe::egui::{self, Color32, Stroke, pos2, vec2};

#[cfg(windows)]
use crate::platform;

pub(super) const PAPER: Color32 = Color32::from_rgb(243, 246, 252);
pub(super) const BORDER: Color32 = Color32::from_rgb(214, 223, 238);
pub(super) const INK: Color32 = Color32::from_rgb(22, 36, 64);
pub(super) const MUTED: Color32 = Color32::from_rgb(85, 102, 131);
pub(super) const BLUE: Color32 = Color32::from_rgb(39, 82, 212);
pub(super) const TINT: Color32 = Color32::from_rgb(229, 237, 255);
pub(super) const GREEN: Color32 = Color32::from_rgb(10, 119, 86);
pub(super) const ALERT: Color32 = Color32::from_rgb(174, 43, 61);
const MINT: Color32 = Color32::from_rgb(114, 244, 203);

pub(super) fn configure(ctx: &egui::Context) -> bool {
    ctx.set_theme(egui::Theme::Light);
    let mut style = egui::Style {
        visuals: egui::Visuals::light(),
        ..Default::default()
    };
    let v = &mut style.visuals;
    v.panel_fill = PAPER;
    v.window_fill = Color32::WHITE;
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.text_edit_bg_color = Some(Color32::WHITE);
    v.weak_text_color = Some(MUTED);
    v.selection.bg_fill = TINT;
    v.selection.stroke = Stroke::new(1.0, BLUE);
    v.hyperlink_color = BLUE;
    v.widgets.noninteractive.fg_stroke.color = INK;
    v.widgets.noninteractive.bg_stroke.color = BORDER;
    v.widgets.noninteractive.weak_bg_fill = PAPER;
    for (widget, bg, border) in [
        (&mut v.widgets.inactive, Color32::WHITE, BORDER),
        (
            &mut v.widgets.hovered,
            PAPER,
            Color32::from_rgb(138, 167, 233),
        ),
        (&mut v.widgets.active, TINT, BLUE),
        (&mut v.widgets.open, TINT, BLUE),
    ] {
        widget.weak_bg_fill = bg;
        widget.bg_fill = bg;
        widget.bg_stroke = Stroke::new(1.0, border);
        widget.fg_stroke.color = INK;
        widget.corner_radius = 8.into();
        widget.expansion = 0.0;
    }
    style.spacing.item_spacing = vec2(9.0, 8.0);
    style.spacing.interact_size.y = 36.0;
    style.spacing.button_padding = vec2(10.0, 8.0);
    for kind in [egui::TextStyle::Body, egui::TextStyle::Button] {
        style
            .text_styles
            .insert(kind, egui::FontId::proportional(15.0));
    }
    ctx.set_global_style(style);
    load_fonts(ctx)
}

const MARK: [egui::Pos2; 5] = [
    pos2(7.0, 12.0),
    pos2(13.5, 28.0),
    pos2(20.0, 16.0),
    pos2(26.5, 28.0),
    pos2(33.0, 12.0),
];

pub(super) fn logo(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(40.0, 40.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 12, BLUE);
    let points = MARK.map(|point| rect.min + point.to_vec2());
    ui.painter()
        .line(points.to_vec(), Stroke::new(3.6, Color32::WHITE));
    ui.painter().circle_filled(points[4], 3.0, MINT);
}

pub(super) fn icon() -> egui::IconData {
    let mut rgba = Vec::with_capacity(80 * 80 * 4);
    for y in 0..80 {
        for x in 0..80 {
            let p = pos2(x as f32 + 0.5, y as f32 + 0.5) / 2.0;
            let color = if p.distance(MARK[4]) < 3.0 {
                MINT
            } else if MARK.windows(2).any(|pair| {
                let d = pair[1] - pair[0];
                let t = ((p - pair[0]).dot(d) / d.length_sq()).clamp(0.0, 1.0);
                p.distance(pair[0] + t * d) <= 1.8
            }) {
                Color32::WHITE
            } else if p.distance(p.clamp(pos2(12.0, 12.0), pos2(28.0, 28.0))) <= 12.0 {
                BLUE
            } else {
                Color32::TRANSPARENT
            };
            rgba.extend(color.to_array());
        }
    }
    egui::IconData {
        rgba,
        width: 80,
        height: 80,
    }
}

fn load_fonts(ctx: &egui::Context) -> bool {
    #[cfg(windows)]
    let paths = [platform::system_dir()
        .map(|p| p.join(r"..\Fonts\msyh.ttc"))
        .unwrap_or_default()];
    #[cfg(unix)]
    let paths = [
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    ];
    let Some(data) = paths.into_iter().find_map(|p| std::fs::read(p).ok()) else {
        return false;
    };
    let mut fonts = egui::FontDefinitions::default();
    fonts
        .font_data
        .insert("cjk".into(), Arc::new(egui::FontData::from_owned(data)));
    for family in fonts.families.values_mut() {
        family.push("cjk".into());
    }
    ctx.set_fonts(fonts);
    true
}
