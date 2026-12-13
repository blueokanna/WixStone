use std::sync::Arc;

use eframe::egui::{self, Color32, Stroke, pos2, vec2};

#[cfg(windows)]
use crate::platform;

use super::appearance::Theme;

const BLUE: Color32 = Color32::from_rgb(39, 82, 212);
const MINT: Color32 = Color32::from_rgb(114, 244, 203);

pub(super) struct Palette {
    pub page: Color32,
    pub surface: Color32,
    pub input: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub tint: Color32,
    pub hover: Color32,
    pub success: Color32,
    pub danger: Color32,
}

impl Theme {
    pub fn palette(self) -> Palette {
        let rgb = Color32::from_rgb;
        match self {
            Self::Light => Palette {
                page: rgb(243, 246, 252),
                surface: Color32::WHITE,
                input: rgb(250, 251, 255),
                border: rgb(203, 214, 232),
                text: rgb(22, 36, 64),
                muted: rgb(78, 96, 126),
                accent: BLUE,
                tint: rgb(229, 237, 255),
                hover: rgb(238, 243, 255),
                success: rgb(5, 111, 78),
                danger: rgb(176, 37, 57),
            },
            Self::Dark => Palette {
                page: rgb(15, 20, 31),
                surface: rgb(26, 34, 49),
                input: rgb(20, 27, 40),
                border: rgb(61, 77, 103),
                text: rgb(235, 241, 253),
                muted: rgb(171, 186, 211),
                accent: rgb(152, 185, 255),
                tint: rgb(37, 58, 97),
                hover: rgb(41, 53, 74),
                success: rgb(86, 224, 178),
                danger: rgb(255, 146, 155),
            },
            Self::Amoled => Palette {
                page: Color32::BLACK,
                surface: Color32::BLACK,
                input: rgb(9, 10, 13),
                border: rgb(56, 60, 69),
                text: rgb(246, 247, 250),
                muted: rgb(178, 183, 196),
                accent: rgb(139, 195, 255),
                tint: rgb(12, 37, 63),
                hover: rgb(24, 27, 34),
                success: MINT,
                danger: rgb(255, 139, 153),
            },
        }
    }

    pub fn apply(self, ctx: &egui::Context) {
        let p = self.palette();
        let base = egui::Theme::from_dark_mode(self != Self::Light);
        ctx.set_theme(base);
        let mut style = base.default_style();
        let v = &mut style.visuals;
        v.panel_fill = p.page;
        v.window_fill = p.surface;
        v.window_stroke = Stroke::new(1.0, p.border);
        v.extreme_bg_color = p.input;
        v.faint_bg_color = p.hover;
        v.text_edit_bg_color = Some(p.input);
        v.weak_text_color = Some(p.muted);
        v.selection.bg_fill = p.tint;
        v.selection.stroke = Stroke::new(1.0, p.accent);
        v.text_cursor.stroke.color = p.accent;
        v.hyperlink_color = p.accent;
        v.error_fg_color = p.danger;
        if self == Self::Amoled {
            v.window_shadow = egui::epaint::Shadow::NONE;
            v.popup_shadow = egui::epaint::Shadow::NONE;
        }
        v.widgets.noninteractive.fg_stroke.color = p.text;
        v.widgets.noninteractive.bg_stroke.color = p.border;
        v.widgets.noninteractive.bg_fill = p.surface;
        v.widgets.noninteractive.weak_bg_fill = p.page;
        for (widget, bg, border) in [
            (&mut v.widgets.inactive, p.input, p.border),
            (&mut v.widgets.hovered, p.hover, p.accent),
            (&mut v.widgets.active, p.tint, p.accent),
            (&mut v.widgets.open, p.tint, p.accent),
        ] {
            widget.weak_bg_fill = bg;
            widget.bg_fill = bg;
            widget.bg_stroke = Stroke::new(1.0, border);
            widget.fg_stroke.color = p.text;
            widget.corner_radius = 8.into();
            widget.expansion = 0.0;
        }
        style.spacing.scroll.foreground_color = true;
        style.spacing.item_spacing = vec2(9.0, 8.0);
        style.spacing.interact_size.y = 36.0;
        style.spacing.button_padding = vec2(10.0, 8.0);
        for kind in [egui::TextStyle::Body, egui::TextStyle::Button] {
            style
                .text_styles
                .insert(kind, egui::FontId::proportional(15.0));
        }
        ctx.set_global_style(style);
    }
}

pub(super) fn theme_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let response = ui.add_sized([36.0, 36.0], egui::Button::new("").corner_radius(12));
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label));
    let center = response.rect.center();
    let ink = ui.style().interact(&response).fg_stroke.color;
    ui.painter()
        .circle_stroke(center, 8.0, Stroke::new(1.6, ink));
    let half = egui::Rect::from_min_max(response.rect.min, response.rect.center_bottom());
    ui.painter()
        .with_clip_rect(half)
        .circle_filled(center, 8.0, ink);
    response.on_hover_text(label)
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

pub(super) fn load_fonts(ctx: &egui::Context) -> bool {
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
