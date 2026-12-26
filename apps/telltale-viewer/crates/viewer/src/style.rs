//! Small shared pieces.

use rune::{Color, El, el, row, text};
use rune_kit::Kit;
use telltale_reader::Severity;

pub fn severity_color(s: Severity, k: &Kit) -> Color {
    match s {
        Severity::Critical => k.c.danger.icon,
        Severity::High => k.c.warning.icon,
        Severity::Medium | Severity::Warning => k.c.info.icon,
        Severity::Low | Severity::Informational => k.c.icon_faint,
    }
}

/// A severity in words, so colour is never the only sign.
pub fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Warning => "Warning",
        Severity::Low => "Low",
        Severity::Informational => "Info",
    }
}

pub fn dot(c: Color) -> El {
    el().size(8.0, 8.0).radius(4.0).fill(c)
}

pub fn severity(s: Severity, k: &Kit) -> El {
    row()
        .gap(8.0)
        .center_y()
        .child(dot(severity_color(s, k)))
        .child(text(severity_name(s)).font(k.ty.text_small_medium).color(k.c.text_base))
}

pub fn rule(k: &Kit) -> El {
    el().w_full().h(1.0).fill(k.c.border_muted)
}
