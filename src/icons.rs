// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust 4×4 supersampled anti-aliased icons and subtle AirDrop-style
//! sonar rings for RenkuOS Drop, blending glossy BeOS/Haiku 3D charm with
//! Apple Human Interface precision.

#![forbid(unsafe_code)]

use gpui::RenderImage;
use renku_kit::{AaCanvas, aa_cache_key, cached_aa_image};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceIconKind {
    Phone,
    Tablet,
    Desktop,
}

impl DeviceIconKind {
    pub fn from_device_type(device_type: &str) -> Self {
        match device_type.to_ascii_lowercase().as_str() {
            "mobile" | "phone" => Self::Phone,
            "tablet" => Self::Tablet,
            _ => Self::Desktop,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FallbackFileIconKind {
    Image,
    Document,
    Generic,
}

impl FallbackFileIconKind {
    pub fn from_mime(mime: &str) -> Self {
        let lower = mime.to_ascii_lowercase();
        if lower.starts_with("image/") {
            Self::Image
        } else if lower.contains("pdf") || lower.starts_with("text/") {
            Self::Document
        } else {
            Self::Generic
        }
    }
}

fn fill_rrect(
    c: &mut AaCanvas,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    r: f32,
    color: u32,
) {
    if w <= 0.0 || h <= 0.0 {
        return;
    }
    let rad = r.min(w * 0.5).min(h * 0.5).max(0.0);
    if rad <= 0.25 {
        c.fill_triangle((x, y), (x + w, y), (x + w, y + h), color);
        c.fill_triangle((x, y), (x + w, y + h), (x, y + h), color);
        return;
    }
    // Center horizontal & vertical bars + 4 corner circles for smooth 4x4 AA corners.
    let x1 = x + rad;
    let x2 = x + w - rad;
    let y1 = y + rad;
    let y2 = y + h - rad;
    if x2 > x1 {
        c.fill_triangle((x1, y), (x2, y), (x2, y + h), color);
        c.fill_triangle((x1, y), (x2, y + h), (x1, y + h), color);
    }
    if y2 > y1 {
        c.fill_triangle((x, y1), (x + w, y1), (x + w, y2), color);
        c.fill_triangle((x, y1), (x + w, y2), (x, y2), color);
    }
    c.fill_circle(x1, y1, rad, color);
    c.fill_circle(x2, y1, rad, color);
    c.fill_circle(x1, y2, rad, color);
    c.fill_circle(x2, y2, rad, color);
}

fn draw_phone_icon(size: u32, dark: bool) -> AaCanvas {
    let mut c = AaCanvas::new(size, size, 0, 0);
    let s = size as f32;
    let bw = s * 0.48;
    let bh = s * 0.80;
    let bx = (s - bw) * 0.5;
    let by = (s - bh) * 0.5;
    let br = s * 0.095;

    // Soft BeOS-style contact shadow
    fill_rrect(
        &mut c,
        bx + s * 0.025,
        by + s * 0.04,
        bw,
        bh,
        br,
        if dark { 0x0B0D10 } else { 0xC6CDD8 },
    );
    // Metallic outer frame + dark bezel
    fill_rrect(
        &mut c,
        bx,
        by,
        bw,
        bh,
        br,
        if dark { 0x626B7A } else { 0x3A414D },
    );
    let pad = s * 0.032;
    fill_rrect(
        &mut c,
        bx + pad,
        by + pad,
        bw - pad * 2.0,
        bh - pad * 2.0,
        (br - pad).max(1.0),
        0x1A1E26,
    );
    // Glossy ocean-blue BeOS glass screen
    let sx = bx + s * 0.068;
    let sy = by + s * 0.115;
    let sw = bw - s * 0.136;
    let sh = bh - s * 0.245;
    fill_rrect(&mut c, sx, sy, sw, sh, s * 0.03, 0x2B7DE9);
    // Upper sky-blue glossy sheen
    c.fill_triangle((sx, sy), (sx + sw, sy), (sx, sy + sh * 0.62), 0x66B2FF);
    // Subtle lower depth band
    fill_rrect(
        &mut c,
        sx,
        sy + sh * 0.72,
        sw,
        sh * 0.28,
        s * 0.02,
        0x1A5FC2,
    );
    // Top earpiece speaker bar
    c.stroke_line(
        bx + bw * 0.38,
        by + s * 0.072,
        bx + bw * 0.62,
        by + s * 0.072,
        (s * 0.028).max(1.0),
        0x586272,
    );
    // Bottom home button circle
    c.fill_circle(
        bx + bw * 0.5,
        by + bh - s * 0.068,
        s * 0.038,
        0x4A5362,
    );
    c
}

fn draw_tablet_icon(size: u32, dark: bool) -> AaCanvas {
    let mut c = AaCanvas::new(size, size, 0, 0);
    let s = size as f32;
    let bw = s * 0.66;
    let bh = s * 0.80;
    let bx = (s - bw) * 0.5;
    let by = (s - bh) * 0.5;
    let br = s * 0.085;

    fill_rrect(
        &mut c,
        bx + s * 0.025,
        by + s * 0.04,
        bw,
        bh,
        br,
        if dark { 0x0B0D10 } else { 0xC6CDD8 },
    );
    fill_rrect(
        &mut c,
        bx,
        by,
        bw,
        bh,
        br,
        if dark { 0x6B7485 } else { 0x434B58 },
    );
    let pad = s * 0.03;
    fill_rrect(
        &mut c,
        bx + pad,
        by + pad,
        bw - pad * 2.0,
        bh - pad * 2.0,
        (br - pad).max(1.0),
        0x1B1F27,
    );
    let sx = bx + s * 0.068;
    let sy = by + s * 0.085;
    let sw = bw - s * 0.136;
    let sh = bh - s * 0.195;
    fill_rrect(&mut c, sx, sy, sw, sh, s * 0.03, 0x2B7DE9);
    c.fill_triangle((sx, sy), (sx + sw, sy), (sx, sy + sh * 0.58), 0x6EB7FF);
    c.fill_circle(bx + bw * 0.5, by + bh - s * 0.055, s * 0.03, 0x4E5766);
    c
}

fn draw_desktop_icon(size: u32, dark: bool) -> AaCanvas {
    let mut c = AaCanvas::new(size, size, 0, 0);
    let s = size as f32;
    // BeOS/Apple sleek aluminum laptop silhouette (clean 3/4 straight-front craft)
    let lw = s * 0.72;
    let lh = s * 0.48;
    let lx = (s - lw) * 0.5;
    let ly = s * 0.16;
    let lr = s * 0.065;

    // Soft shadow under laptop base
    fill_rrect(
        &mut c,
        s * 0.08,
        s * 0.74,
        s * 0.84,
        s * 0.09,
        s * 0.04,
        if dark { 0x0B0D10 } else { 0xC6CDD8 },
    );
    // Lid outer aluminum rim + dark display bezel
    fill_rrect(
        &mut c,
        lx,
        ly,
        lw,
        lh,
        lr,
        if dark { 0x7A8394 } else { 0x525A68 },
    );
    let pad = s * 0.03;
    fill_rrect(
        &mut c,
        lx + pad,
        ly + pad,
        lw - pad * 2.0,
        lh - pad * 2.0,
        (lr - pad).max(1.0),
        0x1A1E26,
    );
    // Glossy sky-to-ocean blue screen
    let sx = lx + s * 0.062;
    let sy = ly + s * 0.062;
    let sw = lw - s * 0.124;
    let sh = lh - s * 0.124;
    fill_rrect(&mut c, sx, sy, sw, sh, s * 0.025, 0x2B7DE9);
    c.fill_triangle((sx, sy), (sx + sw, sy), (sx, sy + sh * 0.65), 0x72BCFF);
    // Silver aluminum base deck
    let base_x = s * 0.07;
    let base_y = ly + lh + s * 0.015;
    let base_w = s * 0.86;
    let base_h = s * 0.115;
    fill_rrect(
        &mut c,
        base_x,
        base_y,
        base_w,
        base_h,
        s * 0.045,
        if dark { 0x8D96A6 } else { 0xB8C0CC },
    );
    // Top highlight on base lip
    c.stroke_line(
        base_x + s * 0.06,
        base_y + s * 0.025,
        base_x + base_w - s * 0.06,
        base_y + s * 0.025,
        (s * 0.024).max(1.0),
        if dark { 0xB8C0CE } else { 0xE6EAF0 },
    );
    // Center thumb notch
    fill_rrect(
        &mut c,
        s * 0.42,
        base_y,
        s * 0.16,
        s * 0.042,
        s * 0.02,
        if dark { 0x5A6270 } else { 0x858E9C },
    );
    c
}

fn draw_fallback_file_icon(kind: FallbackFileIconKind, size: u32, dark: bool) -> AaCanvas {
    let mut c = AaCanvas::new(size, size, 0, 0);
    let s = size as f32;
    match kind {
        FallbackFileIconKind::Image => {
            let x = s * 0.10;
            let y = s * 0.16;
            let w = s * 0.80;
            let h = s * 0.68;
            fill_rrect(
                &mut c,
                x + s * 0.02,
                y + s * 0.03,
                w,
                h,
                s * 0.08,
                if dark { 0x0B0D10 } else { 0xCBD2DC },
            );
            fill_rrect(
                &mut c,
                x,
                y,
                w,
                h,
                s * 0.08,
                if dark { 0x3C424D } else { 0xFFFFFF },
            );
            let p = s * 0.065;
            fill_rrect(&mut c, x + p, y + p, w - p * 2.0, h - p * 2.0, s * 0.04, 0x6BB5FF);
            // Stylized mountains + sun
            c.fill_circle(x + w * 0.72, y + h * 0.34, s * 0.075, 0xFFE27A);
            c.fill_triangle(
                (x + p, y + h - p),
                (x + w * 0.42, y + h * 0.40),
                (x + w * 0.76, y + h - p),
                0x2B6CB8,
            );
            c.fill_triangle(
                (x + w * 0.44, y + h - p),
                (x + w * 0.72, y + h * 0.48),
                (x + w - p, y + h - p),
                0x1E4E8C,
            );
        }
        FallbackFileIconKind::Document | FallbackFileIconKind::Generic => {
            let w = s * 0.64;
            let h = s * 0.80;
            let x = (s - w) * 0.5;
            let y = (s - h) * 0.5;
            fill_rrect(
                &mut c,
                x + s * 0.025,
                y + s * 0.035,
                w,
                h,
                s * 0.07,
                if dark { 0x0B0D10 } else { 0xCBD2DC },
            );
            fill_rrect(
                &mut c,
                x,
                y,
                w,
                h,
                s * 0.07,
                if dark { 0x3B414C } else { 0xFFFFFF },
            );
            let border = if dark { 0x5A6270 } else { 0xC5CCD6 };
            c.stroke_line(x + s * 0.12, y + h * 0.32, x + w - s * 0.12, y + h * 0.32, (s * 0.05).max(1.5), border);
            c.stroke_line(x + s * 0.12, y + h * 0.50, x + w - s * 0.12, y + h * 0.50, (s * 0.05).max(1.5), border);
            c.stroke_line(x + s * 0.12, y + h * 0.68, x + w * 0.66, y + h * 0.68, (s * 0.05).max(1.5), border);
            if matches!(kind, FallbackFileIconKind::Document) {
                fill_rrect(&mut c, x + s * 0.12, y + h * 0.14, w * 0.40, s * 0.08, s * 0.03, 0x2B7DE9);
            }
        }
    }
    c
}

/// Cached 4×4 AA glossy BeOS × Apple device icon (`Phone`, `Tablet`, `Desktop`).
pub fn device_icon_image(kind: DeviceIconKind, size: u32, dark: bool) -> Arc<RenderImage> {
    let px_size = size.clamp(24, 96);
    let key = aa_cache_key(0x4452_4F50, &(kind, px_size, dark));
    cached_aa_image(key, || match kind {
        DeviceIconKind::Phone => draw_phone_icon(px_size, dark),
        DeviceIconKind::Tablet => draw_tablet_icon(px_size, dark),
        DeviceIconKind::Desktop => draw_desktop_icon(px_size, dark),
    })
}

/// Cached 4×4 AA fallback file-type icon when native Haiku HVIF icon is unavailable.
pub fn fallback_file_icon_image(
    kind: FallbackFileIconKind,
    size: u32,
    dark: bool,
) -> Arc<RenderImage> {
    let px_size = size.clamp(16, 64);
    let key = aa_cache_key(0x4452_4649, &(kind, px_size, dark));
    cached_aa_image(key, || draw_fallback_file_icon(kind, px_size, dark))
}

fn draw_sonar_rings(size: u32, dark: bool) -> AaCanvas {
    let mut c = AaCanvas::new(size, size, 0, 0);
    let s = size as f32;
    let center = s * 0.5;
    let ring_colors: [u32; 4] = if dark {
        [0x2A384D, 0x253143, 0x202A39, 0x1C2430]
    } else {
        [0xCDDDF2, 0xD6E4F5, 0xDFEAF7, 0xE6EFFA]
    };
    let half_stroke = (s * 0.0024).clamp(0.85, 1.6);
    for (i, frac) in [0.16f32, 0.27, 0.38, 0.485].iter().enumerate() {
        let r = s * *frac;
        let col = ring_colors[i];
        c.stroke_circle_directional(
            center,
            center,
            (r - half_stroke).max(0.0),
            r + half_stroke,
            col,
            col,
        );
    }
    c
}

/// Cached subtle AirDrop-inspired concentric sonar rings for the Nearby Devices pane backdrop.
pub fn sonar_rings_image(size: u32, dark: bool) -> Arc<RenderImage> {
    let px_size = size.clamp(220, 480);
    let key = aa_cache_key(0x4452_534E, &(px_size, dark));
    cached_aa_image(key, || draw_sonar_rings(px_size, dark))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_non_empty_device_file_and_sonar_sprites() {
        for kind in [
            DeviceIconKind::Phone,
            DeviceIconKind::Tablet,
            DeviceIconKind::Desktop,
        ] {
            let img_l = device_icon_image(kind, 40, false);
            let img_d = device_icon_image(kind, 40, true);
            assert_eq!(img_l.size(0).width.0, 40);
            assert_eq!(img_d.size(0).height.0, 40);
        }
        assert_eq!(
            DeviceIconKind::from_device_type("mobile"),
            DeviceIconKind::Phone
        );
        assert_eq!(
            DeviceIconKind::from_device_type("desktop"),
            DeviceIconKind::Desktop
        );
        assert_eq!(
            FallbackFileIconKind::from_mime("image/heic"),
            FallbackFileIconKind::Image
        );
        assert_eq!(
            FallbackFileIconKind::from_mime("application/pdf"),
            FallbackFileIconKind::Document
        );
        // Verify every sonar ring actually paints opaque/anti-aliased pixels (regression guard
        // against passing radius/stroke in the wrong order to `stroke_circle_directional`).
        let sonar_canvas = draw_sonar_rings(300, false);
        for frac in [0.16f32, 0.27, 0.38, 0.485] {
            let x = (150.0 + 300.0 * frac).round() as u32;
            let px = sonar_canvas.pixel(x, 150);
            assert!(
                px[3] > 0,
                "expected visible sonar ring pixel at x={x} (frac={frac}), got {px:?}"
            );
        }
        let sonar = sonar_rings_image(300, false);
        assert_eq!(sonar.size(0).width.0, 300);
    }
}
