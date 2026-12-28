// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

mod ui;

use crate::ui::{DropLaunchConfig, DropView};
use gpui::{AppContext, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use gpui_renku::RenkuPlatform;
use renku_drop::background::{BackgroundConfig, run_background_receiver};
use renku_drop::i18n::{APP_SIGNATURE, Catalog};
use renku_drop_core::model::{default_settings_dir, safe_ui_scale};
use renku_kit::HaikuTheme;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut force_dark: Option<bool> = None;
    let mut background_mode = false;
    let mut locale_override: Option<String> = None;
    let mut settings_dir: Option<PathBuf> = None;
    let mut download_dir_override: Option<PathBuf> = None;
    let mut port_override: Option<u16> = None;
    let mut use_https = true;
    let mut initial_files: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dark" => force_dark = Some(true),
            "--light" => force_dark = Some(false),
            "--background" => background_mode = true,
            "--plain-http" => use_https = false,
            "--locale" => {
                if let Some(v) = args.get(i + 1) {
                    locale_override = Some(v.clone());
                    i += 1;
                }
            }
            "--settings-dir" => {
                if let Some(v) = args.get(i + 1) {
                    settings_dir = Some(PathBuf::from(v));
                    i += 1;
                }
            }
            "--download-dir" => {
                if let Some(v) = args.get(i + 1) {
                    download_dir_override = Some(PathBuf::from(v));
                    i += 1;
                }
            }
            "--port" => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(p) = v.parse::<u16>()
                {
                    port_override = Some(p);
                    i += 1;
                }
            }
            "-h" | "--help" => {
                println!(
                    "Usage: renku-drop [--background] [--dark|--light] [--locale CODE] [--port PORT] [FILES...]"
                );
                return ExitCode::SUCCESS;
            }
            other if !other.starts_with('-') => {
                initial_files.push(PathBuf::from(other));
            }
            _ => {}
        }
        i += 1;
    }

    let is_custom_env =
        settings_dir.is_some() || download_dir_override.is_some() || port_override.is_some();
    let resolved_settings_dir = settings_dir.unwrap_or_else(default_settings_dir);

    if background_mode {
        return match run_background_receiver(
            BackgroundConfig {
                settings_dir: resolved_settings_dir,
                download_dir_override,
                port_override,
                use_https,
                locale_override,
            },
            None,
            None,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("RenkuDrop background receiver failed: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let catalog = Catalog::load(locale_override.as_deref());
    let title = catalog.tr("Drop").to_string();
    let launch_cfg = DropLaunchConfig {
        settings_dir: resolved_settings_dir,
        download_dir_override,
        port_override,
        use_https,
        allow_bg_handoff: !is_custom_env,
        initial_files,
    };

    let platform = match RenkuPlatform::new(APP_SIGNATURE) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to initialize RenkuPlatform: {e}");
            return ExitCode::FAILURE;
        }
    };
    Application::with_platform(platform).run(move |cx| {
        let mut theme = HaikuTheme::from_system();
        let sys_plain = theme.plain_font_size;
        let sys_bold = theme.bold_font_size;
        if let Some(dark) = force_dark {
            theme = if dark {
                HaikuTheme::dark()
            } else {
                HaikuTheme::light()
            };
            theme.plain_font_size = sys_plain;
            theme.bold_font_size = sys_bold;
        }
        let s = safe_ui_scale(theme.plain_font_size);
        let (disp_w, disp_h) = cx
            .primary_display()
            .map(|d| {
                let b = d.bounds();
                (f32::from(b.size.width), f32::from(b.size.height))
            })
            .unwrap_or((1024.0, 768.0));
        let win_w = (960.0 * s).round().min((disp_w - 48.0).max(640.0));
        let win_h = (620.0 * s).round().min((disp_h - 90.0).max(460.0));
        let bounds = Bounds::centered(None, size(px(win_w), px(win_h)), cx);

        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some(title.clone().into()),
                    ..Default::default()
                }),
                focus: true,
                show: true,
                ..Default::default()
            },
            move |window, cx| {
                window.set_rem_size(px(16.0 * s));
                cx.new(|cx| DropView::new(theme, catalog, launch_cfg, window, cx))
            },
        )
        .detach();
    });

    ExitCode::SUCCESS
}
