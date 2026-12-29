// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

mod ui;

use crate::ui::{DropLaunchConfig, DropView};
use gpui::{AppContext, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use gpui_renku::RenkuPlatform;
use renku_drop::background::{BackgroundConfig, run_background_receiver};
use renku_drop::i18n::{APP_SIGNATURE, Catalog};
use renku_drop::menus::DropTab;
use renku_drop_core::model::{
    LOCALSEND_DEFAULT_PORT, LOCALSEND_PROTOCOL_VERSION, LocalSendInfoDto, collect_files_from_path,
    default_settings_dir, safe_ui_scale,
};
use renku_drop_core::protocol::{
    SendError, probe_peer_info, send_files_to_peer, send_text_to_peer,
};
use renku_drop_core::tls::TlsIdentity;
use renku_kit::HaikuTheme;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

fn parse_host_port(spec: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some((host, port_s)) = spec.rsplit_once(':') {
        let port = port_s
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{spec}'"))?;
        Ok((host.to_string(), port))
    } else {
        Ok((spec.to_string(), default_port))
    }
}

fn sender_info_for_cli(ident: &TlsIdentity, use_https: bool) -> LocalSendInfoDto {
    LocalSendInfoDto {
        alias: "RenkuOS".into(),
        version: LOCALSEND_PROTOCOL_VERSION.into(),
        device_model: Some("RenkuOS".into()),
        device_type: Some("desktop".into()),
        fingerprint: ident.fingerprint.clone(),
        port: Some(LOCALSEND_DEFAULT_PORT),
        protocol: Some(if use_https { "https" } else { "http" }.into()),
        download: false,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut force_dark: Option<bool> = None;
    let mut background_mode = false;
    let mut locale_override: Option<String> = None;
    let mut settings_dir: Option<PathBuf> = None;
    let mut download_dir_override: Option<PathBuf> = None;
    let mut port_override: Option<u16> = None;
    let mut use_https = true;
    let mut initial_tab = DropTab::Send;
    let mut probe_target: Option<String> = None;
    let mut send_file_target: Option<String> = None;
    let mut send_text_target: Option<(String, String)> = None;
    let mut pin_arg: Option<String> = None;
    let mut initial_files: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dark" => force_dark = Some(true),
            "--light" => force_dark = Some(false),
            "--background" => background_mode = true,
            "--plain-http" => use_https = false,
            "--tab" => {
                if let Some(v) = args.get(i + 1) {
                    initial_tab = match v.as_str() {
                        "send" => DropTab::Send,
                        "receive" => DropTab::Receive,
                        "history" => DropTab::History,
                        other => {
                            eprintln!("Unknown --tab value '{other}' (send|receive|history)");
                            return ExitCode::FAILURE;
                        }
                    };
                    i += 1;
                }
            }
            "--probe" => {
                if let Some(v) = args.get(i + 1) {
                    probe_target = Some(v.clone());
                    i += 1;
                } else {
                    eprintln!("--probe requires <ip[:port]>");
                    return ExitCode::FAILURE;
                }
            }
            "--send-file" => {
                if let Some(v) = args.get(i + 1) {
                    send_file_target = Some(v.clone());
                    i += 1;
                } else {
                    eprintln!("--send-file requires <ip[:port]>");
                    return ExitCode::FAILURE;
                }
            }
            "--send-text" => {
                if let (Some(target), Some(text)) = (args.get(i + 1), args.get(i + 2)) {
                    send_text_target = Some((target.clone(), text.clone()));
                    i += 2;
                } else {
                    eprintln!("--send-text requires <ip[:port]> <text>");
                    return ExitCode::FAILURE;
                }
            }
            "--pin" => {
                if let Some(v) = args.get(i + 1) {
                    pin_arg = Some(v.clone());
                    i += 1;
                }
            }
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
                    "Usage: renku-drop [--background] [--dark|--light] [--tab send|receive|history] [--locale CODE] [--port PORT] [--probe IP:PORT] [--send-file IP:PORT [--pin PIN] FILES...] [--send-text IP:PORT TEXT [--pin PIN]] [FILES...]"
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

    if let Some(target) = probe_target {
        let (host, port) = match parse_host_port(&target, LOCALSEND_DEFAULT_PORT) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        return match probe_peer_info(&host, port, use_https) {
            Ok(peer) => {
                println!(
                    "[OK] alias={} ip={} port={} protocol={} fp={}",
                    peer.alias,
                    peer.ip,
                    peer.port,
                    peer.protocol,
                    peer.fingerprint
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[ERROR] probe failed: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(target) = send_file_target {
        if initial_files.is_empty() {
            eprintln!("[ERROR] --send-file requires at least one file or directory path");
            return ExitCode::FAILURE;
        }
        let (host, port) = match parse_host_port(&target, LOCALSEND_DEFAULT_PORT) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        let peer = match probe_peer_info(&host, port, use_https) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ERROR] probe failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut items = Vec::new();
        for p in &initial_files {
            match collect_files_from_path(p) {
                Ok(found) => items.extend(found),
                Err(e) => {
                    eprintln!("[ERROR] collect {}: {e}", p.display());
                    return ExitCode::FAILURE;
                }
            }
        }
        let ident = match TlsIdentity::generate_ephemeral() {
            Ok(id) => id,
            Err(e) => {
                eprintln!("[ERROR] TLS identity generation failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let info = sender_info_for_cli(&ident, use_https);
        let cancel = AtomicBool::new(false);
        return match send_files_to_peer(
            &peer,
            &info,
            Some(&ident),
            &items,
            pin_arg.as_deref(),
            &cancel,
            None,
        ) {
            Ok(entry) => {
                println!(
                    "[OK] sent {} file(s) ({} bytes) to {}",
                    entry.file_count, entry.total_bytes, entry.peer_alias
                );
                ExitCode::SUCCESS
            }
            Err(SendError::PinRequired) => {
                eprintln!("[ERROR] PIN required");
                ExitCode::from(3)
            }
            Err(SendError::Declined) => {
                eprintln!("[ERROR] transfer declined");
                ExitCode::from(4)
            }
            Err(e) => {
                eprintln!("[ERROR] send failed: {e:?}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some((target, text)) = send_text_target {
        let (host, port) = match parse_host_port(&target, LOCALSEND_DEFAULT_PORT) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] {e}");
                return ExitCode::FAILURE;
            }
        };
        let peer = match probe_peer_info(&host, port, use_https) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ERROR] probe failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let ident = match TlsIdentity::generate_ephemeral() {
            Ok(id) => id,
            Err(e) => {
                eprintln!("[ERROR] TLS identity generation failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let info = sender_info_for_cli(&ident, use_https);
        return match send_text_to_peer(&peer, &info, Some(&ident), &text, pin_arg.as_deref()) {
            Ok(entry) => {
                println!(
                    "[OK] sent text ({} bytes) to {}",
                    entry.total_bytes, entry.peer_alias
                );
                ExitCode::SUCCESS
            }
            Err(SendError::PinRequired) => {
                eprintln!("[ERROR] PIN required");
                ExitCode::from(3)
            }
            Err(SendError::Declined) => {
                eprintln!("[ERROR] transfer declined");
                ExitCode::from(4)
            }
            Err(e) => {
                eprintln!("[ERROR] send text failed: {e:?}");
                ExitCode::FAILURE
            }
        };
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
        initial_tab,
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
