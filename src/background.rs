// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::i18n::{APP_SIGNATURE, Catalog};
use renku_drop_core::discovery::{DiscoveryConfig, start_discovery};
use renku_drop_core::model::{
    BG_WAKE_SOCKET, DropSettings, LOCALSEND_DEFAULT_PORT, MAX_HISTORY_ENTRIES,
    MAX_TEXT_SNIPPET_BYTES, ReceiveMode, TransferHistoryEntry, TransferOutcome,
    atomic_write_private, bind_wake_socket, format_bytes, is_regular_file_nofollow, load_history,
    ping_wake_socket, ping_wake_socket_if_matching, random_hex, remove_wake_socket,
    sanitize_display_text, sanitize_display_text_capped, sanitize_multiline_text, save_history,
};
use renku_drop_core::protocol::{IncomingOffer, OfferDecision, ServerEvent, start_drop_server};
use renku_drop_core::tls::TlsIdentity;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

const GUI_TAKEOVER_FILE: &str = "gui-takeover";
const ALERT_TIMEOUT: Duration = Duration::from_secs(55);
const NOTIFY_REAP_TIMEOUT: Duration = Duration::from_secs(5);
const CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PENDING_NOTIFY_CHILDREN: usize = 8;
const NOTIFY_REAP_INTERVAL: Duration = Duration::from_millis(500);
const EXTERNAL_SETTINGS_SYNC_INTERVAL: Duration = Duration::from_secs(1);
const BIND_RETRY_ATTEMPTS: usize = 10;
const BIND_RETRY_DELAY: Duration = Duration::from_millis(60);

enum BgEvent {
    Server(ServerEvent),
    ControlWake,
    ServerClosed,
}

#[derive(Debug, Clone)]
pub struct BackgroundConfig {
    pub settings_dir: PathBuf,
    pub download_dir_override: Option<PathBuf>,
    pub port_override: Option<u16>,
    pub use_https: bool,
    pub locale_override: Option<String>,
}

pub fn file_change_sig(path: &Path) -> Option<(SystemTime, u64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mtime = meta.modified().ok()?;
    Some((mtime, meta.len(), meta.ino()))
}

/// Signal any running `--background` receiver sharing `settings_dir` to release port 53317
/// and exit cleanly so the interactive GUI window can bind the port.
pub fn signal_gui_takeover(settings_dir: &Path) {
    let nonce = random_hex(8).unwrap_or_else(|_| "takeover".to_string());
    let _ = atomic_write_private(&settings_dir.join(GUI_TAKEOVER_FILE), nonce.as_bytes());
    ping_wake_socket(settings_dir, BG_WAKE_SOCKET);
}

/// Spawn `/boot/system/apps/Drop --background` detached if the binary exists (regular file)
/// and background handoff is not disabled.
pub fn spawn_background_receiver_if_present() {
    if std::env::var_os("RENKU_DROP_NO_BG_HANDOFF").is_some() {
        return;
    }
    let app = Path::new("/boot/system/apps/Drop");
    if !is_regular_file_nofollow(app) {
        return;
    }
    let _ = Command::new(app)
        .arg("--background")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Sanitize a single-line or multi-line string passed to Haiku CLI tools (`alert`, `notify`):
/// strips full ANSI CSI/OSC sequences, control characters, and Unicode bidi overrides, caps
/// length, and prevents leading `-` flag injection.
pub fn sanitize_cli_arg(raw: &str, max_chars: usize, fallback: &str) -> String {
    let stripped = sanitize_multiline_text(raw);
    let mut clean = String::new();
    for (idx, ch) in stripped.chars().enumerate() {
        if idx >= max_chars {
            break;
        }
        clean.push(ch);
    }
    let trimmed = clean.trim();
    let safe_fallback = if fallback.trim().is_empty() || fallback.trim().starts_with('-') {
        "Drop"
    } else {
        fallback.trim()
    };
    if trimmed.is_empty() {
        safe_fallback.to_string()
    } else if trimmed.starts_with('-') {
        format!("• {trimmed}")
    } else {
        trimmed.to_string()
    }
}

pub fn format_short_fingerprint(fp: &str) -> String {
    let clean: String = sanitize_display_text(fp)
        .chars()
        .take(8)
        .collect::<String>()
        .to_ascii_uppercase();
    if clean.len() == 8 {
        format!("{}-{}", &clean[0..4], &clean[4..8])
    } else if clean.is_empty() {
        "--------".to_string()
    } else {
        clean
    }
}

pub fn format_alert_prompt(catalog: &Catalog, offer: &IncomingOffer) -> String {
    let alias = sanitize_display_text_capped(&offer.sender_alias, 48);
    let ip = sanitize_display_text_capped(&offer.sender_ip, 45);
    let fp = format_short_fingerprint(&offer.sender_fingerprint);
    let id_badge = catalog.tr_fmt("ID {id}", &[("{id}", &fp)]);
    let sender = if alias.is_empty() {
        catalog.tr("Device")
    } else {
        &alias
    };
    let mut lines = vec![format!("{sender} ({ip}) · {id_badge}"), String::new()];
    if let Some(ref txt) = offer.text_preview {
        let preview = sanitize_display_text_capped(txt, 140);
        lines.push(format!("{}:", catalog.tr("Incoming Transfer")));
        lines.push(preview);
    } else {
        let total = format_bytes(offer.total_bytes);
        lines.push(format!("{} ({total}):", catalog.tr("Incoming Transfer")));
        for f in offer.files.iter().take(4) {
            let name = sanitize_display_text_capped(&f.file_name, 48);
            lines.push(format!("• {name} ({})", format_bytes(f.size)));
        }
        if offer.files.len() > 4 {
            lines.push(format!("+ {} …", offer.files.len() - 4));
        }
    }
    sanitize_cli_arg(&lines.join("\n"), 420, catalog.tr("Incoming Drop transfer"))
}

/// Haiku `/boot/system/bin/alert <text> <Decline> <Accept>` exits 0 for button 1 (Decline)
/// and 1 for button 2 (Accept). Any other exit code fails closed to Decline.
pub fn parse_alert_decision(exit_code: Option<i32>) -> OfferDecision {
    match exit_code {
        Some(1) => OfferDecision::Accept,
        _ => OfferDecision::Decline,
    }
}

struct FlagResetGuard(Arc<AtomicBool>);

impl Drop for FlagResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn prompt_native_alert(
    catalog: &Catalog,
    offer: &IncomingOffer,
    stop: &Arc<AtomicBool>,
) -> OfferDecision {
    let bin = Path::new("/boot/system/bin/alert");
    if !is_regular_file_nofollow(bin) {
        return OfferDecision::Decline;
    }
    let prompt = format_alert_prompt(catalog, offer);
    let decline_lbl = sanitize_cli_arg(catalog.tr("Decline"), 32, "Decline");
    let accept_lbl = sanitize_cli_arg(catalog.tr("Accept"), 32, "Accept");
    let Ok(mut child) = Command::new(bin)
        .arg("--info")
        .arg(prompt)
        .arg(decline_lbl)
        .arg(accept_lbl)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return OfferDecision::Decline;
    };

    let deadline = Instant::now() + ALERT_TIMEOUT;
    loop {
        if stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return OfferDecision::Decline;
        }
        match child.try_wait() {
            Ok(Some(status)) => return parse_alert_decision(status.code()),
            Ok(None) => std::thread::sleep(Duration::from_millis(80)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return OfferDecision::Decline;
            }
        }
    }
}

/// Non-blocking, timeout-bounded clipboard copy on a dedicated helper thread (only invoked
/// for text snippets explicitly accepted in `AskFirst` mode — never in unsolicited `QuickSave`).
fn spawn_bounded_clipboard_copy(text: String) {
    if text.is_empty() || text.len() > MAX_TEXT_SNIPPET_BYTES {
        return;
    }
    let bin = Path::new("/boot/system/bin/clipboard");
    if !is_regular_file_nofollow(bin) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("renku-drop-bg-clip".to_string())
        .spawn(move || {
            let Ok(mut child) = Command::new("/boot/system/bin/clipboard")
                .arg("-i")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            else {
                return;
            };
            let writer_handle = child.stdin.take().and_then(|mut stdin| {
                std::thread::Builder::new()
                    .name("renku-drop-bg-clip-in".to_string())
                    .spawn(move || {
                        let _ = stdin.write_all(text.as_bytes());
                    })
                    .ok()
            });
            let deadline = Instant::now() + CLIPBOARD_TIMEOUT;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(40)),
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
            if let Some(h) = writer_handle {
                let _ = h.join();
            }
        });
}

fn reap_notify_children(children: &mut Vec<(Child, Instant)>, force_kill: bool) {
    let now = Instant::now();
    children.retain_mut(|(child, spawned_at)| {
        if force_kill || now.duration_since(*spawned_at) >= NOTIFY_REAP_TIMEOUT {
            match child.try_wait() {
                Ok(Some(_)) => return false,
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
        }
        !matches!(child.try_wait(), Ok(Some(_)) | Err(_))
    });
}

/// Post a desktop notification via `/boot/system/bin/notify` and track the `Child` handle
/// for reaping (zero zombie accumulation). Always uses `--onClickApp` (Drop) rather than
/// `--onClickFile` so clicking a toast never executes an untrusted LAN-received file.
fn send_haiku_notification(
    catalog: &Catalog,
    entry: &TransferHistoryEntry,
    pending_children: &mut Vec<(Child, Instant)>,
) {
    reap_notify_children(pending_children, false);
    if pending_children.len() >= MAX_PENDING_NOTIFY_CHILDREN {
        return;
    }
    let bin = Path::new("/boot/system/bin/notify");
    if !is_regular_file_nofollow(bin) {
        return;
    }
    let title = sanitize_cli_arg(
        &format!("{} — {}", catalog.tr("Drop"), entry.peer_alias),
        80,
        "Drop",
    );
    let body_raw = if let Some(ref txt) = entry.text_preview {
        sanitize_display_text_capped(txt, 120)
    } else {
        format!("{} ({})", entry.summary, format_bytes(entry.total_bytes))
    };
    let body = sanitize_cli_arg(&body_raw, 160, catalog.tr("Transfer complete"));
    if let Ok(child) = Command::new(bin)
        .arg("--type")
        .arg("information")
        .arg("--group")
        .arg("Drop")
        .arg("--title")
        .arg(title)
        .arg("--timeout")
        .arg("8")
        .arg("--onClickApp")
        .arg(APP_SIGNATURE)
        .arg(body)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        pending_children.push((child, Instant::now()));
    }
}

/// Run the lightweight headless LocalSend v2 receiver without creating a GUI window.
/// Exits cleanly (`Ok(())`) when Receive Mode is toggled to `Off`, when the interactive GUI
/// signals `gui-takeover`, when another Drop instance already owns the port, or when
/// `external_stop` is set.
pub fn run_background_receiver(
    cfg: BackgroundConfig,
    external_stop: Option<Arc<AtomicBool>>,
    bound_addr_tx: Option<mpsc::Sender<SocketAddr>>,
) -> Result<(), String> {
    let mut settings = DropSettings::load_from_dir(&cfg.settings_dir).sanitized();
    if let Some(ref dl) = cfg.download_dir_override {
        settings.download_dir = dl.clone();
    }
    // Keep explicit `port_override` (including `Some(0)` for ephemeral test ports) separate
    // from `DropSettings::sanitized()`, which normalizes `0` to 53317.
    let bind_port = cfg.port_override.unwrap_or(settings.port);
    if !settings.receive_mode.is_accepting() {
        return Ok(());
    }

    let catalog = Arc::new(Catalog::load(cfg.locale_override.as_deref()));
    let identity = Arc::new(
        TlsIdentity::load_or_generate(&cfg.settings_dir)
            .or_else(|_| TlsIdentity::generate_ephemeral())?,
    );
    let settings_path = cfg.settings_dir.join("settings.json");
    let takeover_path = cfg.settings_dir.join(GUI_TAKEOVER_FILE);
    let mut settings_sig = file_change_sig(&settings_path);
    let initial_takeover_sig = file_change_sig(&takeover_path);

    let (server_tx, server_rx) = mpsc::sync_channel::<ServerEvent>(128);
    let (peer_tx, _peer_rx) = mpsc::sync_channel(64);

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bind_port);
    let mut server_handle = None;
    for attempt in 0..BIND_RETRY_ATTEMPTS {
        match start_drop_server(
            bind_addr,
            (*identity).clone(),
            settings.clone(),
            cfg.use_https,
            server_tx.clone(),
        ) {
            Ok(h) => {
                server_handle = Some(h);
                break;
            }
            Err(_) if attempt + 1 < BIND_RETRY_ATTEMPTS => {
                std::thread::sleep(BIND_RETRY_DELAY);
            }
            Err(_) => {
                // Another Drop instance already owns the port; exit quietly without duplicating.
                return Ok(());
            }
        }
    }
    let Some(mut server) = server_handle else {
        return Ok(());
    };
    drop(server_tx);
    let active_port = server.local_addr.port();
    if let Some(tx) = bound_addr_tx {
        let _ = tx.send(server.local_addr);
    }

    let discovery = start_discovery(
        DiscoveryConfig {
            alias: settings.alias.clone(),
            fingerprint: identity.fingerprint.clone(),
            identity: Some(Arc::clone(&identity)),
            multicast_port: LOCALSEND_DEFAULT_PORT,
            server_port: active_port,
            protocol: if cfg.use_https { "https" } else { "http" }.to_string(),
        },
        peer_tx,
    );

    let stop = external_stop.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let (bg_tx, bg_rx) = mpsc::sync_channel::<BgEvent>(256);

    // Event-driven relay thread: blocks on `server_rx.recv()` with 0 Hz idle CPU.
    let srv_bg_tx = bg_tx.clone();
    let srv_relay = std::thread::Builder::new()
        .name("renku-drop-bg-srv-relay".to_string())
        .spawn(move || {
            while let Ok(ev) = server_rx.recv() {
                if srv_bg_tx.send(BgEvent::Server(ev)).is_err() {
                    break;
                }
            }
            let _ = srv_bg_tx.send(BgEvent::ServerClosed);
        })
        .ok();

    // Event-driven control socket thread: blocks on `UnixDatagram::recv()` (0 Hz idle CPU)
    // and wakes immediately (<1ms) on GUI takeover or settings changes from Control Center.
    let wake_sock_triple = bind_wake_socket(&cfg.settings_dir, BG_WAKE_SOCKET);
    let (wake_sock_info, wake_thread) = match wake_sock_triple {
        Some((sock, path, dev_ino)) => {
            let wake_bg_tx = bg_tx.clone();
            let stop_wake = Arc::clone(&stop);
            let h = std::thread::Builder::new()
                .name("renku-drop-bg-wake".to_string())
                .spawn(move || {
                    let mut buf = [0u8; 8];
                    while !stop_wake.load(Ordering::Relaxed) {
                        match sock.recv(&mut buf) {
                            Ok(_) => {
                                if stop_wake.load(Ordering::Relaxed) {
                                    break;
                                }
                                let _ = wake_bg_tx.try_send(BgEvent::ControlWake);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                })
                .ok();
            (Some((path, dev_ino)), h)
        }
        None => (None, None),
    };
    drop(bg_tx);

    let offer_busy = Arc::new(AtomicBool::new(false));
    let mut active_alert_thread: Option<std::thread::JoinHandle<()>> = None;
    let mut pending_notify_children: Vec<(Child, Instant)> = Vec::new();

    while !stop.load(Ordering::Relaxed) {
        reap_notify_children(&mut pending_notify_children, false);
        if active_alert_thread.as_ref().is_some_and(|h| h.is_finished())
            && let Some(h) = active_alert_thread.take()
        {
            let _ = h.join();
        }

        // 1. Exit cleanly if interactive GUI requested takeover of port 53317.
        let cur_takeover = file_change_sig(&takeover_path);
        if cur_takeover.is_some() && cur_takeover != initial_takeover_sig {
            break;
        }

        // 2. Live sync settings.json changes from Control Center widget or external writers.
        let cur_sig = file_change_sig(&settings_path);
        if cur_sig.is_some() && cur_sig != settings_sig {
            settings_sig = cur_sig;
            let mut reloaded = DropSettings::load_from_dir(&cfg.settings_dir).sanitized();
            if let Some(ref dl) = cfg.download_dir_override {
                reloaded.download_dir = dl.clone();
            }
            if reloaded.receive_mode == ReceiveMode::Off {
                break;
            }
            if reloaded.alias != settings.alias {
                discovery.update_alias(reloaded.alias.clone());
            }
            if reloaded != settings {
                settings = reloaded;
                server.update_settings(settings.clone());
            }
        }

        // 3. Block until a server event or control-socket wakeup arrives (falling back
        // at 1 Hz only for raw shell writes to settings.json that skip the control socket).
        let wait_timeout = if !pending_notify_children.is_empty() {
            NOTIFY_REAP_INTERVAL
        } else {
            EXTERNAL_SETTINGS_SYNC_INTERVAL
        };
        match bg_rx.recv_timeout(wait_timeout) {
            Ok(BgEvent::Server(ServerEvent::IncomingOffer(offer))) => {
                if offer_busy
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    let _ = offer.reply_tx.send(OfferDecision::Decline);
                    continue;
                }
                if let Some(prev) = active_alert_thread.take() {
                    let _ = prev.join();
                }
                let cat = Arc::clone(&catalog);
                let stop_c = Arc::clone(&stop);
                let busy_guard = FlagResetGuard(Arc::clone(&offer_busy));
                match std::thread::Builder::new()
                    .name("renku-drop-bg-alert".to_string())
                    .spawn(move || {
                        let _guard = busy_guard;
                        let decision = prompt_native_alert(&cat, &offer, &stop_c);
                        let _ = offer.reply_tx.send(decision);
                    }) {
                    Ok(handle) => active_alert_thread = Some(handle),
                    Err(_) => {
                        offer_busy.store(false, Ordering::Release);
                    }
                }
            }
            Ok(BgEvent::Server(ServerEvent::Completed(entry))) => {
                let mut hist = load_history(&cfg.settings_dir);
                hist.insert(0, entry.clone());
                hist.truncate(MAX_HISTORY_ENTRIES);
                let _ = save_history(&cfg.settings_dir, &hist);
                if entry.outcome == TransferOutcome::Completed {
                    // Only auto-copy text when explicitly accepted in AskFirst mode;
                    // never silently overwrite clipboard in unsolicited QuickSave mode.
                    if settings.receive_mode == ReceiveMode::AskFirst
                        && let Some(ref txt) = entry.text_preview
                    {
                        spawn_bounded_clipboard_copy(txt.clone());
                    }
                    send_haiku_notification(&catalog, &entry, &mut pending_notify_children);
                }
            }
            Ok(BgEvent::Server(ServerEvent::PeerRegistered(_)))
            | Ok(BgEvent::Server(ServerEvent::Progress(_)))
            | Ok(BgEvent::Server(ServerEvent::ClearProgress(_)))
            | Ok(BgEvent::Server(ServerEvent::StatusNote(_)))
            | Ok(BgEvent::ControlWake)
            | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Ok(BgEvent::ServerClosed) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    stop.store(true, Ordering::SeqCst);
    let pinged_own_sock = wake_sock_info
        .as_ref()
        .is_some_and(|(path, dev_ino)| ping_wake_socket_if_matching(path, *dev_ino));
    drop(bg_rx);
    discovery.stop();
    server.stop();
    if let Some(handle) = srv_relay {
        let _ = handle.join();
    }
    if let Some(handle) = wake_thread
        && pinged_own_sock
    {
        let _ = handle.join();
    }
    if let Some((ref path, dev_ino)) = wake_sock_info {
        remove_wake_socket(path, dev_ino);
    }
    if let Some(handle) = active_alert_thread.take() {
        let _ = handle.join();
    }
    reap_notify_children(&mut pending_notify_children, true);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use renku_drop_core::model::{FileDto, LOCALSEND_PROTOCOL_VERSION, LocalSendInfoDto};
    use renku_drop_core::protocol::{probe_peer_info, send_text_to_peer};

    #[test]
    fn cli_sanitization_strips_ansi_bidi_and_alert_decision_fails_closed() {
        assert_eq!(sanitize_cli_arg("-evil\x1b[31m\u{202E}txt", 32, "Drop"), "• -eviltxt");
        assert_eq!(sanitize_cli_arg("   ", 32, "-badfallback"), "Drop");
        assert_eq!(parse_alert_decision(Some(1)), OfferDecision::Accept);
        assert_eq!(parse_alert_decision(Some(0)), OfferDecision::Decline);
        assert_eq!(parse_alert_decision(Some(2)), OfferDecision::Decline);
        assert_eq!(parse_alert_decision(None), OfferDecision::Decline);
        assert_eq!(format_short_fingerprint("a0a13b16ffff"), "A0A1-3B16");

        let cat = Catalog::load(Some("en"));
        let (tx, _rx) = mpsc::sync_channel(1);
        let offer = IncomingOffer {
            offer_id: "o1".into(),
            sender_alias: "-Evil\x1b[31m\u{202E}Phone".into(),
            sender_ip: "192.168.86.48".into(),
            sender_fingerprint: "a0a13b16ffff".into(),
            files: (0..6)
                .map(|i| FileDto {
                    id: format!("f{i}"),
                    file_name: format!("file_{i}.png"),
                    size: 1024,
                    file_type: "image/png".into(),
                    sha256: None,
                    preview: None,
                })
                .collect(),
            total_bytes: 6144,
            text_preview: None,
            reply_tx: tx,
        };
        let prompt = format_alert_prompt(&cat, &offer);
        assert!(!prompt.starts_with('-'));
        assert!(!prompt.contains('\x1b'));
        assert!(!prompt.contains("[31m"));
        assert!(!prompt.contains('\u{202E}'));
        assert!(prompt.contains("A0A1-3B16"));
        assert!(prompt.contains("+ 2"));
    }

    #[test]
    fn headless_background_receiver_exits_immediately_when_off_and_on_live_off_flip() {
        let dir = std::env::temp_dir().join(format!(
            "renku_drop_bg_off_{}_{}",
            std::process::id(),
            random_hex(6).unwrap()
        ));
        let dl = dir.join("downloads");
        std::fs::create_dir_all(&dl).unwrap();

        // 1. Starts in Off mode -> returns Ok(()) immediately without binding
        let off_settings = DropSettings {
            alias: "BgOff".into(),
            receive_mode: ReceiveMode::Off,
            pin: None,
            download_dir: dl.clone(),
            port: 53317,
        };
        off_settings.save_to_dir(&dir).unwrap();
        let (addr_tx, addr_rx) = mpsc::channel();
        run_background_receiver(
            BackgroundConfig {
                settings_dir: dir.clone(),
                download_dir_override: Some(dl.clone()),
                port_override: Some(0),
                use_https: true,
                locale_override: Some("en".into()),
            },
            None,
            Some(addr_tx),
        )
        .unwrap();
        assert!(addr_rx.try_recv().is_err());

        // 2. Starts in QuickSave on ephemeral port 0 -> live flip to Off exits cleanly
        let qs_settings = DropSettings {
            receive_mode: ReceiveMode::QuickSave,
            ..off_settings.clone()
        };
        qs_settings.save_to_dir(&dir).unwrap();
        let (addr_tx2, addr_rx2) = mpsc::channel();
        let dir_c = dir.clone();
        let dl_c = dl.clone();
        let handle = std::thread::spawn(move || {
            run_background_receiver(
                BackgroundConfig {
                    settings_dir: dir_c,
                    download_dir_override: Some(dl_c),
                    port_override: Some(0),
                    use_https: true,
                    locale_override: Some("en".into()),
                },
                None,
                Some(addr_tx2),
            )
        });
        let bound = addr_rx2.recv_timeout(Duration::from_secs(4)).unwrap();
        assert_ne!(bound.port(), 0);
        assert_ne!(bound.port(), LOCALSEND_DEFAULT_PORT);

        off_settings.save_to_dir(&dir).unwrap();
        assert!(handle.join().unwrap().is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn headless_background_receiver_accepts_quick_save_and_yields_on_gui_takeover() {
        let dir = std::env::temp_dir().join(format!(
            "renku_drop_bg_test_{}_{}",
            std::process::id(),
            random_hex(6).unwrap()
        ));
        let dl = dir.join("downloads");
        std::fs::create_dir_all(&dl).unwrap();

        let settings = DropSettings {
            alias: "BgRenku".into(),
            receive_mode: ReceiveMode::QuickSave,
            pin: None,
            download_dir: dl.clone(),
            port: 53317,
        };
        settings.save_to_dir(&dir).unwrap();

        let (addr_tx, addr_rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let bg_cfg = BackgroundConfig {
            settings_dir: dir.clone(),
            download_dir_override: Some(dl),
            port_override: Some(0),
            use_https: true,
            locale_override: Some("fr".into()),
        };
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            run_background_receiver(bg_cfg, Some(stop_bg), Some(addr_tx))
        });

        let bound = addr_rx.recv_timeout(Duration::from_secs(4)).unwrap();
        assert_ne!(bound.port(), LOCALSEND_DEFAULT_PORT);
        let peer = probe_peer_info("127.0.0.1", bound.port(), true).unwrap();
        assert_eq!(peer.alias, "BgRenku");

        let cli_id = TlsIdentity::generate_ephemeral().unwrap();
        let sender = LocalSendInfoDto {
            alias: "PhoneSender".into(),
            version: LOCALSEND_PROTOCOL_VERSION.into(),
            device_model: Some("iPhone".into()),
            device_type: Some("mobile".into()),
            fingerprint: cli_id.fingerprint.clone(),
            port: Some(53317),
            protocol: Some("https".into()),
            download: false,
        };
        let sent = send_text_to_peer(
            &peer,
            &sender,
            Some(&cli_id),
            "Background message!",
            None,
        )
        .unwrap();
        assert_eq!(sent.text_preview.as_deref(), Some("Background message!"));

        // Wait briefly for history.json to be written by headless loop
        let mut hist = Vec::new();
        for _ in 0..20 {
            hist = load_history(&dir);
            if !hist.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].peer_alias, "PhoneSender");
        assert_eq!(hist[0].text_preview.as_deref(), Some("Background message!"));

        // Signal GUI takeover -> headless receiver exits cleanly and frees port!
        signal_gui_takeover(&dir);
        let res = handle.join().unwrap();
        assert!(res.is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
