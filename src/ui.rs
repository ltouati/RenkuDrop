// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_drop::background::{
    file_change_sig, format_short_fingerprint, signal_gui_takeover,
    spawn_background_receiver_if_present,
};
use renku_drop::i18n::Catalog;
use renku_drop::icons::{
    DeviceIconKind, FallbackFileIconKind, device_icon_image, fallback_file_icon_image,
    sonar_rings_image,
};
use renku_drop::menus::{DropCmd, DropMenuState, DropTab, build_drop_menus};
use renku_drop::snippet_editor::{SnippetBuffer, VisualRow, wrap_line_visual_rows};
use gpui::prelude::FluentBuilder;
use gpui::{
    App, BoxShadow, ClipboardItem, Context, FocusHandle, Focusable, FontWeight,
    InteractiveElement, IntoElement, KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, ParentElement, Render, ScrollDelta, ScrollEvent, ShapedLine, SharedString,
    StatefulInteractiveElement, Styled, Task, TextRun, Window, div, img, point, px, rgb, rgba,
};
use renku_drop_core::discovery::{
    DiscoveryConfig, DiscoveryHandle, build_announcement, detect_local_ipv4, start_discovery,
};
use renku_drop_core::model::{
    DropSettings, LOCALSEND_DEFAULT_PORT, LOCALSEND_PROTOCOL_VERSION, LocalSendInfoDto,
    MAX_HISTORY_ENTRIES, MAX_OFFER_FILES, OutgoingFileItem, PeerDevice, ReceiveMode,
    TransferDirection, TransferHistoryEntry, TransferOutcome, UI_WAKE_SOCKET, bind_wake_socket,
    collect_files_from_path, default_download_dir, format_bytes, format_epoch_short, format_speed,
    is_regular_file_nofollow, is_unsafe_display_char, load_history, now_epoch_secs,
    ping_wake_socket_if_matching, remove_wake_socket, safe_ui_scale, sanitize_alias,
    sanitize_display_text, sanitize_multiline_text, sanitize_pin, sanitize_received_filename,
    save_history,
};
use renku_drop_core::protocol::{
    DropServerHandle, IncomingOffer, OfferDecision, PeerTimeouts, RegisterError, SendError,
    ServerEvent, TransferProgress, probe_peer_info_checked, register_with_peer, send_files_to_peer,
    send_text_to_peer, start_drop_server,
};
use renku_drop_core::tls::TlsIdentity;
use renku_kit::animation::{Motion, RenkuAnimateExt};
use renku_kit::{
    CaretBlinkState, DialogAction, DialogSpec, HaikuTheme, IconCache, MenuBarState, MenuItem,
    ScrollBarState, flush_evicted_kit_images, menu_dropdown_width, renku_dialog_modal_animated,
    renku_menu_bar_backdrop, renku_menu_bar_height, renku_menu_bar_interactive,
    renku_popup_menu_items, renku_vertical_scrollbar,
};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant, SystemTime};

const MAX_CLIPBOARD_PASTE_BYTES: usize = 256 * 1024;
const PEER_STALE_SECS: u64 = 90;
const MAX_PEERS: usize = 128;

struct WakeInner {
    pending: bool,
    closed: bool,
    waker: Option<Waker>,
}

/// Zero-unsafe, 0 Hz idle event notification signal bridging blocking OS receiver
/// threads to GPUI's async task executor.
#[derive(Clone)]
struct WakeSignal(Arc<Mutex<WakeInner>>);

impl WakeSignal {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(WakeInner {
            pending: false,
            closed: false,
            waker: None,
        })))
    }

    fn notify(&self) {
        if let Ok(mut g) = self.0.lock() {
            g.pending = true;
            if let Some(w) = g.waker.take() {
                w.wake();
            }
        }
    }

    fn close(&self) {
        if let Ok(mut g) = self.0.lock() {
            g.closed = true;
            if let Some(w) = g.waker.take() {
                w.wake();
            }
        }
    }

    fn wait(&self) -> WakeWaitFuture {
        WakeWaitFuture(Arc::clone(&self.0))
    }
}

struct WakeWaitFuture(Arc<Mutex<WakeInner>>);

impl Future for WakeWaitFuture {
    type Output = bool;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let Ok(mut g) = self.0.lock() else {
            return Poll::Ready(false);
        };
        if g.pending {
            g.pending = false;
            return Poll::Ready(true);
        }
        if g.closed {
            return Poll::Ready(false);
        }
        g.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DragTarget {
    Queue,
    Peers,
    History,
}

#[derive(Debug, Clone)]
enum ContextMenuTarget {
    Snippet,
    QueueItem(String),
    Peer(String),
    HistoryItem(String),
}

#[derive(Debug, Clone)]
struct ContextMenuState {
    x: f32,
    y: f32,
    target: ContextMenuTarget,
}

#[derive(Debug, Clone)]
enum PendingSendKind {
    Files(Vec<OutgoingFileItem>),
    Text(String),
}

#[derive(Debug, Clone)]
struct ModalTextInput {
    text: String,
    cursor: usize,
    selected_all: bool,
    max_chars: usize,
}

impl ModalTextInput {
    fn new(initial: impl Into<String>, max_chars: usize) -> Self {
        let text = initial.into();
        let cursor = text.chars().count();
        Self {
            text,
            cursor,
            selected_all: false,
            max_chars,
        }
    }

    fn char_len(&self) -> usize {
        self.text.chars().count()
    }

    fn byte_index(&self, char_idx: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_idx)
            .map_or(self.text.len(), |(b, _)| b)
    }

    fn select_all(&mut self) {
        if !self.text.is_empty() {
            self.selected_all = true;
            self.cursor = self.char_len();
        }
    }

    fn move_left(&mut self) {
        if self.selected_all {
            self.selected_all = false;
            self.cursor = 0;
        } else {
            self.cursor = self.cursor.saturating_sub(1);
        }
    }

    fn move_right(&mut self) {
        if self.selected_all {
            self.selected_all = false;
            self.cursor = self.char_len();
        } else {
            self.cursor = (self.cursor + 1).min(self.char_len());
        }
    }

    fn move_home(&mut self) {
        self.selected_all = false;
        self.cursor = 0;
    }

    fn move_end(&mut self) {
        self.selected_all = false;
        self.cursor = self.char_len();
    }

    fn backspace(&mut self) -> bool {
        if self.selected_all {
            self.text.clear();
            self.cursor = 0;
            self.selected_all = false;
            return true;
        }
        if self.cursor == 0 {
            return false;
        }
        let b0 = self.byte_index(self.cursor - 1);
        let b1 = self.byte_index(self.cursor);
        self.text.replace_range(b0..b1, "");
        self.cursor -= 1;
        true
    }

    fn delete_forward(&mut self) -> bool {
        if self.selected_all {
            self.text.clear();
            self.cursor = 0;
            self.selected_all = false;
            return true;
        }
        if self.cursor >= self.char_len() {
            return false;
        }
        let b0 = self.byte_index(self.cursor);
        let b1 = self.byte_index(self.cursor + 1);
        self.text.replace_range(b0..b1, "");
        true
    }

    fn insert_str(&mut self, raw: &str) -> bool {
        let clean: String = raw
            .chars()
            .filter(|&ch| !is_unsafe_display_char(ch))
            .collect();
        if clean.is_empty() {
            return false;
        }
        if self.selected_all {
            self.text.clear();
            self.cursor = 0;
            self.selected_all = false;
        }
        let rem = self.max_chars.saturating_sub(self.char_len());
        let to_insert: String = clean.chars().take(rem).collect();
        let added = to_insert.chars().count();
        if added == 0 {
            return false;
        }
        let b = self.byte_index(self.cursor.min(self.char_len()));
        self.text.insert_str(b, &to_insert);
        self.cursor = (self.cursor + added).min(self.char_len());
        true
    }

    fn copy_text(&self) -> Option<String> {
        (!self.text.is_empty()).then(|| self.text.clone())
    }

    fn cut_text(&mut self) -> Option<String> {
        if self.text.is_empty() {
            return None;
        }
        let taken = std::mem::take(&mut self.text);
        self.cursor = 0;
        self.selected_all = false;
        Some(taken)
    }

    fn display_parts(&self, placeholder: &str, masked: bool) -> ModalInputDisplay {
        if self.text.is_empty() {
            return ModalInputDisplay {
                before_caret: String::new(),
                after_caret: String::new(),
                placeholder: placeholder.to_string(),
                is_empty: true,
            };
        }
        let len = self.char_len();
        let c = self.cursor.min(len);
        let (before_caret, after_caret) = if masked {
            ("•".repeat(c), "•".repeat(len - c))
        } else {
            let b = self.byte_index(c);
            (self.text[..b].to_string(), self.text[b..].to_string())
        };
        ModalInputDisplay {
            before_caret,
            after_caret,
            placeholder: String::new(),
            is_empty: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ModalInputDisplay {
    before_caret: String,
    after_caret: String,
    placeholder: String,
    is_empty: bool,
}

#[derive(Debug)]
enum ActiveDialog {
    IncomingOffer {
        offer: IncomingOffer,
        received_at: Instant,
    },
    EnterPin {
        peer: PeerDevice,
        kind: PendingSendKind,
        pin: ModalTextInput,
        error: Option<String>,
    },
    ConnectIp {
        input: ModalTextInput,
        error: Option<String>,
    },
    RenameDevice {
        input: ModalTextInput,
        error: Option<String>,
    },
    ConfigurePin {
        input: ModalTextInput,
    },
}

#[derive(Debug, Clone, Copy)]
struct DropPalette {
    bg: u32,
    pane_bg: u32,
    toolbar_bg: u32,
    card_bg: u32,
    surface: u32,
    seg_track: u32,
    seg_active: u32,
    btn_bg: u32,
    input_bg: u32,
    border: u32,
    hairline: u32,
    status_bg: u32,
    status_hi: u32,
    text: u32,
    muted: u32,
    accent: u32,
    accent_soft: u32,
    accent_ring: u32,
    ok: u32,
    ok_soft: u32,
    ok_ring: u32,
    warn: u32,
    warn_soft: u32,
    danger: u32,
    danger_soft: u32,
}

pub struct DropLaunchConfig {
    pub settings_dir: PathBuf,
    pub download_dir_override: Option<PathBuf>,
    pub port_override: Option<u16>,
    pub use_https: bool,
    pub allow_bg_handoff: bool,
    pub initial_tab: DropTab,
    pub initial_files: Vec<PathBuf>,
}

pub struct DropView {
    focus_handle: FocusHandle,
    theme: HaikuTheme,
    catalog: Catalog,
    settings_dir: PathBuf,
    settings: DropSettings,
    settings_sig: Option<(SystemTime, u64, u64)>,
    local_ip: String,
    fingerprint: String,
    identity: Option<Arc<TlsIdentity>>,
    tls_error: Option<String>,
    active_port: u16,
    use_https: bool,
    allow_bg_handoff: bool,
    server_listening: bool,
    server_handle: Option<DropServerHandle>,
    discovery_handle: Option<DiscoveryHandle>,
    server_rx: mpsc::Receiver<ServerEvent>,
    peer_rx: mpsc::Receiver<PeerDevice>,
    send_progress_rx: mpsc::Receiver<TransferProgress>,
    send_progress_tx: Option<mpsc::Sender<TransferProgress>>,
    wake_signal: WakeSignal,
    ui_wake_sock: Option<(PathBuf, Option<(u64, u64)>)>,
    ui_wake_thread: Option<std::thread::JoinHandle<()>>,
    tab: DropTab,
    menu_bar: MenuBarState,
    context_menu: Option<ContextMenuState>,
    dialog: Option<ActiveDialog>,
    peers: Vec<PeerDevice>,
    queue: Vec<OutgoingFileItem>,
    history: Vec<TransferHistoryEntry>,
    snippet: SnippetBuffer,
    snippet_focused: bool,
    snippet_selecting: bool,
    caret_blink: CaretBlinkState,
    snippet_visual_rows: Vec<VisualRow>,
    snippet_visual_rev: u64,
    snippet_visual_cols: usize,
    snippet_visible_shapes: Vec<(VisualRow, ShapedLine)>,
    snippet_text_origin_x: f32,
    snippet_body_origin_y: f32,
    snippet_row_h: f32,
    snippet_scroll_row: usize,
    snippet_follow_cursor: bool,
    active_progress: Option<TransferProgress>,
    sending: bool,
    cancel_send: Arc<AtomicBool>,
    probing_ip: bool,
    active_filepanel: bool,
    status_toast: Option<(String, Instant)>,
    toast_timer_task: Option<Task<()>>,
    offer_timeout_task: Option<Task<()>>,
    peer_expiry_task: Option<Task<()>>,
    queue_scroll: ScrollBarState,
    peers_scroll: ScrollBarState,
    history_scroll: ScrollBarState,
    active_drag: Option<(DragTarget, f32)>,
    icon_cache: IconCache,
    shutdown: Arc<AtomicBool>,
    handed_off: bool,
}

impl Drop for DropView {
    fn drop(&mut self) {
        self.shutdown_and_handoff();
    }
}

impl DropView {
    fn shutdown_and_handoff(&mut self) {
        if self.handed_off {
            return;
        }
        self.handed_off = true;
        self.shutdown.store(true, Ordering::SeqCst);
        self.cancel_send.store(true, Ordering::SeqCst);
        self.wake_signal.close();
        self.caret_blink.disarm();
        self.toast_timer_task = None;
        self.offer_timeout_task = None;
        self.peer_expiry_task = None;
        self.send_progress_tx = None;
        if let Some((path, dev_ino)) = self.ui_wake_sock.take() {
            let pinged_own_sock = ping_wake_socket_if_matching(&path, dev_ino);
            if let Some(handle) = self.ui_wake_thread.take()
                && pinged_own_sock
            {
                let _ = handle.join();
            }
            remove_wake_socket(&path, dev_ino);
        }
        if let Some(ActiveDialog::IncomingOffer { offer, .. }) = self.dialog.take() {
            let _ = offer.reply_tx.send(OfferDecision::Decline);
        }
        if let Some(h) = self.discovery_handle.take() {
            h.stop();
        }
        if let Some(mut s) = self.server_handle.take() {
            s.stop();
        }
        if self.allow_bg_handoff && self.settings.receive_mode.is_accepting() {
            spawn_background_receiver_if_present();
        }
    }
}

impl Focusable for DropView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl DropView {
    pub fn new(
        theme: HaikuTheme,
        catalog: Catalog,
        cfg: DropLaunchConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let identity_res = TlsIdentity::load_or_generate(&cfg.settings_dir)
            .or_else(|_| TlsIdentity::generate_ephemeral());
        Self::new_with_identity(theme, catalog, cfg, identity_res, window, cx)
    }

    fn new_with_identity(
        theme: HaikuTheme,
        catalog: Catalog,
        cfg: DropLaunchConfig,
        identity_res: Result<TlsIdentity, String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        window.focus(&focus_handle, cx);

        let mut settings = DropSettings::load_from_dir(&cfg.settings_dir).sanitized();
        if let Some(dl) = cfg.download_dir_override {
            settings.download_dir = dl;
        }
        // Preserve explicit `port_override` (including `Some(0)`) without `sanitized()` clobbering 0 -> 53317.
        let desired_port = cfg.port_override.unwrap_or(settings.port);
        let settings_sig = file_change_sig(&cfg.settings_dir.join("settings.json"));

        let history = load_history(&cfg.settings_dir);
        let (identity, fingerprint, tls_error) = match identity_res {
            Ok(id) => {
                let fp = id.fingerprint.clone();
                (Some(Arc::new(id)), fp, None)
            }
            Err(_) => (
                None,
                String::new(),
                Some(
                    catalog
                        .tr("Could not initialize encrypted identity. Receiving is unavailable.")
                        .to_string(),
                ),
            ),
        };
        let local_ip = detect_local_ipv4();

        let wake_signal = WakeSignal::new();
        let shutdown = Arc::new(AtomicBool::new(false));

        let (raw_server_tx, raw_server_rx) = mpsc::sync_channel::<ServerEvent>(256);
        let (ui_server_tx, server_rx) = mpsc::sync_channel::<ServerEvent>(256);
        let (raw_peer_tx, raw_peer_rx) = mpsc::sync_channel::<PeerDevice>(256);
        let (ui_peer_tx, peer_rx) = mpsc::sync_channel::<PeerDevice>(256);
        let (raw_prog_tx, raw_prog_rx) = mpsc::channel::<TransferProgress>();
        let (ui_prog_tx, send_progress_rx) = mpsc::channel::<TransferProgress>();

        let (server_handle, active_port, server_listening, discovery_handle) =
            if let Some(ref ident) = identity {
                // Ask any running headless `--background` receiver to yield port 53317 before we bind.
                // Re-signal every few attempts so a concurrently starting `--background` cannot miss it.
                let bind_primary =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), desired_port);
                let mut server_res = Err(String::new());
                for attempt in 0..10 {
                    if attempt % 3 == 0 {
                        signal_gui_takeover(&cfg.settings_dir);
                    }
                    server_res = start_drop_server(
                        bind_primary,
                        (**ident).clone(),
                        settings.clone(),
                        cfg.use_https,
                        raw_server_tx.clone(),
                    );
                    if server_res.is_ok() || attempt == 9 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(60));
                }
                let server_res = server_res.or_else(|_| {
                    start_drop_server(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                        (**ident).clone(),
                        settings.clone(),
                        cfg.use_https,
                        raw_server_tx,
                    )
                });

                let (srv_h, port, listening) = match server_res {
                    Ok(h) => {
                        let p = h.local_addr.port();
                        (Some(h), p, true)
                    }
                    Err(_) => (None, desired_port, false),
                };

                let disc_h = Some(start_discovery(
                    DiscoveryConfig {
                        alias: settings.alias.clone(),
                        fingerprint: fingerprint.clone(),
                        identity: Some(Arc::clone(ident)),
                        multicast_port: LOCALSEND_DEFAULT_PORT,
                        server_port: if listening { port } else { 0 },
                        protocol: if cfg.use_https { "https" } else { "http" }.to_string(),
                    },
                    raw_peer_tx,
                ));
                (srv_h, port, listening, disc_h)
            } else {
                drop(raw_server_tx);
                drop(raw_peer_tx);
                (None, desired_port, false, None)
            };

        // Event-driven bridge threads: block on OS channel receivers (0 Hz idle CPU)
        // and signal the GPUI async task only when an event actually arrives.
        let wake_srv = wake_signal.clone();
        let _ = std::thread::Builder::new()
            .name("renku-drop-ui-srv-wake".to_string())
            .spawn(move || {
                while let Ok(ev) = raw_server_rx.recv() {
                    if ui_server_tx.send(ev).is_err() {
                        break;
                    }
                    wake_srv.notify();
                }
            });

        let wake_peer = wake_signal.clone();
        let _ = std::thread::Builder::new()
            .name("renku-drop-ui-peer-wake".to_string())
            .spawn(move || {
                while let Ok(peer) = raw_peer_rx.recv() {
                    if ui_peer_tx.send(peer).is_err() {
                        break;
                    }
                    wake_peer.notify();
                }
            });

        let wake_prog = wake_signal.clone();
        let _ = std::thread::Builder::new()
            .name("renku-drop-ui-prog-wake".to_string())
            .spawn(move || {
                while let Ok(prog) = raw_prog_rx.recv() {
                    if ui_prog_tx.send(prog).is_err() {
                        break;
                    }
                    wake_prog.notify();
                }
            });

        let (ui_wake_sock, ui_wake_thread) =
            if let Some((sock, path, dev_ino)) = bind_wake_socket(&cfg.settings_dir, UI_WAKE_SOCKET)
            {
                let wake_ctl = wake_signal.clone();
                let shut_ctl = Arc::clone(&shutdown);
                let h = std::thread::Builder::new()
                    .name("renku-drop-ui-ctl-wake".to_string())
                    .spawn(move || {
                        let mut buf = [0u8; 8];
                        while !shut_ctl.load(Ordering::Relaxed) {
                            match sock.recv(&mut buf) {
                                Ok(_) => {
                                    if shut_ctl.load(Ordering::Relaxed) {
                                        break;
                                    }
                                    wake_ctl.notify();
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Err(_) => break,
                            }
                        }
                    })
                    .ok();
                (Some((path, dev_ino)), h)
            } else {
                (None, None)
            };

        let mut queue = Vec::new();
        for path in cfg.initial_files {
            if let Ok(items) = collect_files_from_path(&path) {
                for it in items {
                    if queue.len() < MAX_OFFER_FILES {
                        queue.push(it);
                    }
                }
            }
        }

        // Event-driven GPUI async task: sleeps at 0 Hz until `wake_signal.notify()`.
        let wake_task = wake_signal.clone();
        let shutdown_task = Arc::clone(&shutdown);
        cx.spawn(async move |this, cx| {
            while wake_task.wait().await {
                if shutdown_task.load(Ordering::Relaxed) {
                    break;
                }
                let ok = this.update(cx, |view, cx| {
                    if view.poll_events(cx) {
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();

        // Sync external settings.json changes immediately when the window regains focus.
        cx.observe_window_activation(window, |this, _window, cx| {
            if this.poll_events(cx) {
                cx.notify();
            }
        })
        .detach();

        let entity = cx.entity().downgrade();
        window.on_window_should_close(cx, move |_window, cx| {
            if let Some(ent) = entity.upgrade() {
                ent.update(cx, |view, _| view.shutdown_and_handoff());
            }
            true
        });
        cx.on_app_quit(move |view, _cx| {
            view.shutdown_and_handoff();
            async {}
        })
        .detach();

        Self {
            focus_handle,
            theme,
            catalog,
            settings_dir: cfg.settings_dir,
            settings,
            settings_sig,
            local_ip,
            fingerprint,
            identity,
            tls_error,
            active_port,
            use_https: cfg.use_https,
            allow_bg_handoff: cfg.allow_bg_handoff,
            server_listening,
            server_handle,
            discovery_handle,
            server_rx,
            peer_rx,
            send_progress_rx,
            send_progress_tx: Some(raw_prog_tx),
            wake_signal,
            ui_wake_sock,
            ui_wake_thread,
            tab: cfg.initial_tab,
            menu_bar: MenuBarState::new(Vec::new()),
            context_menu: None,
            dialog: None,
            peers: Vec::new(),
            queue,
            history,
            snippet: SnippetBuffer::new(""),
            snippet_focused: false,
            snippet_selecting: false,
            caret_blink: CaretBlinkState::new(),
            snippet_visual_rows: Vec::new(),
            snippet_visual_rev: 0,
            snippet_visual_cols: 0,
            snippet_visible_shapes: Vec::new(),
            snippet_text_origin_x: 0.0,
            snippet_body_origin_y: 0.0,
            snippet_row_h: 20.0,
            snippet_scroll_row: 0,
            snippet_follow_cursor: true,
            active_progress: None,
            sending: false,
            cancel_send: Arc::new(AtomicBool::new(false)),
            probing_ip: false,
            active_filepanel: false,
            status_toast: None,
            toast_timer_task: None,
            offer_timeout_task: None,
            peer_expiry_task: None,
            queue_scroll: ScrollBarState::new(),
            peers_scroll: ScrollBarState::new(),
            history_scroll: ScrollBarState::new(),
            active_drag: None,
            icon_cache: IconCache::new(),
            shutdown,
            handed_off: false,
        }
    }

    fn ui_scale(&self) -> f32 {
        safe_ui_scale(self.theme.plain_font_size)
    }

    fn colors(&self) -> DropPalette {
        if self.theme.is_dark() {
            DropPalette {
                bg: 0x171A1F,
                pane_bg: 0x1C1F26,
                toolbar_bg: 0x21252D,
                card_bg: 0x252A34,
                surface: 0x2C323E,
                seg_track: 0x181B22,
                seg_active: 0x333B4A,
                btn_bg: 0x2C323E,
                input_bg: 0x13161B,
                border: 0x363D4B,
                hairline: 0x2F3542,
                status_bg: 0x1E222A,
                status_hi: 0x2D333E,
                text: 0xF0F3F8,
                muted: 0x9BA5B5,
                accent: 0x388BFF,
                accent_soft: 0x1B2F4D,
                accent_ring: 0x2A5594,
                ok: 0x34C77B,
                ok_soft: 0x173626,
                ok_ring: 0x256945,
                warn: 0xE89B35,
                warn_soft: 0x3A2B14,
                danger: 0xE25461,
                danger_soft: 0x3B1D23,
            }
        } else {
            DropPalette {
                bg: 0xF3F5F8,
                pane_bg: 0xF7F8FA,
                toolbar_bg: 0xFAFAFB,
                card_bg: 0xFFFFFF,
                surface: 0xECEEF2,
                seg_track: 0xECEEF2,
                seg_active: 0xFFFFFF,
                btn_bg: 0xFFFFFF,
                input_bg: 0xFFFFFF,
                border: 0xD4D9E2,
                hairline: 0xE6E9EF,
                status_bg: 0xEAECEF,
                status_hi: 0xFFFFFF,
                text: 0x16191E,
                muted: 0x5E6775,
                accent: 0x1B75F0,
                accent_soft: 0xE8F2FE,
                accent_ring: 0xB8D6FC,
                ok: 0x198750,
                ok_soft: 0xE3F6EC,
                ok_ring: 0xA8E0C2,
                warn: 0xC4740E,
                warn_soft: 0xFEF1DD,
                danger: 0xCC3342,
                danger_soft: 0xFCE8EA,
            }
        }
    }

    fn card_shadow(&self) -> Vec<BoxShadow> {
        if self.theme.is_dark() {
            vec![
                BoxShadow {
                    color: rgba(0x0000004D).into(),
                    offset: point(px(0.0), px(3.0)),
                    blur_radius: px(10.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
                BoxShadow {
                    color: rgba(0x0000002B).into(),
                    offset: point(px(0.0), px(1.0)),
                    blur_radius: px(2.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
            ]
        } else {
            vec![
                BoxShadow {
                    color: rgba(0x10182814).into(),
                    offset: point(px(0.0), px(3.0)),
                    blur_radius: px(10.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
                BoxShadow {
                    color: rgba(0x1018280A).into(),
                    offset: point(px(0.0), px(1.0)),
                    blur_radius: px(2.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
            ]
        }
    }

    fn clear_transient_state(&mut self) {
        self.menu_bar.close();
        self.context_menu = None;
        self.snippet_selecting = false;
        if self.active_drag.take().is_some() {
            self.queue_scroll.end_drag();
            self.peers_scroll.end_drag();
            self.history_scroll.end_drag();
        }
    }

    fn set_toast(&mut self, msg: String, cx: &mut Context<Self>) {
        self.status_toast = Some((sanitize_display_text(&msg), Instant::now()));
        self.toast_timer_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_secs(4))
                .await;
            let _ = this.update(cx, |view, cx| {
                if let Some((_, ts)) = &view.status_toast
                    && ts.elapsed() >= Duration::from_secs(4)
                {
                    view.status_toast = None;
                }
                view.toast_timer_task = None;
                cx.notify();
            });
        }));
    }

    fn arm_offer_timeout(&mut self, cx: &mut Context<Self>) {
        self.offer_timeout_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_secs(60))
                .await;
            let _ = this.update(cx, |view, cx| {
                if let Some(ActiveDialog::IncomingOffer { received_at, .. }) = &view.dialog
                    && received_at.elapsed() >= Duration::from_secs(60)
                    && let Some(ActiveDialog::IncomingOffer { offer, .. }) = view.dialog.take()
                {
                    let _ = offer.reply_tx.send(OfferDecision::Decline);
                    cx.notify();
                }
                view.offer_timeout_task = None;
            });
        }));
    }

    fn schedule_peer_expiry(&mut self, cx: &mut Context<Self>) {
        let now = now_epoch_secs();
        let Some(oldest_epoch) = self.peers.iter().map(|p| p.last_seen_epoch).min() else {
            self.peer_expiry_task = None;
            return;
        };
        let age = now.saturating_sub(oldest_epoch);
        let wait_secs = PEER_STALE_SECS.saturating_sub(age).saturating_add(1).max(1);
        self.peer_expiry_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_secs(wait_secs))
                .await;
            let _ = this.update(cx, |view, cx| {
                let now = now_epoch_secs();
                let before = view.peers.len();
                view.peers
                    .retain(|p| now.saturating_sub(p.last_seen_epoch) <= PEER_STALE_SECS);
                view.schedule_peer_expiry(cx);
                if view.peers.len() != before {
                    cx.notify();
                }
            });
        }));
    }

    fn active_modal_has_caret(&self) -> bool {
        match &self.dialog {
            Some(ActiveDialog::EnterPin { pin, .. }) => !pin.selected_all,
            Some(ActiveDialog::ConnectIp { input, .. })
            | Some(ActiveDialog::RenameDevice { input, .. })
            | Some(ActiveDialog::ConfigurePin { input }) => !input.selected_all,
            _ => false,
        }
    }

    fn local_info(&self) -> LocalSendInfoDto {
        // LocalSend v2.2 (iOS) requires non-zero port and protocol inside prepare-upload.info
        // or it rejects the transfer with HTTP 400 "Invalid JSON body".
        LocalSendInfoDto {
            alias: self.settings.alias.clone(),
            version: LOCALSEND_PROTOCOL_VERSION.to_string(),
            device_model: Some("RenkuOS".to_string()),
            device_type: Some("desktop".to_string()),
            fingerprint: self.fingerprint.clone(),
            port: Some(if self.server_listening {
                self.active_port
            } else {
                self.settings.port
            }),
            protocol: Some(if self.use_https { "https" } else { "http" }.to_string()),
            download: false,
        }
    }

    fn short_local_fingerprint(&self) -> String {
        format_short_fingerprint(&self.fingerprint)
    }

    fn persist_settings(&mut self) {
        let _ = self.settings.save_to_dir(&self.settings_dir);
        self.settings_sig = file_change_sig(&self.settings_dir.join("settings.json"));
        if let Some(ref srv) = self.server_handle {
            srv.update_settings(self.settings.clone());
        }
        if let Some(ref disc) = self.discovery_handle {
            disc.update_alias(self.settings.alias.clone());
        }
    }

    fn record_history(&mut self, entry: TransferHistoryEntry) {
        self.history.insert(0, entry);
        self.history.truncate(MAX_HISTORY_ENTRIES);
        let _ = save_history(&self.settings_dir, &self.history);
    }

    fn upsert_peer(&mut self, peer: PeerDevice) {
        upsert_peer_into(&mut self.peers, &self.fingerprint, peer);
    }

    fn poll_events(&mut self, cx: &mut Context<Self>) -> bool {
        let mut dirty = false;

        // Sync live settings changes made by Control Center renku-drop-widget!
        let cur_sig = file_change_sig(&self.settings_dir.join("settings.json"));
        if cur_sig.is_some() && cur_sig != self.settings_sig {
            self.settings_sig = cur_sig;
            let reloaded = DropSettings::load_from_dir(&self.settings_dir);
            if reloaded.receive_mode != self.settings.receive_mode
                || reloaded.alias != self.settings.alias
                || reloaded.pin != self.settings.pin
            {
                self.settings.receive_mode = reloaded.receive_mode;
                self.settings.alias = reloaded.alias;
                self.settings.pin = reloaded.pin;
                if let Some(ref srv) = self.server_handle {
                    srv.update_settings(self.settings.clone());
                }
                if let Some(ref disc) = self.discovery_handle {
                    disc.update_alias(self.settings.alias.clone());
                }
                dirty = true;
            }
        }

        let mut peers_changed = false;
        while let Ok(peer) = self.peer_rx.try_recv() {
            self.upsert_peer(peer);
            peers_changed = true;
            dirty = true;
        }

        while let Ok(ev) = self.server_rx.try_recv() {
            dirty = true;
            match ev {
                ServerEvent::PeerRegistered(p) => {
                    self.upsert_peer(p);
                    peers_changed = true;
                }
                ServerEvent::IncomingOffer(offer) => {
                    if self.dialog.is_none() {
                        self.clear_transient_state();
                        self.dialog = Some(ActiveDialog::IncomingOffer {
                            offer,
                            received_at: Instant::now(),
                        });
                        self.arm_offer_timeout(cx);
                    } else {
                        let _ = offer.reply_tx.send(OfferDecision::Decline);
                    }
                }
                ServerEvent::Progress(prog) => {
                    self.active_progress = Some(prog);
                }
                ServerEvent::ClearProgress(sid) => {
                    if self
                        .active_progress
                        .as_ref()
                        .is_some_and(|p| p.session_id == sid)
                    {
                        self.active_progress = None;
                    }
                    if matches!(
                        &self.dialog,
                        Some(ActiveDialog::IncomingOffer { offer, .. }) if offer.offer_id == sid
                    ) {
                        if let Some(ActiveDialog::IncomingOffer { offer, .. }) = self.dialog.take()
                        {
                            let _ = offer.reply_tx.send(OfferDecision::Decline);
                        }
                        self.offer_timeout_task = None;
                        self.set_toast(self.catalog.tr("Transfer canceled").to_string(), cx);
                    }
                }
                ServerEvent::Completed(entry) => {
                    self.active_progress = None;
                    let dismiss_offer = match &self.dialog {
                        Some(ActiveDialog::IncomingOffer { offer, received_at }) => {
                            entry.id == offer.offer_id
                                || (entry.direction == TransferDirection::Received
                                    && matches!(
                                        entry.outcome,
                                        TransferOutcome::Canceled
                                            | TransferOutcome::Declined
                                            | TransferOutcome::Failed
                                    )
                                    && entry.peer_ip == offer.sender_ip
                                    && entry.peer_alias == offer.sender_alias)
                                || received_at.elapsed() >= Duration::from_secs(59)
                        }
                        _ => false,
                    };
                    if dismiss_offer
                        && let Some(ActiveDialog::IncomingOffer { offer, .. }) = self.dialog.take()
                    {
                        let _ = offer.reply_tx.send(OfferDecision::Decline);
                        self.offer_timeout_task = None;
                    }
                    let msg = match entry.outcome {
                        TransferOutcome::Completed => self.catalog.tr("Transfer complete").to_string(),
                        TransferOutcome::Declined => self.catalog.tr("Transfer declined").to_string(),
                        TransferOutcome::Canceled => self.catalog.tr("Transfer canceled").to_string(),
                        TransferOutcome::Failed => self.catalog.tr("Transfer failed").to_string(),
                    };
                    self.record_history(entry);
                    self.set_toast(msg, cx);
                }
                ServerEvent::StatusNote(note) => {
                    self.set_toast(note, cx);
                }
            }
        }

        while let Ok(prog) = self.send_progress_rx.try_recv() {
            self.active_progress = Some(prog);
            dirty = true;
        }

        // Expire stale multicast peers
        let now = now_epoch_secs();
        let before = self.peers.len();
        self.peers
            .retain(|p| now.saturating_sub(p.last_seen_epoch) <= PEER_STALE_SECS);
        if self.peers.len() != before {
            peers_changed = true;
            dirty = true;
        }
        if peers_changed {
            self.schedule_peer_expiry(cx);
        }

        if let Some(ActiveDialog::IncomingOffer { received_at, .. }) = &self.dialog
            && received_at.elapsed() >= Duration::from_secs(60)
        {
            if let Some(ActiveDialog::IncomingOffer { offer, .. }) = self.dialog.take() {
                let _ = offer.reply_tx.send(OfferDecision::Decline);
            }
            self.offer_timeout_task = None;
            dirty = true;
        }

        if let Some((_, ts)) = &self.status_toast
            && ts.elapsed() > Duration::from_secs(4)
        {
            self.status_toast = None;
            dirty = true;
        }

        dirty
    }

    fn open_context_menu(&mut self, pos_x: f32, pos_y: f32, target: ContextMenuTarget) {
        if !pos_x.is_finite() || !pos_y.is_finite() {
            return;
        }
        self.clear_transient_state();
        if !matches!(target, ContextMenuTarget::Snippet) {
            self.snippet_focused = false;
        }
        self.context_menu = Some(ContextMenuState {
            x: pos_x,
            y: pos_y,
            target,
        });
    }

    fn open_filepanel_add(&mut self, folders: bool, cx: &mut Context<Self>) {
        if self.active_filepanel {
            return;
        }
        self.active_filepanel = true;
        let title = self
            .catalog
            .tr(if folders { "Add Folder…" } else { "Add Files…" })
            .to_string();
        let start_dir = self.settings.download_dir.clone();
        cx.spawn(async move |this, cx| {
            let paths = cx
                .background_executor()
                .spawn(async move { run_filepanel(&title, &start_dir, folders) })
                .await;
            let mut collected = Vec::new();
            for p in paths {
                if let Ok(items) = collect_files_from_path(&p) {
                    collected.extend(items);
                }
            }
            let _ = this.update(cx, |view, cx| {
                view.active_filepanel = false;
                for it in collected {
                    if view.queue.len() >= MAX_OFFER_FILES {
                        break;
                    }
                    if !view.queue.iter().any(|q| q.path == it.path) {
                        view.queue.push(it);
                    }
                }
                view.tab = DropTab::Send;
                cx.notify();
            });
        })
        .detach();
    }

    fn start_send_to_peer(&mut self, peer: PeerDevice, pin: Option<String>, cx: &mut Context<Self>) {
        if self.sending {
            return;
        }
        let kind = if !self.queue.is_empty() {
            PendingSendKind::Files(self.queue.clone())
        } else if !self.snippet.text().trim().is_empty() {
            PendingSendKind::Text(self.snippet.text())
        } else {
            return;
        };
        self.start_send_kind(peer, kind, pin, cx);
    }

    fn start_send_kind(
        &mut self,
        peer: PeerDevice,
        kind: PendingSendKind,
        pin: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if self.sending {
            return;
        }
        if !peer.is_https() && pin.is_some() {
            self.set_toast(self.catalog.tr("Transfer failed").to_string(), cx);
            cx.notify();
            return;
        }
        if peer.is_https() && self.identity.is_none() {
            self.set_toast(
                self.catalog
                    .tr("Could not initialize encrypted identity. Receiving is unavailable.")
                    .to_string(),
                cx,
            );
            cx.notify();
            return;
        }
        self.sending = true;
        self.cancel_send.store(false, Ordering::SeqCst);
        let cancel = Arc::clone(&self.cancel_send);
        let local_info = self.local_info();
        let client_id = self.identity.as_ref().map(Arc::clone);
        let prog_tx = self.send_progress_tx.clone();
        let peer_clone = peer.clone();
        let kind_clone = kind.clone();
        let ok_msg = self.catalog.tr("Transfer complete").to_string();
        let declined_msg = self.catalog.tr("Transfer declined").to_string();
        let canceled_msg = self.catalog.tr("Transfer canceled").to_string();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    match &kind_clone {
                        PendingSendKind::Files(items) => send_files_to_peer(
                            &peer_clone,
                            &local_info,
                            client_id.as_deref(),
                            items,
                            pin.as_deref(),
                            &cancel,
                            prog_tx.as_ref(),
                        ),
                        PendingSendKind::Text(txt) => send_text_to_peer(
                            &peer_clone,
                            &local_info,
                            client_id.as_deref(),
                            txt,
                            pin.as_deref(),
                        ),
                    }
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.sending = false;
                view.active_progress = None;
                match res {
                    Ok(entry) => {
                        clear_completed_payload(
                            &mut view.queue,
                            &mut view.queue_scroll.offset,
                            &mut view.snippet,
                            &mut view.snippet_scroll_row,
                            &kind,
                        );
                        view.record_history(entry);
                        view.set_toast(ok_msg, cx);
                    }
                    Err(SendError::PinRequired) => {
                        if !matches!(view.dialog, Some(ActiveDialog::IncomingOffer { .. })) {
                            view.clear_transient_state();
                            view.caret_blink.reset();
                            view.dialog = Some(ActiveDialog::EnterPin {
                                peer,
                                kind,
                                pin: ModalTextInput::new("", 16),
                                error: None,
                            });
                        } else {
                            view.set_toast(
                                view.catalog.tr("Enter Recipient PIN").to_string(),
                                cx,
                            );
                        }
                    }
                    Err(SendError::Declined) => {
                        view.set_toast(declined_msg, cx);
                    }
                    Err(SendError::Canceled) => {
                        view.set_toast(canceled_msg, cx);
                    }
                    Err(SendError::Protocol(e)) => {
                        let friendly = view.catalog.friendly_protocol_error(&e);
                        view.set_toast(friendly, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn connect_by_ip(&mut self, raw: &str, cx: &mut Context<Self>) {
        if self.probing_ip {
            return;
        }
        let trimmed = raw.trim();
        let (ip, port) = if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some((host, after)) = rest.split_once(']') {
                if let Some(p_str) = after.strip_prefix(':') {
                    match p_str.parse::<u16>() {
                        Ok(n) if n > 0 => (host.to_string(), n),
                        _ => {
                            if let Some(ActiveDialog::ConnectIp { error, .. }) = &mut self.dialog {
                                *error = Some(self.catalog.tr("Could not reach device").to_string());
                            }
                            return;
                        }
                    }
                } else {
                    (host.to_string(), LOCALSEND_DEFAULT_PORT)
                }
            } else {
                if let Some(ActiveDialog::ConnectIp { error, .. }) = &mut self.dialog {
                    *error = Some(self.catalog.tr("Could not reach device").to_string());
                }
                return;
            }
        } else if trimmed.matches(':').count() == 1
            && let Some((h, p)) = trimmed.rsplit_once(':')
        {
            match p.parse::<u16>() {
                Ok(n) if n > 0 => (h.trim().to_string(), n),
                _ => {
                    if let Some(ActiveDialog::ConnectIp { error, .. }) = &mut self.dialog {
                        *error = Some(self.catalog.tr("Could not reach device").to_string());
                    }
                    return;
                }
            }
        } else {
            (trimmed.to_string(), LOCALSEND_DEFAULT_PORT)
        };
        if ip.parse::<IpAddr>().is_err() {
            if let Some(ActiveDialog::ConnectIp { error, .. }) = &mut self.dialog {
                *error = Some(self.catalog.tr("Could not reach device").to_string());
            }
            return;
        }
        if self.use_https && self.identity.is_none() {
            let msg = self
                .catalog
                .tr("Could not initialize encrypted identity. Receiving is unavailable.")
                .to_string();
            if let Some(ActiveDialog::ConnectIp { error, .. }) = &mut self.dialog {
                *error = Some(msg);
            } else {
                self.set_toast(msg, cx);
            }
            return;
        }

        self.probing_ip = true;
        let ok_msg = self.catalog.tr("Device connected").to_string();
        let own_fp = self.fingerprint.clone();
        let client_id = self.identity.as_ref().map(Arc::clone);
        let announced_port = if self.server_listening {
            self.active_port
        } else {
            0
        };
        let use_https = self.use_https;
        let local_ann = build_announcement(
            &self.settings.alias,
            &own_fp,
            announced_port,
            if use_https { "https" } else { "http" },
            false,
        );
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    match register_with_peer(
                        &ip,
                        port,
                        use_https,
                        None,
                        client_id.as_deref(),
                        &local_ann,
                        PeerTimeouts {
                            connect: Duration::from_secs(3),
                            io: Duration::from_secs(5),
                        },
                    ) {
                        Ok(peer) => Ok(peer),
                        Err(RegisterError::HttpStatus(404 | 405)) => probe_peer_info_checked(
                            &ip,
                            port,
                            use_https,
                            Some(&own_fp),
                            client_id.as_deref(),
                        ),
                        Err(err) => Err(err.to_string()),
                    }
                })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.probing_ip = false;
                match res {
                    Ok(peer) => {
                        if matches!(view.dialog, Some(ActiveDialog::ConnectIp { .. })) {
                            view.dialog = None;
                        }
                        view.upsert_peer(peer);
                        view.schedule_peer_expiry(cx);
                        view.tab = DropTab::Send;
                        view.set_toast(ok_msg, cx);
                    }
                    Err(e) => {
                        let friendly = view.catalog.friendly_connect_error(&e);
                        if let Some(ActiveDialog::ConnectIp { error, .. }) = &mut view.dialog {
                            *error = Some(friendly);
                        } else {
                            view.set_toast(friendly, cx);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn dispatch_cmd(&mut self, cmd: DropCmd, window: &mut Window, cx: &mut Context<Self>) {
        self.menu_bar.close();
        self.context_menu = None;
        match cmd {
            DropCmd::AddFiles => self.open_filepanel_add(false, cx),
            DropCmd::AddFolder => self.open_filepanel_add(true, cx),
            DropCmd::ClearQueue => {
                self.queue.clear();
                self.queue_scroll.offset = 0;
            }
            DropCmd::ConnectByIp => {
                self.clear_transient_state();
                self.caret_blink.reset();
                self.dialog = Some(ActiveDialog::ConnectIp {
                    input: ModalTextInput::new("", 64),
                    error: None,
                });
            }
            DropCmd::OpenDownloads => {
                open_in_tracker(&self.settings.download_dir);
            }
            DropCmd::Quit => {
                self.shutdown.store(true, Ordering::SeqCst);
                self.cancel_send.store(true, Ordering::SeqCst);
                window.remove_window();
            }
            DropCmd::Cut => {
                if self.tab == DropTab::Send
                    && let Some(txt) = self.snippet.cut_selection()
                {
                    cx.write_to_clipboard(ClipboardItem::new_string(sanitize_multiline_text(&txt)));
                    self.set_toast(self.catalog.tr("Copied to clipboard").to_string(), cx);
                }
            }
            DropCmd::Copy => {
                if self.tab == DropTab::Send {
                    let payload = self
                        .snippet
                        .selected_text()
                        .unwrap_or_else(|| self.snippet.text());
                    if !payload.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(sanitize_multiline_text(
                            &payload,
                        )));
                        self.set_toast(self.catalog.tr("Copied to clipboard").to_string(), cx);
                    }
                } else if self.tab == DropTab::Receive {
                    cx.write_to_clipboard(ClipboardItem::new_string(self.fingerprint.clone()));
                    self.set_toast(self.catalog.tr("Copied to clipboard").to_string(), cx);
                }
            }
            DropCmd::Paste => {
                if self.tab == DropTab::Send
                    && let Some(item) = cx.read_from_clipboard()
                    && let Some(txt) = item.text()
                    && txt.len() <= MAX_CLIPBOARD_PASTE_BYTES
                {
                    let clean = sanitize_multiline_text(&txt);
                    self.snippet_focused = true;
                    self.caret_blink.reset();
                    let _ = self.snippet.insert_str(&clean);
                }
            }
            DropCmd::SelectAll => {
                if self.tab == DropTab::Send {
                    self.snippet_focused = true;
                    self.snippet.select_all();
                }
            }
            DropCmd::SetTab(t) => {
                if self.tab != t {
                    self.clear_transient_state();
                    self.tab = t;
                    if t != DropTab::Send {
                        self.snippet_focused = false;
                    }
                }
            }
            DropCmd::SetReceiveMode(mode) => {
                self.settings.receive_mode = mode;
                self.persist_settings();
            }
            DropCmd::ConfigurePin => {
                self.clear_transient_state();
                self.caret_blink.reset();
                self.dialog = Some(ActiveDialog::ConfigurePin {
                    input: ModalTextInput::new(self.settings.pin.clone().unwrap_or_default(), 16),
                });
            }
            DropCmd::RenameDevice => {
                self.clear_transient_state();
                self.caret_blink.reset();
                self.dialog = Some(ActiveDialog::RenameDevice {
                    input: ModalTextInput::new(self.settings.alias.clone(), 48),
                    error: None,
                });
            }
            DropCmd::RescanDevices => {
                if let Some(ref d) = self.discovery_handle {
                    d.announce_now();
                }
                self.set_toast(self.catalog.tr("Scanning nearby devices…").to_string(), cx);
            }
            DropCmd::ClearHistory => {
                self.history.clear();
                self.history_scroll.offset = 0;
                let _ = save_history(&self.settings_dir, &self.history);
            }
        }
        cx.notify();
    }

    fn handle_modal_input_key(
        input: &mut ModalTextInput,
        error: Option<&mut Option<String>>,
        key: &str,
        key_char: Option<&str>,
        cmd_mod: bool,
        cx: &mut Context<Self>,
    ) {
        let mut edited = false;
        if cmd_mod {
            match key {
                "a" => input.select_all(),
                "c" => {
                    if let Some(txt) = input.copy_text() {
                        cx.write_to_clipboard(ClipboardItem::new_string(txt));
                    }
                }
                "x" => {
                    if let Some(txt) = input.cut_text() {
                        cx.write_to_clipboard(ClipboardItem::new_string(txt));
                        edited = true;
                    }
                }
                "v" => {
                    if let Some(item) = cx.read_from_clipboard()
                        && let Some(txt) = item.text()
                        && txt.len() <= 256
                    {
                        edited = input.insert_str(&sanitize_display_text(&txt));
                    }
                }
                _ => {}
            }
        } else {
            match key {
                "left" => input.move_left(),
                "right" => input.move_right(),
                "home" => input.move_home(),
                "end" => input.move_end(),
                "backspace" => edited = input.backspace(),
                "delete" => edited = input.delete_forward(),
                _ => {
                    if let Some(kc) = key_char {
                        edited = input.insert_str(kc);
                    }
                }
            }
        }
        if edited && let Some(err) = error {
            *err = None;
        }
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let key_lower = event.keystroke.key.to_ascii_lowercase();
        let key = key_lower.as_str();
        let mods = event.keystroke.modifiers;
        #[cfg(target_os = "haiku")]
        let cmd_mod = mods.platform || mods.control;
        #[cfg(not(target_os = "haiku"))]
        let cmd_mod = mods.alt || mods.control || mods.platform;

        // 1. Active modal dialog captures keyboard
        if self.dialog.is_some() {
            if key == "escape" {
                if let Some(ActiveDialog::IncomingOffer { offer, .. }) = self.dialog.take() {
                    let _ = offer.reply_tx.send(OfferDecision::Decline);
                    self.offer_timeout_task = None;
                } else {
                    self.dialog = None;
                }
                cx.notify();
                return;
            }
            if key == "enter" || key == "return" {
                self.confirm_active_dialog(cx);
                cx.notify();
                return;
            }
            let key_char = event.keystroke.key_char.as_deref();
            match self.dialog.as_mut() {
                Some(ActiveDialog::EnterPin { pin, error, .. }) => {
                    Self::handle_modal_input_key(pin, Some(error), key, key_char, cmd_mod, cx);
                    self.caret_blink.reset();
                }
                Some(ActiveDialog::ConnectIp { input, error }) => {
                    Self::handle_modal_input_key(input, Some(error), key, key_char, cmd_mod, cx);
                    self.caret_blink.reset();
                }
                Some(ActiveDialog::RenameDevice { input, error }) => {
                    Self::handle_modal_input_key(input, Some(error), key, key_char, cmd_mod, cx);
                    self.caret_blink.reset();
                }
                Some(ActiveDialog::ConfigurePin { input }) => {
                    Self::handle_modal_input_key(input, None, key, key_char, cmd_mod, cx);
                    self.caret_blink.reset();
                }
                _ => {}
            }
            cx.notify();
            return;
        }

        // 2. Escape closes menus or clears snippet selection
        if key == "escape" {
            if self.context_menu.take().is_some() {
                cx.notify();
                return;
            }
            if self.menu_bar.open_menu.is_some() {
                self.menu_bar.close();
                cx.notify();
                return;
            }
            if self.snippet.has_selection() {
                self.snippet.clear_selection();
                cx.notify();
                return;
            }
            self.snippet_focused = false;
            cx.notify();
            return;
        }

        // 3. Global shortcuts
        if cmd_mod {
            let cmd = match (key, mods.shift) {
                ("o", false) => Some(DropCmd::AddFiles),
                ("o", true) => Some(DropCmd::AddFolder),
                ("k", false) => Some(DropCmd::ConnectByIp),
                ("d", false) => Some(DropCmd::OpenDownloads),
                ("q", false) => Some(DropCmd::Quit),
                ("x", false) => Some(DropCmd::Cut),
                ("c", false) => Some(DropCmd::Copy),
                ("v", false) => Some(DropCmd::Paste),
                ("a", false) => Some(DropCmd::SelectAll),
                ("1", false) => Some(DropCmd::SetTab(DropTab::Send)),
                ("2", false) => Some(DropCmd::SetTab(DropTab::Receive)),
                ("3", false) => Some(DropCmd::SetTab(DropTab::History)),
                ("r", false) => Some(DropCmd::RescanDevices),
                _ => None,
            };
            if let Some(c) = cmd {
                self.dispatch_cmd(c, window, cx);
                return;
            }
        }

        // 4. Zero-reflow Text Snippet editor keys when Send tab is active
        if self.tab == DropTab::Send && self.snippet_focused {
            self.context_menu = None;
            self.snippet_follow_cursor = true;
            self.caret_blink.reset();
            let ext = mods.shift;
            match key {
                "left" => self.snippet.move_left_ext(ext),
                "right" => self.snippet.move_right_ext(ext),
                "up" => self.snippet.move_up_ext(ext),
                "down" => self.snippet.move_down_ext(ext),
                "home" => self.snippet.move_home_ext(ext),
                "end" => self.snippet.move_end_ext(ext),
                "enter" | "return" => {
                    let _ = self.snippet.insert_newline();
                }
                "backspace" => {
                    let _ = self.snippet.backspace();
                }
                "delete" => {
                    let _ = self.snippet.delete_forward();
                }
                _ if !cmd_mod => {
                    if let Some(ref kc) = event.keystroke.key_char {
                        let clean: String = kc
                            .chars()
                            .filter(|&c| !is_unsafe_display_char(c))
                            .collect();
                        if !clean.is_empty() {
                            let _ = self.snippet.insert_str(&clean);
                        }
                    }
                }
                _ => {}
            }
            cx.notify();
        }
    }

    fn confirm_active_dialog(&mut self, cx: &mut Context<Self>) {
        match self.dialog.take() {
            Some(ActiveDialog::IncomingOffer { offer, .. }) => {
                self.offer_timeout_task = None;
                let _ = offer.reply_tx.send(OfferDecision::Accept);
            }
            Some(ActiveDialog::EnterPin { peer, kind, pin, .. }) => {
                let clean = sanitize_pin(&pin.text);
                self.start_send_kind(peer, kind, clean, cx);
            }
            Some(ActiveDialog::ConnectIp { input, error }) => {
                let raw = input.text.clone();
                self.dialog = Some(ActiveDialog::ConnectIp { input, error });
                self.connect_by_ip(&raw, cx);
            }
            Some(ActiveDialog::RenameDevice { input, .. }) => {
                let clean = sanitize_alias(&input.text);
                if clean.is_empty() {
                    self.dialog = Some(ActiveDialog::RenameDevice {
                        input,
                        error: Some(self.catalog.tr("Device name…").to_string()),
                    });
                } else {
                    self.settings.alias = clean;
                    self.persist_settings();
                }
            }
            Some(ActiveDialog::ConfigurePin { input }) => {
                self.settings.pin = sanitize_pin(&input.text);
                self.persist_settings();
            }
            None => {}
        }
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if event.pressed_button != Some(MouseButton::Left) {
            let mut changed = false;
            if self.snippet_selecting {
                self.snippet_selecting = false;
                changed = true;
            }
            if self.active_drag.take().is_some() {
                self.queue_scroll.end_drag();
                self.peers_scroll.end_drag();
                self.history_scroll.end_drag();
                changed = true;
            }
            if changed {
                cx.notify();
            }
            return;
        }
        if let Some((target, track_h)) = self.active_drag {
            let y = f32::from(event.position.y);
            if !y.is_finite() || track_h <= 1.0 {
                return;
            }
            let sb = match target {
                DragTarget::Queue => &mut self.queue_scroll,
                DragTarget::Peers => &mut self.peers_scroll,
                DragTarget::History => &mut self.history_scroll,
            };
            sb.drag_to(y, track_h);
            cx.notify();
            return;
        }
        if self.snippet_selecting
            && self.tab == DropTab::Send
            && self.context_menu.is_none()
            && self.dialog.is_none()
            && !self.snippet_visible_shapes.is_empty()
        {
            let y = f32::from(event.position.y);
            let x = f32::from(event.position.x);
            if y.is_finite() && x.is_finite() && self.snippet_row_h > 1.0 {
                let rel_y = (y - self.snippet_body_origin_y).max(0.0);
                let row_idx = ((rel_y / self.snippet_row_h).floor() as usize)
                    .min(self.snippet_visible_shapes.len() - 1);
                let (ref vr, ref shaped) = self.snippet_visible_shapes[row_idx];
                let lx = (x - self.snippet_text_origin_x).max(0.0);
                let bi = shaped.closest_index_for_x(px(lx));
                let col = vr.col_for_display_byte(bi);
                self.snippet.set_cursor_ext(vr.line_idx, col, true);
                cx.notify();
            }
        }
    }

    fn on_mouse_up(&mut self, _event: &MouseUpEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let mut changed = false;
        if self.snippet_selecting {
            self.snippet_selecting = false;
            changed = true;
        }
        if self.active_drag.take().is_some() {
            self.queue_scroll.end_drag();
            self.peers_scroll.end_drag();
            self.history_scroll.end_drag();
            changed = true;
        }
        if changed {
            cx.notify();
        }
    }

    fn scroll_state_mut(&mut self, target: DragTarget) -> &mut ScrollBarState {
        match target {
            DragTarget::Queue => &mut self.queue_scroll,
            DragTarget::Peers => &mut self.peers_scroll,
            DragTarget::History => &mut self.history_scroll,
        }
    }

    fn build_pane_scrollbar(
        &self,
        target: DragTarget,
        state: &ScrollBarState,
        height: f32,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let m = self.theme.metrics();
        let arrow_count = if self.theme.double_arrows { 4.0 } else { 2.0 };
        let track_h = (height - arrow_count * m.scrollbar_breadth).max(m.min_knob_size);
        let (_, _, travel_px) =
            state.thumb_geometry(track_h, self.theme.proportional_scrollbar, m.min_knob_size);
        let e_step = cx.entity().clone();
        let e_page = cx.entity().clone();
        let e_thumb = cx.entity().clone();
        renku_vertical_scrollbar(
            &self.theme,
            state,
            height,
            move |delta, _win, cx| {
                e_step.update(cx, |this, cx| {
                    this.scroll_state_mut(target).scroll_by(delta);
                    cx.notify();
                });
            },
            move |delta, _win, cx| {
                e_page.update(cx, |this, cx| {
                    this.scroll_state_mut(target).scroll_by(delta);
                    cx.notify();
                });
            },
            move |ev, _win, cx| {
                let y = f32::from(ev.position.y);
                e_thumb.update(cx, |this, cx| {
                    this.scroll_state_mut(target).begin_drag(y);
                    this.active_drag = Some((target, travel_px.max(1.0)));
                    cx.notify();
                });
            },
        )
    }

    fn ensure_snippet_visual_rows(&mut self, wrap_cols: usize) {
        if self.snippet_visual_rev != self.snippet.rev || self.snippet_visual_cols != wrap_cols {
            let mut rows = Vec::with_capacity(self.snippet.lines.len());
            for (li, line) in self.snippet.lines.iter().enumerate() {
                rows.extend(wrap_line_visual_rows(li, line, wrap_cols));
            }
            if rows.is_empty() {
                rows.extend(wrap_line_visual_rows(0, "", wrap_cols));
            }
            self.snippet_visual_rows = rows;
            self.snippet_visual_rev = self.snippet.rev;
            self.snippet_visual_cols = wrap_cols;
        }
    }

    fn snippet_cursor_visual_row_index(&self) -> Option<usize> {
        let mut fallback = None;
        for (i, vr) in self.snippet_visual_rows.iter().enumerate() {
            if vr.line_idx == self.snippet.cursor_line {
                fallback = Some(i);
                let is_last_of_line = self
                    .snippet_visual_rows
                    .get(i + 1)
                    .is_none_or(|nxt| nxt.line_idx != vr.line_idx);
                if self.snippet.cursor_col >= vr.start_char
                    && (self.snippet.cursor_col < vr.end_char
                        || (self.snippet.cursor_col == vr.end_char && is_last_of_line))
                {
                    return Some(i);
                }
            }
        }
        fallback
    }
}

impl Render for DropView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        flush_evicted_kit_images(window, cx);
        for evicted in self.icon_cache.take_evicted() {
            let _ = window.drop_image(evicted);
        }

        if !self.focus_handle.is_focused(window) {
            window.focus(&self.focus_handle, cx);
        }

        let caret_active = self.active_modal_has_caret()
            || (self.dialog.is_none()
                && self.tab == DropTab::Send
                && self.snippet_focused
                && !self.snippet.has_selection());
        self.caret_blink.ensure(caret_active, cx);

        let pal = self.colors();
        let s = self.ui_scale();
        let vp = window.viewport_size();
        let vp_w = f32::from(vp.width).max(640.0);
        let vp_h = f32::from(vp.height).max(460.0);

        let menu_bar_h = renku_menu_bar_height(&self.theme);
        let top_bar_h = (50.0 * s).round();
        let tls_banner_h = if self.tls_error.is_some() {
            (36.0 * s).round()
        } else {
            0.0
        };
        let progress_h = if self.active_progress.is_some() {
            (46.0 * s).round()
        } else {
            0.0
        };
        let status_bar_h = (28.0 * s).round();
        let body_h =
            (vp_h - menu_bar_h - top_bar_h - tls_banner_h - progress_h - status_bar_h).max(200.0);

        let menu_spec = build_drop_menus(
            &self.catalog,
            &DropMenuState {
                tab: self.tab,
                receive_mode: self.settings.receive_mode,
                has_queue: !self.queue.is_empty(),
                has_history: !self.history.is_empty(),
                has_snippet_selection: self.snippet.has_selection(),
                can_copy: (self.tab == DropTab::Send && !self.snippet.is_empty())
                    || self.tab == DropTab::Receive,
            },
        );
        self.menu_bar.menus = menu_spec.menus;
        let item_cmds = menu_spec.item_cmds;
        let menu_open = self.menu_bar.open_menu.is_some();

        let ent_toggle = cx.entity().clone();
        let ent_hover = cx.entity().clone();
        let ent_sel = cx.entity().clone();
        let menu_bar_el = renku_menu_bar_interactive(
            &self.theme,
            &self.menu_bar,
            move |idx, _ev, _win, cx| {
                ent_toggle.update(cx, |this, cx| {
                    this.context_menu = None;
                    this.menu_bar.toggle(idx);
                    cx.notify();
                });
            },
            move |idx, _win, cx| {
                ent_hover.update(cx, |this, cx| {
                    if this.menu_bar.open_menu != Some(idx) {
                        this.menu_bar.hover_switch(idx);
                        cx.notify();
                    }
                });
            },
            move |m_idx, i_idx, _ev, win, cx| {
                let cmd = item_cmds
                    .get(m_idx)
                    .and_then(|v| v.get(i_idx))
                    .and_then(|c| c.clone());
                ent_sel.update(cx, |this, cx| {
                    if let Some(c) = cmd {
                        this.dispatch_cmd(c, win, cx);
                    } else {
                        this.menu_bar.close();
                        cx.notify();
                    }
                });
            },
        );

        let top_bar_el = self.render_top_bar(pal, s, top_bar_h, cx);
        let tls_banner_el = self.tls_error.as_ref().map(|msg| {
            div()
                .id("tls-error-banner")
                .w_full()
                .h(px(tls_banner_h))
                .px(px((16.0 * s).round()))
                .bg(rgb(pal.danger_soft))
                .border_b_1()
                .border_color(rgb(pal.danger))
                .flex()
                .items_center()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgb(pal.danger))
                .child(msg.clone())
        });
        let body_y = menu_bar_h + top_bar_h + tls_banner_h;
        let body_el = match self.tab {
            DropTab::Send => self
                .render_send_tab(pal, s, vp_w, body_y, body_h, window, cx)
                .into_any_element(),
            DropTab::Receive => self
                .render_receive_tab(pal, s, body_h, cx)
                .into_any_element(),
            DropTab::History => self
                .render_history_tab(pal, s, body_h, cx)
                .into_any_element(),
        };
        let progress_el = self.render_progress_banner(pal, s, progress_h, cx);
        let status_bar_el = self.render_status_bar(pal, s, status_bar_h);

        let ent_bd = cx.entity().clone();
        let menu_backdrop = renku_menu_bar_backdrop(&self.theme, menu_open, move |_ev, _win, cx| {
            ent_bd.update(cx, |this, cx| {
                this.menu_bar.close();
                cx.notify();
            });
        });
        let context_overlay = self.render_context_menu(vp_w, vp_h, cx);
        let dialog_overlay = self.render_active_dialog(pal, s, cx);

        div()
            .size_full()
            .relative()
            .track_focus(&self.focus_handle)
            .bg(rgb(pal.bg))
            .text_color(rgb(pal.text))
            .flex()
            .flex_col()
            .on_key_down(cx.listener(Self::on_key_down))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .child(menu_bar_el)
            .child(top_bar_el)
            .children(tls_banner_el)
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h(px(0.0))
                    .overflow_hidden()
                    .child(body_el),
            )
            .children(progress_el)
            .child(status_bar_el)
            .children(menu_backdrop)
            .children(context_overlay)
            .children(dialog_overlay)
    }
}

impl DropView {
    fn render_top_bar(
        &self,
        pal: DropPalette,
        s: f32,
        bar_h: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let ctrl_h = (32.0 * s).round();
        let pill_h = (30.0 * s).round();
        let (mode_fg, mode_bg, mode_border, dot_halo) = match self.settings.receive_mode {
            ReceiveMode::AskFirst => (pal.accent, pal.accent_soft, pal.accent_ring, pal.accent_ring),
            ReceiveMode::QuickSave => (pal.ok, pal.ok_soft, pal.ok_ring, pal.ok_ring),
            ReceiveMode::Off => (pal.muted, pal.surface, pal.border, pal.border),
        };
        let mode_label = self
            .catalog
            .tr(self.settings.receive_mode.label_key())
            .to_string();
        let hist_label = if self.history.is_empty() {
            self.catalog.tr("History").to_string()
        } else {
            format!("{} ({})", self.catalog.tr("History"), self.history.len())
        };
        let div_1_visible = self.tab != DropTab::Send && self.tab != DropTab::Receive;
        let div_2_visible = self.tab != DropTab::Receive && self.tab != DropTab::History;

        div()
            .w_full()
            .h(px(bar_h))
            .px(px((16.0 * s).round()))
            .bg(rgb(pal.toolbar_bg))
            .border_b_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .justify_between()
            .gap(px((12.0 * s).round()))
            .child(
                div()
                    .h(px(ctrl_h))
                    .p(px((2.0 * s).round()))
                    .rounded(px((8.0 * s).round()))
                    .bg(rgb(pal.seg_track))
                    .border_1()
                    .border_color(rgb(pal.hairline))
                    .flex()
                    .items_center()
                    .gap(px((2.0 * s).round()))
                    .child(self.tab_segment(
                        "tab-send",
                        self.catalog.tr("Send"),
                        DropTab::Send,
                        pal,
                        s,
                        cx,
                    ))
                    .when(div_1_visible, |d| {
                        d.child(
                            div()
                                .w(px(1.0))
                                .h(px((14.0 * s).round()))
                                .bg(rgb(pal.border)),
                        )
                    })
                    .child(self.tab_segment(
                        "tab-receive",
                        self.catalog.tr("Receive"),
                        DropTab::Receive,
                        pal,
                        s,
                        cx,
                    ))
                    .when(div_2_visible, |d| {
                        d.child(
                            div()
                                .w(px(1.0))
                                .h(px((14.0 * s).round()))
                                .bg(rgb(pal.border)),
                        )
                    })
                    .child(self.tab_segment(
                        "tab-history",
                        &hist_label,
                        DropTab::History,
                        pal,
                        s,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px((8.0 * s).round()))
                    .child(
                        div()
                            .id("pill-receive-mode")
                            .h(px(pill_h))
                            .px(px((11.0 * s).round()))
                            .rounded(px((8.0 * s).round()))
                            .border_1()
                            .border_color(rgb(mode_border))
                            .text_color(rgb(mode_fg))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px((7.0 * s).round()))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clear_transient_state();
                                this.settings.receive_mode =
                                    this.settings.receive_mode.next_cycle();
                                this.persist_settings();
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .w(px((12.0 * s).round()))
                                    .h(px((12.0 * s).round()))
                                    .rounded_full()
                                    .bg(rgb(dot_halo))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        div()
                                            .w(px((6.0 * s).round()))
                                            .h(px((6.0 * s).round()))
                                            .rounded_full()
                                            .bg(rgb(mode_fg)),
                                    ),
                            )
                            .child(mode_label)
                            .animated("drop-mode-pill", Motion::snappy())
                            .bg(mode_bg),
                    )
                    .child(
                        div()
                            .id("pill-device-name")
                            .h(px(pill_h))
                            .px(px((11.0 * s).round()))
                            .rounded(px((8.0 * s).round()))
                            .bg(rgb(pal.btn_bg))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .shadow_xs()
                            .text_color(rgb(pal.text))
                            .text_xs()
                            .cursor_pointer()
                            .hover(|h| h.bg(rgb(pal.surface)))
                            .flex()
                            .items_center()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clear_transient_state();
                                this.tab = DropTab::Receive;
                                this.snippet_focused = false;
                                cx.notify();
                            }))
                            .child(format!("{}  ·  {}", self.settings.alias, self.local_ip)),
                    ),
            )
    }

    fn tab_segment(
        &self,
        id: &'static str,
        label: &str,
        tab: DropTab,
        pal: DropPalette,
        s: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let active = self.tab == tab;
        div()
            .id(id)
            .h_full()
            .px(px((13.0 * s).round()))
            .rounded(px((6.0 * s).round()))
            .bg(rgb(if active { pal.seg_active } else { pal.seg_track }))
            .when(active, |d| {
                d.border_1()
                    .border_color(rgb(pal.hairline))
                    .shadow_xs()
                    .font_weight(FontWeight::SEMIBOLD)
            })
            .when(!active, |d| d.hover(|h| h.text_color(rgb(pal.text))))
            .text_color(rgb(if active { pal.text } else { pal.muted }))
            .text_xs()
            .cursor_pointer()
            .flex()
            .items_center()
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.tab != tab {
                    this.clear_transient_state();
                    this.tab = tab;
                    if tab != DropTab::Send {
                        this.snippet_focused = false;
                    }
                }
                cx.notify();
            }))
            .child(label.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    fn render_send_tab(
        &mut self,
        pal: DropPalette,
        s: f32,
        vp_w: f32,
        body_y: f32,
        height: f32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let is_dark = self.theme.is_dark();
        let card_shadow = self.card_shadow();
        let left_w = (vp_w * 0.44)
            .round()
            .clamp((300.0 * s).round(), (460.0 * s).round());
        let pad = (16.0 * s).round();
        let gap = (10.0 * s).round();
        let hdr_h = (32.0 * s).round();
        let action_row_h = (34.0 * s).round();
        let snippet_section_h = (138.0 * s).round();
        let queue_list_h =
            (height - pad * 2.0 - hdr_h - action_row_h - snippet_section_h - gap * 3.0).max(96.0);

        // --- Left Column: Grouped Apple-Inset File Queue with Native HVIF Icons ---
        let row_h = (54.0 * s).round();
        let visible_q = ((queue_list_h / row_h).floor() as usize).max(1);
        self.queue_scroll.update_bounds(self.queue.len(), visible_q);
        let q_start = self.queue_scroll.offset;
        let q_end = (q_start + visible_q + 1).min(self.queue.len());
        let file_icon_px = (28.0 * s).round().clamp(24.0, 48.0) as u32;
        let file_icon_disp = (28.0 * s).round();

        let queue_content: gpui::AnyElement = if self.queue.is_empty() {
            div()
                .w_full()
                .p(px((16.0 * s).round()))
                .rounded(px((10.0 * s).round()))
                .bg(rgb(pal.card_bg))
                .border_1()
                .border_color(rgb(pal.border))
                .flex()
                .flex_col()
                .gap(px((5.0 * s).round()))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(pal.text))
                        .child(self.catalog.tr("No files queued yet").to_string()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(pal.muted))
                        .child(
                            self.catalog
                                .tr("Add files or a folder, or type a text snippet below.")
                                .to_string(),
                        ),
                )
                .into_any_element()
        } else {
            let mut q_rows: Vec<gpui::AnyElement> = Vec::with_capacity(q_end - q_start);
            for (rel, item) in self.queue[q_start..q_end].iter().enumerate() {
                let idx = q_start + rel;
                let item_id = item.id.clone();
                let item_id_rm = item.id.clone();
                let name = truncate_ellipsis(&item.display_name, 30);
                let sz = format_bytes(item.size);
                let file_icon = self
                    .icon_cache
                    .get_or_load(&item.path, file_icon_px)
                    .unwrap_or_else(|| {
                        fallback_file_icon_image(
                            FallbackFileIconKind::from_mime(&item.mime_type),
                            file_icon_px,
                            is_dark,
                        )
                    });

                q_rows.push(
                    div()
                        .id(SharedString::from(format!("q-item-{idx}")))
                        .w_full()
                        .h(px(row_h))
                        .flex_shrink_0()
                        .px(px((12.0 * s).round()))
                        .when(rel > 0, |d| d.border_t_1().border_color(rgb(pal.hairline)))
                        .hover(|h| h.bg(rgb(pal.pane_bg)))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px((10.0 * s).round()))
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                this.open_context_menu(
                                    f32::from(ev.position.x),
                                    f32::from(ev.position.y),
                                    ContextMenuTarget::QueueItem(item_id.clone()),
                                );
                                cx.notify();
                            }),
                        )
                        .child(
                            img(file_icon)
                                .w(px(file_icon_disp))
                                .h(px(file_icon_disp))
                                .flex_shrink_0(),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.0))
                                .flex()
                                .flex_col()
                                .gap(px((2.0 * s).round()))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .text_size(px((13.0 * s).round()))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(pal.text))
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(name),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(pal.muted))
                                        .child(sz),
                                ),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("q-rm-{idx}")))
                                .w(px((24.0 * s).round()))
                                .h(px((24.0 * s).round()))
                                .rounded(px((6.0 * s).round()))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_sm()
                                .text_color(rgb(pal.muted))
                                .hover(|h| h.bg(rgb(pal.surface)).text_color(rgb(pal.text)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.queue.retain(|q| q.id != item_id_rm);
                                    cx.notify();
                                }))
                                .child("×"),
                        )
                        .into_any_element(),
                );
            }
            div()
                .w_full()
                .rounded(px((10.0 * s).round()))
                .bg(rgb(pal.card_bg))
                .border_1()
                .border_color(rgb(pal.border))
                .shadow_xs()
                .overflow_hidden()
                .flex()
                .flex_col()
                .children(q_rows)
                .into_any_element()
        };
        let q_scrollbar = (self.queue_scroll.total_items > self.queue_scroll.visible_items).then(
            || self.build_pane_scrollbar(DragTarget::Queue, &self.queue_scroll, queue_list_h, cx),
        );

        // --- Left Column Bottom: Zero-Reflow GPUI Text Snippet Composer with Apple Focus Ring ---
        let snippet_hdr_h = (20.0 * s).round();
        let snippet_gap = (6.0 * s).round();
        let snippet_ring_pad = 3.0_f32;
        let snippet_box_y = body_y
            + pad
            + hdr_h
            + gap
            + action_row_h
            + gap
            + queue_list_h
            + gap
            + snippet_hdr_h
            + snippet_gap;
        let snippet_box_h = (snippet_section_h - snippet_hdr_h - snippet_gap).max(78.0);
        let snippet_el = self.render_snippet_editor(
            pal,
            s,
            pad + snippet_ring_pad,
            snippet_box_y + snippet_ring_pad,
            left_w - pad * 2.0 - snippet_ring_pad * 2.0,
            (snippet_box_h - snippet_ring_pad * 2.0).max(68.0),
            window,
            cx,
        );
        let snippet_ring_wrap = div()
            .w_full()
            .h(px(snippet_box_h))
            .p(px(snippet_ring_pad))
            .rounded(px((11.0 * s).round()))
            .when(self.snippet_focused, |d| d.bg(rgb(pal.accent_ring)))
            .child(snippet_el);

        // --- Right Column: Nearby Devices + Subtle AirDrop Sonar Backdrop ---
        let peers_hdr_h = (32.0 * s).round();
        let footer_h = (20.0 * s).round();
        let peers_list_h =
            (height - pad * 2.0 - peers_hdr_h - footer_h - gap * 2.0).max(120.0);
        let peer_card_h = (92.0 * s).round();
        let peer_gap = (12.0 * s).round();
        let visible_peers = ((peers_list_h / (peer_card_h + peer_gap)).floor() as usize).max(1);
        self.peers_scroll
            .update_bounds(self.peers.len(), visible_peers);
        let p_start = self.peers_scroll.offset;
        let p_end = (p_start + visible_peers + 1).min(self.peers.len());

        let has_payload = !self.queue.is_empty() || !self.snippet.text().trim().is_empty();
        let send_btn_label = if !self.queue.is_empty() {
            self.catalog.tr("Send Files").to_string()
        } else if !self.snippet.text().trim().is_empty() {
            self.catalog.tr("Send Text").to_string()
        } else {
            self.catalog.tr("Send").to_string()
        };

        let dev_icon_px = (44.0 * s).round().clamp(32.0, 72.0) as u32;
        let dev_icon_disp = (44.0 * s).round();

        let mut peer_els: Vec<gpui::AnyElement> = Vec::new();
        if self.peers.is_empty() {
            peer_els.push(
                div()
                    .w_full()
                    .p(px((22.0 * s).round()))
                    .rounded(px((12.0 * s).round()))
                    .bg(rgb(pal.card_bg))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .shadow(card_shadow.clone())
                    .flex()
                    .flex_col()
                    .gap(px((8.0 * s).round()))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(pal.text))
                            .child(self.catalog.tr("Looking for nearby devices…").to_string()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child(
                                self.catalog
                                    .tr("Open Drop or LocalSend on your Mac, iPhone, Android, or PC on the same Wi-Fi, or click Enter IP…")
                                    .to_string(),
                            ),
                    )
                    .into_any_element(),
            );
        } else {
            for (rel, peer) in self.peers[p_start..p_end].iter().enumerate() {
                let idx = p_start + rel;
                let peer_send = peer.clone();
                let peer_fp = peer.fingerprint.clone();
                let dev_kind = DeviceIconKind::from_device_type(&peer.device_type);
                let type_badge = match dev_kind {
                    DeviceIconKind::Phone => self.catalog.tr("Phone"),
                    DeviceIconKind::Tablet => self.catalog.tr("Tablet"),
                    DeviceIconKind::Desktop => self.catalog.tr("Desktop"),
                };
                let dev_icon = device_icon_image(dev_kind, dev_icon_px, is_dark);
                let short_fp = peer.short_fingerprint();
                let addr_str = peer.address_display();
                let alias_str = truncate_ellipsis(&peer.alias, 26);
                let can_send_now = has_payload && !self.sending;
                let is_primary_cta = can_send_now && idx == 0;

                peer_els.push(
                    div()
                        .id(SharedString::from(format!("peer-card-{idx}")))
                        .w_full()
                        .h(px(peer_card_h))
                        .flex_shrink_0()
                        .px(px((16.0 * s).round()))
                        .py(px((12.0 * s).round()))
                        .rounded(px((12.0 * s).round()))
                        .bg(rgb(pal.card_bg))
                        .border_1()
                        .border_color(rgb(pal.border))
                        .shadow(card_shadow.clone())
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px((14.0 * s).round()))
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                this.open_context_menu(
                                    f32::from(ev.position.x),
                                    f32::from(ev.position.y),
                                    ContextMenuTarget::Peer(peer_fp.clone()),
                                );
                                cx.notify();
                            }),
                        )
                        .child(
                            img(dev_icon)
                                .w(px(dev_icon_disp))
                                .h(px(dev_icon_disp))
                                .flex_shrink_0(),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.0))
                                .flex()
                                .flex_col()
                                .items_start()
                                .gap(px((3.0 * s).round()))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .px(px((8.0 * s).round()))
                                        .py(px((1.5 * s).round()))
                                        .rounded_full()
                                        .bg(rgb(pal.accent_soft))
                                        .text_color(rgb(pal.accent))
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(type_badge.to_string()),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .text_size(px((14.0 * s).round()))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(pal.text))
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(alias_str),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .text_xs()
                                        .text_color(rgb(pal.muted))
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(format!(
                                            "{addr_str}  ·  {}",
                                            self.catalog.tr_fmt("ID {id}", &[("{id}", &short_fp)])
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("peer-send-{idx}")))
                                .flex_shrink_0()
                                .px(px((14.0 * s).round()))
                                .py(px((7.0 * s).round()))
                                .rounded(px((8.0 * s).round()))
                                .when(is_primary_cta, |d| {
                                    d.bg(rgb(pal.accent))
                                        .text_color(rgb(0xFFFFFF))
                                        .shadow_xs()
                                        .cursor_pointer()
                                })
                                .when(can_send_now && !is_primary_cta, |d| {
                                    d.bg(rgb(pal.btn_bg))
                                        .border_1()
                                        .border_color(rgb(pal.border))
                                        .text_color(rgb(pal.text))
                                        .shadow_xs()
                                        .hover(|h| {
                                            h.bg(rgb(pal.accent))
                                                .border_color(rgb(pal.accent))
                                                .text_color(rgb(0xFFFFFF))
                                        })
                                        .cursor_pointer()
                                })
                                .when(!can_send_now, |d| {
                                    d.bg(rgb(pal.surface))
                                        .border_1()
                                        .border_color(rgb(pal.hairline))
                                        .text_color(rgb(pal.muted))
                                })
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if !this.sending {
                                        this.start_send_to_peer(peer_send.clone(), None, cx);
                                    }
                                }))
                                .child(send_btn_label.clone()),
                        )
                        .into_any_element(),
                );
            }
        }
        let peers_scrollbar = (self.peers_scroll.total_items > self.peers_scroll.visible_items)
            .then(|| {
                self.build_pane_scrollbar(DragTarget::Peers, &self.peers_scroll, peers_list_h, cx)
            });

        let right_w = (vp_w - left_w).max(320.0);
        let sonar_disp = right_w.min(height).clamp(260.0, 440.0).round();
        // Quantize backing bitmap size to 64px buckets to avoid cache churn while resizing.
        let sonar_px = (((sonar_disp / 64.0).round() as u32) * 64).clamp(256, 448);
        let sonar_img = sonar_rings_image(sonar_px, is_dark);

        div()
            .w_full()
            .h(px(height))
            .flex()
            .overflow_hidden()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.snippet_focused {
                        this.snippet_focused = false;
                        cx.notify();
                    }
                }),
            )
            .child(
                div()
                    .w(px(left_w))
                    .h_full()
                    .flex_shrink_0()
                    .p(px(pad))
                    .bg(rgb(pal.pane_bg))
                    .border_r_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .flex_col()
                    .gap(px(gap))
                    .child(
                        div()
                            .w_full()
                            .h(px(hdr_h))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(pal.muted))
                                    .child(self.catalog.tr("FILES TO SEND").to_string()),
                            )
                            .when(!self.queue.is_empty(), |d| {
                                d.child(
                                    div()
                                        .id("btn-clear-queue")
                                        .text_xs()
                                        .text_color(rgb(pal.muted))
                                        .hover(|h| h.text_color(rgb(pal.accent)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.queue.clear();
                                            this.queue_scroll.offset = 0;
                                            cx.notify();
                                        }))
                                        .child(self.catalog.tr("Clear").to_string()),
                                )
                            }),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(action_row_h))
                            .flex()
                            .items_center()
                            .gap(px((8.0 * s).round()))
                            .child(
                                div()
                                    .id("btn-add-files")
                                    .px(px((12.0 * s).round()))
                                    .py(px((6.0 * s).round()))
                                    .rounded(px((8.0 * s).round()))
                                    .bg(rgb(pal.accent))
                                    .shadow_xs()
                                    .text_color(rgb(0xFFFFFF))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.open_filepanel_add(false, cx);
                                    }))
                                    .child(format!("+ {}", self.catalog.tr("Add Files…"))),
                            )
                            .child(
                                div()
                                    .id("btn-add-folder")
                                    .px(px((12.0 * s).round()))
                                    .py(px((6.0 * s).round()))
                                    .rounded(px((8.0 * s).round()))
                                    .bg(rgb(pal.btn_bg))
                                    .border_1()
                                    .border_color(rgb(pal.border))
                                    .shadow_xs()
                                    .text_color(rgb(pal.text))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .hover(|h| h.bg(rgb(pal.surface)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.open_filepanel_add(true, cx);
                                    }))
                                    .child(self.catalog.tr("Add Folder…").to_string()),
                            ),
                    )
                    .child(
                        div()
                            .id("queue-scroll-area")
                            .w_full()
                            .h(px(queue_list_h))
                            .flex()
                            .overflow_hidden()
                            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                                let d = scroll_delta_lines(&ev.delta);
                                if d != 0 {
                                    this.queue_scroll.scroll_by(d);
                                    cx.notify();
                                }
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .h_full()
                                    .flex()
                                    .flex_col()
                                    .overflow_hidden()
                                    .child(queue_content),
                            )
                            .children(q_scrollbar),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(snippet_section_h))
                            .flex()
                            .flex_col()
                            .gap(px(snippet_gap))
                            .child(
                                div()
                                    .w_full()
                                    .h(px(snippet_hdr_h))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(pal.muted))
                                            .child(self.catalog.tr("TEXT SNIPPET").to_string()),
                                    )
                                    .when(!self.snippet.is_empty(), |d| {
                                        d.child(
                                            div()
                                                .id("btn-clear-snippet")
                                                .text_xs()
                                                .text_color(rgb(pal.muted))
                                                .hover(|h| h.text_color(rgb(pal.accent)))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.snippet.clear();
                                                    cx.notify();
                                                }))
                                                .child(self.catalog.tr("Clear").to_string()),
                                        )
                                    }),
                            )
                            .child(snippet_ring_wrap),
                    ),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_w(px(0.0))
                    .h_full()
                    .bg(rgb(pal.bg))
                    .overflow_hidden()
                    .child(
                        div()
                            .absolute()
                            .inset_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(img(sonar_img).w(px(sonar_disp)).h(px(sonar_disp))),
                    )
                    .child(
                        div()
                            .relative()
                            .size_full()
                            .p(px(pad))
                            .flex()
                            .flex_col()
                            .gap(px(gap))
                            .child(
                                div()
                                    .w_full()
                                    .h(px(peers_hdr_h))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(pal.muted))
                                            .child(self.catalog.tr("NEARBY DEVICES").to_string()),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px((6.0 * s).round()))
                                            .child(
                                                div()
                                                    .id("btn-rescan")
                                                    .px(px((10.0 * s).round()))
                                                    .py(px((5.0 * s).round()))
                                                    .rounded(px((7.0 * s).round()))
                                                    .bg(rgb(pal.btn_bg))
                                                    .border_1()
                                                    .border_color(rgb(pal.border))
                                                    .shadow_xs()
                                                    .text_color(rgb(pal.text))
                                                    .text_xs()
                                                    .hover(|h| h.bg(rgb(pal.surface)))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, win, cx| {
                                                        this.dispatch_cmd(
                                                            DropCmd::RescanDevices,
                                                            win,
                                                            cx,
                                                        );
                                                    }))
                                                    .child(self.catalog.tr("Rescan").to_string()),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-enter-ip")
                                                    .px(px((10.0 * s).round()))
                                                    .py(px((5.0 * s).round()))
                                                    .rounded(px((7.0 * s).round()))
                                                    .bg(rgb(pal.btn_bg))
                                                    .border_1()
                                                    .border_color(rgb(pal.border))
                                                    .shadow_xs()
                                                    .text_color(rgb(pal.text))
                                                    .text_xs()
                                                    .hover(|h| h.bg(rgb(pal.surface)))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, win, cx| {
                                                        this.dispatch_cmd(
                                                            DropCmd::ConnectByIp,
                                                            win,
                                                            cx,
                                                        );
                                                    }))
                                                    .child(
                                                        self.catalog.tr("Enter IP…").to_string(),
                                                    ),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .id("peers-scroll-area")
                                    .w_full()
                                    .h(px(peers_list_h))
                                    .flex()
                                    .overflow_hidden()
                                    .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                                        let d = scroll_delta_lines(&ev.delta);
                                        if d != 0 {
                                            this.peers_scroll.scroll_by(d);
                                            cx.notify();
                                        }
                                    }))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .h_full()
                                            .pb(px((6.0 * s).round()))
                                            .flex()
                                            .flex_col()
                                            .gap(px(peer_gap))
                                            .overflow_hidden()
                                            .children(peer_els),
                                    )
                                    .children(peers_scrollbar),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .h(px(footer_h))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child(
                                        self.catalog
                                            .tr("Encrypted local sharing · Works with LocalSend")
                                            .to_string(),
                                    ),
                            ),
                    ),
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn render_snippet_editor(
        &mut self,
        pal: DropPalette,
        s: f32,
        box_x: f32,
        box_y: f32,
        box_w: f32,
        box_h: f32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let pad_x = (10.0 * s).round();
        let pad_y = (8.0 * s).round();
        let row_h = (20.0 * s).round();
        let font_px = (12.0 * s).round();
        let avg_char_w = (7.2 * s).max(7.0);
        let text_w = (box_w - pad_x * 2.0).max(80.0);
        let wrap_cols = ((text_w / avg_char_w).floor() as usize).clamp(18, 120);

        self.ensure_snippet_visual_rows(wrap_cols);
        self.snippet_text_origin_x = box_x + pad_x + 1.0;
        self.snippet_body_origin_y = box_y + pad_y + 1.0;
        self.snippet_row_h = row_h;

        let max_vis = (((box_h - pad_y * 2.0).max(row_h) / row_h).floor() as usize).max(1);
        let total = self.snippet_visual_rows.len();
        let max_scroll = total.saturating_sub(max_vis);
        if self.snippet_follow_cursor {
            self.snippet_follow_cursor = false;
            if let Some(cur_vrow) = self.snippet_cursor_visual_row_index() {
                if cur_vrow < self.snippet_scroll_row {
                    self.snippet_scroll_row = cur_vrow;
                } else if cur_vrow >= self.snippet_scroll_row + max_vis {
                    self.snippet_scroll_row = cur_vrow + 1 - max_vis;
                }
            }
        }
        self.snippet_scroll_row = self.snippet_scroll_row.min(max_scroll);
        let start = self.snippet_scroll_row;
        let end = (start + max_vis).min(total);

        let base_font = window.text_style().font();
        let sel_range = self.snippet.selection_range();
        let sel_bg = if self.theme.is_dark() {
            0x3B82F655
        } else {
            0x2563EB38
        };

        let mut shapes = Vec::with_capacity(end.saturating_sub(start));
        let mut row_els = Vec::with_capacity(end.saturating_sub(start));

        if self.snippet.is_empty() && !self.snippet_focused {
            self.snippet_visible_shapes.clear();
            row_els.push(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(pal.muted))
                    .child(
                        self.catalog
                            .tr("Type or paste text to send to any nearby device…")
                            .to_string(),
                    )
                    .into_any_element(),
            );
        } else {
            for (rel, vr) in self.snippet_visual_rows[start..end].iter().enumerate() {
                let vrow_idx = start + rel;
                let line_idx = vr.line_idx;
                let is_last_of_line = self
                    .snippet_visual_rows
                    .get(vrow_idx + 1)
                    .is_none_or(|nxt| nxt.line_idx != line_idx);
                let show_caret = self.snippet_focused
                    && self.dialog.is_none()
                    && !self.snippet.has_selection()
                    && self.caret_blink.is_visible()
                    && line_idx == self.snippet.cursor_line
                    && self.snippet.cursor_col >= vr.start_char
                    && (self.snippet.cursor_col < vr.end_char
                        || (self.snippet.cursor_col == vr.end_char && is_last_of_line));

                let shaped = window.text_system().shape_line(
                    SharedString::from(vr.display_text.clone()),
                    px(font_px),
                    &[TextRun {
                        len: vr.display_text.len(),
                        font: base_font.clone(),
                        color: rgb(pal.text).into(),
                        background_color: None,
                        underline: None,
                        strikethrough: None,
                    }],
                    None,
                );

                let sel_overlay = sel_range.and_then(|((sl, sc), (el, ec))| {
                    if line_idx < sl || line_idx > el {
                        return None;
                    }
                    let rs = if line_idx == sl { sc.max(vr.start_char) } else { vr.start_char };
                    let re = if line_idx == el { ec.min(vr.end_char) } else { vr.end_char };
                    let crosses = line_idx < el && is_last_of_line;
                    if rs > re || (rs == re && !crosses) {
                        return None;
                    }
                    let x0 = f32::from(shaped.x_for_index(vr.display_byte_for_col(rs)));
                    let x1 = f32::from(shaped.x_for_index(vr.display_byte_for_col(re)))
                        + if crosses { (5.0 * s).round() } else { 0.0 };
                    Some(
                        div()
                            .absolute()
                            .top(px(2.0))
                            .bottom(px(2.0))
                            .left(px(x0))
                            .w(px((x1 - x0).max(2.0)))
                            .rounded(px(2.0))
                            .bg(rgba(sel_bg)),
                    )
                });

                let caret_overlay = show_caret.then(|| {
                    let cb = vr.display_byte_for_col(self.snippet.cursor_col);
                    let cx_px = f32::from(shaped.x_for_index(cb));
                    div()
                        .absolute()
                        .top(px(2.0))
                        .left(px(cx_px))
                        .w(px(1.5))
                        .h(px((row_h - 4.0).max(12.0)))
                        .bg(rgb(pal.accent))
                });

                shapes.push((vr.clone(), shaped));
                let local_idx = shapes.len() - 1;
                let show_empty_placeholder = self.snippet.is_empty() && vrow_idx == 0;
                let row_text = if show_empty_placeholder {
                    self.catalog
                        .tr("Type or paste text to send to any nearby device…")
                        .to_string()
                } else if vr.display_text.is_empty() {
                    " ".to_string()
                } else {
                    vr.display_text.clone()
                };

                row_els.push(
                    div()
                        .id(SharedString::from(format!("snip-row-{vrow_idx}")))
                        .relative()
                        .w_full()
                        .h(px(row_h))
                        .flex_shrink_0()
                        .text_size(px(font_px))
                        .text_color(rgb(if show_empty_placeholder {
                            pal.muted
                        } else {
                            pal.text
                        }))
                        .flex()
                        .items_center()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                this.context_menu = None;
                                this.snippet_focused = true;
                                this.caret_blink.reset();
                                if let Some((vr_ref, sh_ref)) =
                                    this.snippet_visible_shapes.get(local_idx)
                                {
                                    let lx = (f32::from(ev.position.x) - this.snippet_text_origin_x)
                                        .max(0.0);
                                    let bi = sh_ref.closest_index_for_x(px(lx));
                                    let col = vr_ref.col_for_display_byte(bi);
                                    let l = vr_ref.line_idx;
                                    if ev.click_count >= 2 {
                                        this.snippet.select_word_at(l, col);
                                        this.snippet_selecting = false;
                                    } else {
                                        this.snippet.set_cursor_ext(l, col, ev.modifiers.shift);
                                        this.snippet_selecting = true;
                                    }
                                }
                                cx.notify();
                            }),
                        )
                        .children(sel_overlay)
                        .child(row_text)
                        .children(caret_overlay)
                        .into_any_element(),
                );
            }
            self.snippet_visible_shapes = shapes;
        }

        div()
            .id("snippet-editor-box")
            .w_full()
            .h(px(box_h))
            .px(px(pad_x))
            .py(px(pad_y))
            .rounded(px((8.0 * s).round()))
            .bg(rgb(pal.input_bg))
            .border_1()
            .border_color(rgb(if self.snippet_focused {
                pal.accent
            } else {
                pal.border
            }))
            .cursor_text()
            .flex()
            .flex_col()
            .overflow_hidden()
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                let d = scroll_delta_lines(&ev.delta);
                if d != 0 {
                    this.snippet_follow_cursor = false;
                    if d > 0 {
                        this.snippet_scroll_row = this.snippet_scroll_row.saturating_add(d as usize);
                    } else {
                        this.snippet_scroll_row =
                            this.snippet_scroll_row.saturating_sub(d.unsigned_abs());
                    }
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    this.context_menu = None;
                    this.snippet_focused = true;
                    this.caret_blink.reset();
                    let last = this.snippet.lines.len().saturating_sub(1);
                    let col = this.snippet.line_len(last);
                    this.snippet.set_cursor_ext(last, col, ev.modifiers.shift);
                    this.snippet_selecting = false;
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    this.snippet_focused = true;
                    this.caret_blink.reset();
                    this.open_context_menu(
                        f32::from(ev.position.x),
                        f32::from(ev.position.y),
                        ContextMenuTarget::Snippet,
                    );
                    cx.notify();
                }),
            )
            .children(row_els)
    }

    fn render_receive_tab(
        &self,
        pal: DropPalette,
        s: f32,
        height: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let addr_display = format!("{}:{}", self.local_ip, self.active_port);
        let fp_short = self.short_local_fingerprint();
        let pin_status = if self.settings.pin.is_some() {
            self.catalog.tr("Enabled")
        } else {
            self.catalog.tr("Disabled")
        };
        let dl_label = format_folder_display(&self.settings.download_dir);

        div()
            .w_full()
            .h(px(height))
            .p(px((20.0 * s).round()))
            .bg(rgb(pal.bg))
            .flex()
            .justify_center()
            .items_start()
            .overflow_hidden()
            .child(
                div()
                    .w(px((580.0 * s).round()))
                    .max_w_full()
                    .p(px((18.0 * s).round()))
                    .rounded(px((12.0 * s).round()))
                    .bg(rgb(pal.card_bg))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .shadow(self.card_shadow())
                    .flex()
                    .flex_col()
                    .gap(px((12.0 * s).round()))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(pal.muted))
                            .child(self.catalog.tr("THIS DEVICE").to_string()),
                    )
                    .child(self.receive_row(
                        pal,
                        s,
                        self.catalog.tr("Device Name"),
                        &self.settings.alias,
                        Some((
                            "rc-rename",
                            self.catalog.tr("Change…"),
                            DropCmd::RenameDevice,
                        )),
                        true,
                        cx,
                    ))
                    .child(
                        div()
                            .w_full()
                            .py(px((6.0 * s).round()))
                            .border_b_1()
                            .border_color(rgb(pal.border))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px((12.0 * s).round()))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child(self.catalog.tr("Network Address").to_string()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px((8.0 * s).round()))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(pal.text))
                                            .child(addr_display.clone()),
                                    )
                                    .child(
                                        div()
                                            .id("rc-copy-addr")
                                            .px(px((8.0 * s).round()))
                                            .py(px((4.0 * s).round()))
                                            .rounded(px((5.0 * s).round()))
                                            .bg(rgb(pal.surface))
                                            .border_1()
                                            .border_color(rgb(pal.border))
                                            .text_color(rgb(pal.text))
                                            .text_xs()
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    addr_display.clone(),
                                                ));
                                                this.set_toast(
                                                    this.catalog.tr("Copied to clipboard").to_string(),
                                                    cx,
                                                );
                                                cx.notify();
                                            }))
                                            .child(self.catalog.tr("Copy Address").to_string()),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .py(px((6.0 * s).round()))
                            .border_b_1()
                            .border_color(rgb(pal.border))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px((12.0 * s).round()))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child(self.catalog.tr("Fingerprint").to_string()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px((8.0 * s).round()))
                                    .child(
                                        div()
                                            .px(px((8.0 * s).round()))
                                            .py(px((2.0 * s).round()))
                                            .rounded(px((5.0 * s).round()))
                                            .bg(rgb(pal.accent_soft))
                                            .text_color(rgb(pal.accent))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(fp_short),
                                    )
                                    .child(
                                        div()
                                            .id("rc-copy-fp")
                                            .px(px((8.0 * s).round()))
                                            .py(px((4.0 * s).round()))
                                            .rounded(px((5.0 * s).round()))
                                            .bg(rgb(pal.surface))
                                            .border_1()
                                            .border_color(rgb(pal.border))
                                            .text_color(rgb(pal.text))
                                            .text_xs()
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    this.fingerprint.clone(),
                                                ));
                                                this.set_toast(
                                                    this.catalog.tr("Copied to clipboard").to_string(),
                                                    cx,
                                                );
                                                cx.notify();
                                            }))
                                            .child(self.catalog.tr("Copy Fingerprint").to_string()),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .py(px((6.0 * s).round()))
                            .border_b_1()
                            .border_color(rgb(pal.border))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px((12.0 * s).round()))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child(self.catalog.tr("Receive Mode").to_string()),
                            )
                            .child(
                                div()
                                    .p(px((2.0 * s).round()))
                                    .rounded(px((7.0 * s).round()))
                                    .bg(rgb(pal.seg_track))
                                    .border_1()
                                    .border_color(rgb(pal.hairline))
                                    .flex()
                                    .items_center()
                                    .gap(px((2.0 * s).round()))
                                    .child(self.mode_option("rm-ask", ReceiveMode::AskFirst, pal, s, cx))
                                    .child(self.mode_option("rm-quick", ReceiveMode::QuickSave, pal, s, cx))
                                    .child(self.mode_option("rm-off", ReceiveMode::Off, pal, s, cx)),
                            ),
                    )
                    .child(self.receive_row(
                        pal,
                        s,
                        self.catalog.tr("PIN Protection"),
                        pin_status,
                        Some(("rc-pin", self.catalog.tr("Change…"), DropCmd::ConfigurePin)),
                        true,
                        cx,
                    ))
                    .child(self.receive_row(
                        pal,
                        s,
                        self.catalog.tr("Save Folder"),
                        &dl_label,
                        Some((
                            "rc-open-dl",
                            self.catalog.tr("Open Folder"),
                            DropCmd::OpenDownloads,
                        )),
                        false,
                        cx,
                    )),
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn receive_row(
        &self,
        pal: DropPalette,
        s: f32,
        label: &str,
        value: &str,
        btn: Option<(&'static str, &str, DropCmd)>,
        bottom_border: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        div()
            .w_full()
            .py(px((6.0 * s).round()))
            .when(bottom_border, |d| d.border_b_1().border_color(rgb(pal.hairline)))
            .flex()
            .items_center()
            .justify_between()
            .gap(px((12.0 * s).round()))
            .child(div().text_xs().text_color(rgb(pal.muted)).child(label.to_string()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px((8.0 * s).round()))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(pal.text))
                            .child(value.to_string()),
                    )
                    .children(btn.map(|(id, blabel, cmd)| {
                        div()
                            .id(id)
                            .px(px((8.0 * s).round()))
                            .py(px((4.0 * s).round()))
                            .rounded(px((7.0 * s).round()))
                            .bg(rgb(pal.btn_bg))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .shadow_xs()
                            .text_color(rgb(pal.text))
                            .text_xs()
                            .hover(|h| h.bg(rgb(pal.surface)))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, win, cx| {
                                this.dispatch_cmd(cmd.clone(), win, cx);
                            }))
                            .child(blabel.to_string())
                    })),
            )
    }

    fn mode_option(
        &self,
        id: &'static str,
        mode: ReceiveMode,
        pal: DropPalette,
        s: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let active = self.settings.receive_mode == mode;
        let active_fg = match mode {
            ReceiveMode::QuickSave => pal.ok,
            ReceiveMode::AskFirst => pal.accent,
            ReceiveMode::Off => pal.muted,
        };
        div()
            .id(id)
            .px(px((11.0 * s).round()))
            .py(px((4.0 * s).round()))
            .rounded(px((6.0 * s).round()))
            .bg(rgb(if active { pal.seg_active } else { pal.seg_track }))
            .when(active, |d| {
                d.border_1()
                    .border_color(rgb(pal.hairline))
                    .shadow_xs()
                    .font_weight(FontWeight::SEMIBOLD)
            })
            .text_color(rgb(if active { active_fg } else { pal.muted }))
            .text_xs()
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.settings.receive_mode = mode;
                this.persist_settings();
                cx.notify();
            }))
            .child(self.catalog.tr(mode.label_key()).to_string())
    }

    fn render_history_tab(
        &mut self,
        pal: DropPalette,
        s: f32,
        height: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let pad = (16.0 * s).round();
        let list_h = (height - pad * 2.0).max(120.0);
        let row_h = (64.0 * s).round();
        let visible = ((list_h / (row_h + 8.0)).floor() as usize).max(1);
        self.history_scroll.update_bounds(self.history.len(), visible);
        let start = self.history_scroll.offset;
        let end = (start + visible + 1).min(self.history.len());

        let mut rows: Vec<gpui::AnyElement> = Vec::new();
        if self.history.is_empty() {
            rows.push(
                div()
                    .w_full()
                    .p(px((20.0 * s).round()))
                    .rounded(px((10.0 * s).round()))
                    .bg(rgb(pal.card_bg))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .flex_col()
                    .gap(px((6.0 * s).round()))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(pal.text))
                            .child(self.catalog.tr("No transfers yet").to_string()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child(
                                self.catalog
                                    .tr("Sent and received files or text snippets will appear here.")
                                    .to_string(),
                            ),
                    )
                    .into_any_element(),
            );
        } else {
            for (rel, item) in self.history[start..end].iter().enumerate() {
                let idx = start + rel;
                let hist_id = item.id.clone();
                let dir_label = match item.direction {
                    TransferDirection::Sent => self.catalog.tr("Sent"),
                    TransferDirection::Received => self.catalog.tr("Received"),
                };
                let (out_label, out_fg, out_bg) = match item.outcome {
                    TransferOutcome::Completed => (self.catalog.tr("Completed"), pal.ok, pal.ok_soft),
                    TransferOutcome::Declined => (self.catalog.tr("Declined"), pal.warn, pal.warn_soft),
                    TransferOutcome::Canceled => (self.catalog.tr("Canceled"), pal.muted, pal.surface),
                    TransferOutcome::Failed => (self.catalog.tr("Failed"), pal.danger, pal.danger_soft),
                };
                let text_copy = item.text_preview.clone();
                let open_path = item.saved_paths.first().cloned();
                let meta_line = format!(
                    "{}  ·  {}  ·  {}",
                    item.peer_alias,
                    format_bytes(item.total_bytes),
                    format_epoch_short(item.timestamp_epoch)
                );

                rows.push(
                    div()
                        .id(SharedString::from(format!("hist-row-{idx}")))
                        .w_full()
                        .h(px(row_h))
                        .flex_shrink_0()
                        .px(px((16.0 * s).round()))
                        .py(px((10.0 * s).round()))
                        .rounded(px((11.0 * s).round()))
                        .bg(rgb(pal.card_bg))
                        .border_1()
                        .border_color(rgb(pal.border))
                        .shadow(self.card_shadow())
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px((10.0 * s).round()))
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                this.open_context_menu(
                                    f32::from(ev.position.x),
                                    f32::from(ev.position.y),
                                    ContextMenuTarget::HistoryItem(hist_id.clone()),
                                );
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.0))
                                .flex()
                                .flex_col()
                                .gap(px((4.0 * s).round()))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px((6.0 * s).round()))
                                        .child(
                                            div()
                                                .px(px((6.0 * s).round()))
                                                .py(px((1.0 * s).round()))
                                                .rounded(px((4.0 * s).round()))
                                                .bg(rgb(pal.accent_soft))
                                                .text_color(rgb(pal.accent))
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .child(dir_label.to_string()),
                                        )
                                        .child(
                                            div()
                                                .px(px((6.0 * s).round()))
                                                .py(px((1.0 * s).round()))
                                                .rounded(px((4.0 * s).round()))
                                                .bg(rgb(out_bg))
                                                .text_color(rgb(out_fg))
                                                .text_xs()
                                                .child(out_label.to_string()),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(pal.text))
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .child(truncate_ellipsis(&item.summary, 48)),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(pal.muted))
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(meta_line),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px((6.0 * s).round()))
                                .children(text_copy.map(|txt| {
                                    div()
                                        .id(SharedString::from(format!("hist-copy-{idx}")))
                                        .px(px((9.0 * s).round()))
                                        .py(px((4.0 * s).round()))
                                        .rounded(px((5.0 * s).round()))
                                        .bg(rgb(pal.surface))
                                        .border_1()
                                        .border_color(rgb(pal.border))
                                        .text_color(rgb(pal.text))
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                sanitize_multiline_text(&txt),
                                            ));
                                            this.set_toast(
                                                this.catalog.tr("Copied to clipboard").to_string(),
                                                cx,
                                            );
                                            cx.notify();
                                        }))
                                        .child(self.catalog.tr("Copy Text").to_string())
                                }))
                                .children(open_path.map(|p| {
                                    div()
                                        .id(SharedString::from(format!("hist-open-{idx}")))
                                        .px(px((9.0 * s).round()))
                                        .py(px((4.0 * s).round()))
                                        .rounded(px((5.0 * s).round()))
                                        .bg(rgb(pal.surface))
                                        .border_1()
                                        .border_color(rgb(pal.border))
                                        .text_color(rgb(pal.text))
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |_, _, _, _| {
                                            if let Some(parent) = p.parent() {
                                                open_in_tracker(parent);
                                            }
                                        }))
                                        .child(self.catalog.tr("Reveal in Tracker").to_string())
                                })),
                        )
                        .into_any_element(),
                );
            }
        }

        let sb = (self.history_scroll.total_items > self.history_scroll.visible_items).then(|| {
            self.build_pane_scrollbar(DragTarget::History, &self.history_scroll, list_h, cx)
        });
        div()
            .id("history-pane")
            .w_full()
            .h(px(height))
            .p(px(pad))
            .bg(rgb(pal.bg))
            .flex()
            .overflow_hidden()
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                let d = scroll_delta_lines(&ev.delta);
                if d != 0 {
                    this.history_scroll.scroll_by(d);
                    cx.notify();
                }
            }))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .h_full()
                    .flex()
                    .flex_col()
                    .gap(px((8.0 * s).round()))
                    .overflow_hidden()
                    .children(rows),
            )
            .children(sb)
    }

    fn render_progress_banner(
        &self,
        pal: DropPalette,
        s: f32,
        bar_h: f32,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement + use<>> {
        let prog = self.active_progress.as_ref()?;
        let pct = ((prog.bytes_done as f64 / prog.bytes_total.max(1) as f64).clamp(0.0, 1.0) * 100.0)
            as f32;
        let verb = match prog.direction {
            TransferDirection::Sent => self.catalog.tr("Sending…"),
            TransferDirection::Received => self.catalog.tr("Receiving…"),
        };
        let detail = format!(
            "{verb} {}  ·  {} / {}  ·  {}",
            truncate_ellipsis(&prog.current_file, 28),
            format_bytes(prog.bytes_done),
            format_bytes(prog.bytes_total),
            format_speed(prog.bytes_per_sec)
        );
        let can_cancel = prog.direction == TransferDirection::Sent && self.sending;

        Some(
            div()
                .w_full()
                .h(px(bar_h))
                .px(px((14.0 * s).round()))
                .bg(rgb(pal.accent_soft))
                .border_t_1()
                .border_color(rgb(pal.border))
                .flex()
                .items_center()
                .justify_between()
                .gap(px((12.0 * s).round()))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .flex()
                        .flex_col()
                        .gap(px((4.0 * s).round()))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(pal.text))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(detail),
                        )
                        .child(
                            div()
                                .w_full()
                                .h(px((5.0 * s).round()))
                                .rounded_full()
                                .bg(rgb(pal.surface))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .h_full()
                                        .w(gpui::relative(pct / 100.0))
                                        .bg(rgb(pal.accent)),
                                ),
                        ),
                )
                .when(can_cancel, |d| {
                    d.child(
                        div()
                            .id("btn-cancel-transfer")
                            .px(px((10.0 * s).round()))
                            .py(px((4.0 * s).round()))
                            .rounded(px((5.0 * s).round()))
                            .bg(rgb(pal.danger))
                            .text_color(rgb(0xFFFFFF))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cancel_send.store(true, Ordering::SeqCst);
                                cx.notify();
                            }))
                            .child(self.catalog.tr("Cancel").to_string()),
                    )
                }),
        )
    }

    fn render_status_bar(&self, pal: DropPalette, s: f32, bar_h: f32) -> impl IntoElement + use<> {
        let server_text = if self.settings.receive_mode == ReceiveMode::Off {
            self.catalog.tr("Receiving paused").to_string()
        } else if !self.server_listening || self.tls_error.is_some() {
            self.catalog.tr("Receiving unavailable").to_string()
        } else {
            self.catalog.tr("Ready to receive").to_string()
        };
        let left_text = match &self.status_toast {
            Some((t, _)) => format!("{t}  ·  {server_text}"),
            None => server_text,
        };
        let dev_unit = if self.peers.len() == 1 {
            self.catalog.tr("device")
        } else {
            self.catalog.tr("devices")
        };
        let file_unit = if self.queue.len() == 1 {
            self.catalog.tr("file")
        } else {
            self.catalog.tr("files")
        };
        let right_text = format!(
            "{} {dev_unit}  ·  {} {file_unit}",
            self.peers.len(),
            self.queue.len()
        );

        div()
            .w_full()
            .h(px(bar_h))
            .bg(rgb(pal.status_bg))
            .border_t_1()
            .border_color(rgb(pal.border))
            .flex()
            .flex_col()
            .child(div().w_full().h(px(1.0)).bg(rgb(pal.status_hi)))
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .px(px((14.0 * s).round()))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px((12.0 * s).round()))
                    .text_xs()
                    .text_color(rgb(pal.muted))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(left_text),
                    )
                    .child(div().flex_shrink_0().child(right_text)),
            )
    }

    fn render_context_menu(
        &self,
        vp_w: f32,
        vp_h: f32,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement + use<>> {
        let cm = self.context_menu.as_ref()?;
        #[derive(Clone)]
        enum CtxAction {
            Cmd(DropCmd),
            ClearSnippet,
            RemoveQueue(String),
            SendPeer(PeerDevice),
            CopyStr(String),
            OpenPath(PathBuf),
        }

        let entries: Vec<(MenuItem, Option<CtxAction>)> = match &cm.target {
            ContextMenuTarget::Snippet => vec![
                (
                    MenuItem::action(self.catalog.tr("Cut"))
                        .with_shortcut("Alt+X")
                        .with_enabled(self.snippet.has_selection()),
                    Some(CtxAction::Cmd(DropCmd::Cut)),
                ),
                (
                    MenuItem::action(self.catalog.tr("Copy"))
                        .with_shortcut("Alt+C")
                        .with_enabled(!self.snippet.is_empty()),
                    Some(CtxAction::Cmd(DropCmd::Copy)),
                ),
                (
                    MenuItem::action(self.catalog.tr("Paste")).with_shortcut("Alt+V"),
                    Some(CtxAction::Cmd(DropCmd::Paste)),
                ),
                (
                    MenuItem::action(self.catalog.tr("Select All"))
                        .with_shortcut("Alt+A")
                        .with_enabled(!self.snippet.is_empty()),
                    Some(CtxAction::Cmd(DropCmd::SelectAll)),
                ),
                (MenuItem::Separator, None),
                (
                    MenuItem::action(self.catalog.tr("Clear"))
                        .with_enabled(!self.snippet.is_empty()),
                    Some(CtxAction::ClearSnippet),
                ),
            ],
            ContextMenuTarget::QueueItem(qid) => vec![
                (
                    MenuItem::action(self.catalog.tr("Remove from Queue"))
                        .with_enabled(self.queue.iter().any(|q| &q.id == qid)),
                    Some(CtxAction::RemoveQueue(qid.clone())),
                ),
                (
                    MenuItem::action(self.catalog.tr("Clear Queue"))
                        .with_enabled(!self.queue.is_empty()),
                    Some(CtxAction::Cmd(DropCmd::ClearQueue)),
                ),
            ],
            ContextMenuTarget::Peer(fp) => {
                let peer = self.peers.iter().find(|p| &p.fingerprint == fp).cloned()?;
                let can_send = (!self.queue.is_empty() || !self.snippet.text().trim().is_empty())
                    && !self.sending;
                vec![
                    (
                        MenuItem::action(self.catalog.tr("Send to Device")).with_enabled(can_send),
                        Some(CtxAction::SendPeer(peer.clone())),
                    ),
                    (MenuItem::Separator, None),
                    (
                        MenuItem::action(self.catalog.tr("Copy Address")),
                        Some(CtxAction::CopyStr(peer.address_display())),
                    ),
                    (
                        MenuItem::action(self.catalog.tr("Copy Fingerprint")),
                        Some(CtxAction::CopyStr(peer.fingerprint)),
                    ),
                ]
            }
            ContextMenuTarget::HistoryItem(hid) => {
                let item = self.history.iter().find(|h| &h.id == hid)?;
                let mut v = Vec::new();
                if let Some(ref txt) = item.text_preview {
                    v.push((
                        MenuItem::action(self.catalog.tr("Copy Text")),
                        Some(CtxAction::CopyStr(txt.clone())),
                    ));
                }
                if let Some(p) = item.saved_paths.first().and_then(|p| p.parent()) {
                    v.push((
                        MenuItem::action(self.catalog.tr("Reveal in Tracker")),
                        Some(CtxAction::OpenPath(p.to_path_buf())),
                    ));
                }
                if !v.is_empty() {
                    v.push((MenuItem::Separator, None));
                }
                v.push((
                    MenuItem::action(self.catalog.tr("Clear History")),
                    Some(CtxAction::Cmd(DropCmd::ClearHistory)),
                ));
                v
            }
        };

        let items: Vec<MenuItem> = entries.iter().map(|(it, _)| it.clone()).collect();
        let actions: Vec<Option<CtxAction>> = entries.into_iter().map(|(_, a)| a).collect();
        let m = self.theme.metrics();
        let menu_w = menu_dropdown_width(&self.theme, &items, 185.0);
        let item_h = (m.plain_font + 10.0).ceil();
        let est_h: f32 = items
            .iter()
            .map(|it| match it {
                MenuItem::Separator => 7.0,
                _ => item_h,
            })
            .sum::<f32>()
            + 10.0;
        let left = cm.x.clamp(8.0, (vp_w - menu_w - 8.0).max(8.0));
        let top = cm.y.clamp(8.0, (vp_h - est_h - 8.0).max(8.0));

        let ent_sel = cx.entity().clone();
        let popup = renku_popup_menu_items(&self.theme, &items, None, menu_w, move |idx, _ev, win, cx| {
            let act = actions.get(idx).and_then(|a| a.clone());
            ent_sel.update(cx, |this, cx| {
                this.context_menu = None;
                match act {
                    Some(CtxAction::Cmd(c)) => this.dispatch_cmd(c, win, cx),
                    Some(CtxAction::ClearSnippet) => {
                        this.snippet.clear();
                        cx.notify();
                    }
                    Some(CtxAction::RemoveQueue(qid)) => {
                        this.queue.retain(|q| q.id != qid);
                        cx.notify();
                    }
                    Some(CtxAction::SendPeer(p)) => {
                        this.start_send_to_peer(p, None, cx);
                    }
                    Some(CtxAction::CopyStr(s)) => {
                        cx.write_to_clipboard(ClipboardItem::new_string(sanitize_multiline_text(&s)));
                        this.set_toast(this.catalog.tr("Copied to clipboard").to_string(), cx);
                        cx.notify();
                    }
                    Some(CtxAction::OpenPath(p)) => {
                        open_in_tracker(&p);
                        cx.notify();
                    }
                    None => cx.notify(),
                }
            });
        });

        Some(
            div()
                .id("drop-context-menu-backdrop")
                .absolute()
                .inset_0()
                .occlude()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        this.context_menu = None;
                        cx.notify();
                    }),
                )
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        this.context_menu = None;
                        cx.notify();
                    }),
                )
                .on_mouse_down(
                    MouseButton::Middle,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        this.context_menu = None;
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(left))
                        .top(px(top))
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                        .on_mouse_down(MouseButton::Middle, |_, _, cx| cx.stop_propagation())
                        .child(popup),
                ),
        )
    }

    fn render_active_dialog(
        &self,
        pal: DropPalette,
        s: f32,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement + use<>> {
        let dlg = self.dialog.as_ref()?;
        let ent = cx.entity().clone();
        match dlg {
            ActiveDialog::IncomingOffer { offer, .. } => {
                let short_fp: String = offer.sender_fingerprint.chars().take(8).collect();
                let subtitle = self.catalog.format_incoming_offer_subtitle(
                    &offer.sender_alias,
                    &offer.sender_ip,
                    offer.text_preview.is_some(),
                    offer.files.len(),
                    offer.total_bytes,
                );
                let mut rows: Vec<gpui::AnyElement> = Vec::new();
                if let Some(ref txt) = offer.text_preview {
                    rows.push(
                        div()
                            .w_full()
                            .p(px((8.0 * s).round()))
                            .rounded(px((6.0 * s).round()))
                            .bg(rgb(pal.input_bg))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .text_xs()
                            .text_color(rgb(pal.text))
                            .child(truncate_ellipsis(&sanitize_display_text(txt), 160))
                            .into_any_element(),
                    );
                } else {
                    for f in offer.files.iter().take(5) {
                        rows.push(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .justify_between()
                                .text_xs()
                                .child(
                                    div()
                                        .text_color(rgb(pal.text))
                                        .child(truncate_ellipsis(
                                            &sanitize_received_filename(&f.file_name),
                                            36,
                                        )),
                                )
                                .child(div().text_color(rgb(pal.muted)).child(format_bytes(f.size)))
                                .into_any_element(),
                        );
                    }
                    if offer.files.len() > 5 {
                        rows.push(
                            div()
                                .text_xs()
                                .text_color(rgb(pal.muted))
                                .child(format!("+{} …", offer.files.len() - 5))
                                .into_any_element(),
                        );
                    }
                }
                if !short_fp.is_empty() {
                    rows.push(
                        div()
                            .pt(px((4.0 * s).round()))
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child(format!("{} {}", self.catalog.tr("Fingerprint"), short_fp))
                            .into_any_element(),
                    );
                }

                let body = div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px((4.0 * s).round()))
                    .children(rows);
                let spec = DialogSpec::new(self.catalog.tr("Incoming Transfer"))
                    .subtitle(subtitle)
                    .action(DialogAction::standard(self.catalog.tr("Decline")))
                    .action(DialogAction::primary(self.catalog.tr("Accept")));
                Some(renku_dialog_modal_animated(
                    "drop-offer-modal",
                    &self.theme,
                    &spec,
                    body,
                    move |idx, _ev, _win, cx| {
                        ent.update(cx, |this, cx| {
                            if let Some(ActiveDialog::IncomingOffer { offer: o, .. }) =
                                this.dialog.take()
                            {
                                this.offer_timeout_task = None;
                                let dec = if idx == 1 {
                                    OfferDecision::Accept
                                } else {
                                    OfferDecision::Decline
                                };
                                let _ = o.reply_tx.send(dec);
                            }
                            cx.notify();
                        });
                    },
                ))
            }
            ActiveDialog::EnterPin { pin, error, .. } => {
                let parts = pin.display_parts(self.catalog.tr("PIN…"), true);
                let body = self.text_input_modal_body(
                    pal,
                    s,
                    parts,
                    pin.selected_all,
                    error.as_deref(),
                );
                let spec = DialogSpec::new(self.catalog.tr("Enter Recipient PIN"))
                    .subtitle(self.catalog.tr("This device requires a PIN to accept transfers."))
                    .action(DialogAction::standard(self.catalog.tr("Cancel")))
                    .action(DialogAction::primary(self.catalog.tr("Send")));
                Some(renku_dialog_modal_animated(
                    "drop-pin-modal",
                    &self.theme,
                    &spec,
                    body,
                    move |idx, _ev, _win, cx| {
                        ent.update(cx, |this, cx| {
                            if idx == 1 {
                                this.confirm_active_dialog(cx);
                            } else {
                                this.dialog = None;
                            }
                            cx.notify();
                        });
                    },
                ))
            }
            ActiveDialog::ConnectIp { input, error } => {
                let parts = input.display_parts(self.catalog.tr("IP address…"), false);
                let body = self.text_input_modal_body(
                    pal,
                    s,
                    parts,
                    input.selected_all,
                    error.as_deref(),
                );
                let spec = DialogSpec::new(self.catalog.tr("Connect by IP"))
                    .subtitle(self.catalog.tr("Enter a LocalSend or Drop IP address (e.g. 192.168.1.25 or 192.168.1.25:53317)."))
                    .action(DialogAction::standard(self.catalog.tr("Cancel")))
                    .action(DialogAction::primary(self.catalog.tr("Connect")));
                Some(renku_dialog_modal_animated(
                    "drop-ip-modal",
                    &self.theme,
                    &spec,
                    body,
                    move |idx, _ev, _win, cx| {
                        ent.update(cx, |this, cx| {
                            if idx == 1 {
                                this.confirm_active_dialog(cx);
                            } else {
                                this.dialog = None;
                            }
                            cx.notify();
                        });
                    },
                ))
            }
            ActiveDialog::RenameDevice { input, error } => {
                let parts = input.display_parts(self.catalog.tr("Device name…"), false);
                let body = self.text_input_modal_body(
                    pal,
                    s,
                    parts,
                    input.selected_all,
                    error.as_deref(),
                );
                let spec = DialogSpec::new(self.catalog.tr("Rename Device"))
                    .subtitle(self.catalog.tr("Choose how this RenkuOS device appears to nearby devices."))
                    .action(DialogAction::standard(self.catalog.tr("Cancel")))
                    .action(DialogAction::primary(self.catalog.tr("Save")));
                Some(renku_dialog_modal_animated(
                    "drop-rename-modal",
                    &self.theme,
                    &spec,
                    body,
                    move |idx, _ev, _win, cx| {
                        ent.update(cx, |this, cx| {
                            if idx == 1 {
                                this.confirm_active_dialog(cx);
                            } else {
                                this.dialog = None;
                            }
                            cx.notify();
                        });
                    },
                ))
            }
            ActiveDialog::ConfigurePin { input } => {
                let parts = input.display_parts(self.catalog.tr("PIN…"), true);
                let body =
                    self.text_input_modal_body(pal, s, parts, input.selected_all, None);
                let spec = DialogSpec::new(self.catalog.tr("Set Receive PIN"))
                    .subtitle(self.catalog.tr("Require a PIN before accepting incoming transfers. Leave empty to disable."))
                    .action(DialogAction::standard(self.catalog.tr("Cancel")))
                    .action(DialogAction::primary(self.catalog.tr("Save")));
                Some(renku_dialog_modal_animated(
                    "drop-cfg-pin-modal",
                    &self.theme,
                    &spec,
                    body,
                    move |idx, _ev, _win, cx| {
                        ent.update(cx, |this, cx| {
                            if idx == 1 {
                                this.confirm_active_dialog(cx);
                            } else {
                                this.dialog = None;
                            }
                            cx.notify();
                        });
                    },
                ))
            }
        }
    }

    fn text_input_modal_body(
        &self,
        pal: DropPalette,
        s: f32,
        parts: ModalInputDisplay,
        selected_all: bool,
        error: Option<&str>,
    ) -> gpui::Div {
        let show_caret = !selected_all && self.caret_blink.is_visible();
        let caret_h = (15.0 * s).round().max(12.0);
        let caret_anchor = move || {
            div()
                .relative()
                .w(px(0.0))
                .h(px(caret_h))
                .flex_shrink_0()
                .when(show_caret, |d| {
                    d.child(
                        div()
                            .absolute()
                            .left(px(0.0))
                            .top(px(0.0))
                            .w(px(1.5))
                            .h(px(caret_h))
                            .bg(rgb(pal.accent)),
                    )
                })
        };

        let content = if parts.is_empty {
            div()
                .flex()
                .items_center()
                .text_color(rgb(pal.muted))
                .child(caret_anchor())
                .child(parts.placeholder)
        } else if selected_all {
            let full = format!("{}{}", parts.before_caret, parts.after_caret);
            div()
                .px(px(2.0))
                .rounded(px(2.0))
                .bg(rgb(pal.accent_soft))
                .text_color(rgb(pal.text))
                .child(full)
        } else {
            div()
                .flex()
                .items_center()
                .text_color(rgb(pal.text))
                .when(!parts.before_caret.is_empty(), |d| d.child(parts.before_caret))
                .child(caret_anchor())
                .when(!parts.after_caret.is_empty(), |d| d.child(parts.after_caret))
        };

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px((6.0 * s).round()))
            .child(
                div()
                    .w_full()
                    .h(px((32.0 * s).round()))
                    .px(px((10.0 * s).round()))
                    .rounded(px((6.0 * s).round()))
                    .bg(rgb(pal.input_bg))
                    .border_1()
                    .border_color(rgb(if error.is_some() {
                        pal.danger
                    } else {
                        pal.accent
                    }))
                    .flex()
                    .items_center()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_sm()
                    .child(content),
            )
            .children(error.map(|e| {
                div()
                    .text_xs()
                    .text_color(rgb(pal.danger))
                    .child(sanitize_display_text(e))
            }))
    }
}

fn truncate_ellipsis(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars || max_chars < 4 {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn format_folder_display(p: &Path) -> String {
    let raw = sanitize_display_text(&p.display().to_string());
    if let Some(rest) = raw.strip_prefix("/boot/home/") {
        return format!("~/{rest}");
    }
    if let Ok(home) = std::env::var("HOME")
        && let Some(rest) = raw.strip_prefix(&format!("{home}/"))
    {
        return format!("~/{rest}");
    }
    raw
}

fn scroll_delta_lines(delta: &ScrollDelta) -> isize {
    match delta {
        ScrollDelta::Lines(pt) => {
            let y = -pt.y;
            if !y.is_finite() {
                return 0;
            }
            let c = y.clamp(-50.0, 50.0);
            if c > 0.0 {
                (c.ceil() as isize).max(1)
            } else if c < 0.0 {
                (c.floor() as isize).min(-1)
            } else {
                0
            }
        }
        ScrollDelta::Pixels(pt) => {
            let y = -f32::from(pt.y);
            if !y.is_finite() {
                return 0;
            }
            if y > 2.0 {
                1
            } else if y < -2.0 {
                -1
            } else {
                0
            }
        }
    }
}

fn open_in_tracker(dir: &Path) {
    if !dir.is_absolute() || dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let bin = Path::new("/boot/system/bin/open");
    if is_regular_file_nofollow(bin) {
        let _ = std::process::Command::new(bin)
            .arg(dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

fn safe_panel_title(title: &str) -> String {
    let clean = sanitize_display_text(title);
    let t = clean.trim();
    if t.is_empty() || t.starts_with('-') {
        "Drop".to_string()
    } else {
        t.chars().take(64).collect()
    }
}

fn is_valid_panel_output(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

const MAX_FILEPANEL_OUTPUT_BYTES: usize = 64 * 1024;

fn parse_filepanel_stdout(raw: &[u8]) -> Vec<PathBuf> {
    let capped = &raw[..raw.len().min(MAX_FILEPANEL_OUTPUT_BYTES)];
    let text = String::from_utf8_lossy(capped);
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_end_matches('\r').trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            continue;
        }
        let path = PathBuf::from(trimmed);
        if is_valid_panel_output(&path) {
            out.push(path);
            if out.len() >= MAX_OFFER_FILES {
                break;
            }
        }
    }
    out
}

fn run_filepanel(title: &str, default_dir: &Path, folders_only: bool) -> Vec<PathBuf> {
    use std::io::Read;

    let bin = Path::new("/boot/system/bin/filepanel");
    if !is_regular_file_nofollow(bin) {
        return Vec::new();
    }
    let safe_dir = if default_dir.is_absolute()
        && !default_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        && std::fs::symlink_metadata(default_dir).is_ok_and(|m| m.file_type().is_dir())
    {
        default_dir.to_path_buf()
    } else {
        default_download_dir()
    };
    let mut cmd = std::process::Command::new(bin);
    cmd.arg("-l")
        .arg("-k")
        .arg(if folders_only { "d" } else { "f" })
        .arg("-t")
        .arg(safe_panel_title(title))
        .arg("-d")
        .arg(&safe_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout
            .take((MAX_FILEPANEL_OUTPUT_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf);
    }
    let Ok(status) = child.wait() else {
        return Vec::new();
    };
    // Haiku's /boot/system/bin/filepanel often exits with code 1 even on Open because
    // BFilePanel posts B_CANCEL while hiding right after RefsReceived writes paths to stdout.
    if !status.success() && status.code() != Some(1) {
        return Vec::new();
    }
    parse_filepanel_stdout(&buf)
}

fn clear_completed_payload(
    queue: &mut Vec<OutgoingFileItem>,
    queue_scroll_offset: &mut usize,
    snippet: &mut SnippetBuffer,
    snippet_scroll_row: &mut usize,
    kind: &PendingSendKind,
) {
    match kind {
        PendingSendKind::Files(sent_items) => {
            let sent_ids: std::collections::HashSet<&str> =
                sent_items.iter().map(|it| it.id.as_str()).collect();
            queue.retain(|it| !sent_ids.contains(it.id.as_str()));
            if queue.is_empty() {
                *queue_scroll_offset = 0;
            } else {
                *queue_scroll_offset = (*queue_scroll_offset).min(queue.len() - 1);
            }
        }
        PendingSendKind::Text(sent_text) => {
            if snippet.text() == *sent_text {
                snippet.clear();
                *snippet_scroll_row = 0;
            }
        }
    }
}

fn upsert_peer_into(peers: &mut Vec<PeerDevice>, own_fingerprint: &str, peer: PeerDevice) {
    if peer.fingerprint.is_empty()
        || peer.port == 0
        || peer.fingerprint.eq_ignore_ascii_case(own_fingerprint)
    {
        return;
    }
    // Reject any plaintext HTTP peer when a live HTTPS peer already exists at the same (ip, port),
    // regardless of fingerprint, to prevent LAN downgrade/spoofing attacks.
    if !peer.is_https()
        && peers
            .iter()
            .any(|p| p.ip == peer.ip && p.port == peer.port && p.is_https())
    {
        return;
    }
    if let Some(existing) = peers.iter_mut().find(|p| {
        p.ip == peer.ip
            && p.port == peer.port
            && p.fingerprint.eq_ignore_ascii_case(&peer.fingerprint)
    }) {
        let keep_https = existing.is_https() && !peer.is_https();
        *existing = peer;
        if keep_https {
            existing.protocol = "https".to_string();
        }
    } else if peers.len() < MAX_PEERS {
        peers.push(peer);
    }
    peers.sort_by(|a, b| a.alias.cmp(&b.alias));
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::point;

    #[test]
    fn helpers_sanitize_scroll_and_paths() {
        assert_eq!(
            scroll_delta_lines(&ScrollDelta::Lines(point(0.0, f32::NAN))),
            0
        );
        assert_eq!(safe_panel_title("-evil"), "Drop");
        assert!(is_valid_panel_output(Path::new("/boot/home/Downloads/a.txt")));
        assert!(!is_valid_panel_output(Path::new("/boot/home/../etc/passwd")));
        assert_eq!(format_folder_display(Path::new("/boot/home/Downloads")), "~/Downloads");
        assert_eq!(truncate_ellipsis("abcdefghij", 6), "abcde…");
        assert_eq!(
            parse_filepanel_stdout(
                b"/boot/home/Downloads/a.png\n/boot/home/../etc/passwd\n\r\n/boot/home/folder\n"
            ),
            vec![
                PathBuf::from("/boot/home/Downloads/a.png"),
                PathBuf::from("/boot/home/folder"),
            ]
        );
    }

    #[test]
    fn upsert_peer_rejects_self_and_blocks_http_downgrade_on_same_endpoint() {
        let own_fp = "A".repeat(64);
        let mut peers = Vec::new();
        let make_peer = |alias: &str, fp: &str, proto: &str| PeerDevice {
            alias: alias.into(),
            version: "2.1".into(),
            device_model: "Phone".into(),
            device_type: "mobile".into(),
            fingerprint: fp.into(),
            ip: "192.168.86.42".into(),
            port: 53317,
            protocol: proto.into(),
            last_seen_epoch: 100,
        };

        // Self fingerprint is never inserted
        upsert_peer_into(&mut peers, &own_fp, make_peer("RenkuOS", &own_fp, "https"));
        assert!(peers.is_empty());

        // Legitimate HTTPS peer is inserted
        let peer_fp = "B".repeat(64);
        upsert_peer_into(&mut peers, &own_fp, make_peer("iPhone", &peer_fp, "https"));
        assert_eq!(peers.len(), 1);
        assert!(peers[0].is_https());

        // Plaintext HTTP spoof at same (ip, port) with DIFFERENT fingerprint is rejected
        let spoof_fp = "C".repeat(64);
        upsert_peer_into(&mut peers, &own_fp, make_peer("iPhone", &spoof_fp, "http"));
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].fingerprint, peer_fp);
        assert!(peers[0].is_https());

        // Plaintext HTTP downgrade with SAME fingerprint is also rejected
        upsert_peer_into(&mut peers, &own_fp, make_peer("iPhone", &peer_fp, "http"));
        assert_eq!(peers.len(), 1);
        assert!(peers[0].is_https());
    }

    #[test]
    fn clear_completed_payload_removes_only_sent_files_or_matching_snippet() {
        let make_item = |id: &str, name: &str| OutgoingFileItem {
            id: id.into(),
            path: PathBuf::from(format!("/boot/home/Downloads/{name}")),
            display_name: name.into(),
            size: 42,
            mime_type: "text/plain".into(),
        };
        let sent_a = make_item("id_a", "a.txt");
        let added_later = make_item("id_b", "b.txt");
        let mut queue = vec![sent_a.clone(), added_later.clone()];
        let mut q_scroll = 1usize;
        let mut snippet = SnippetBuffer::new("keep me");
        let mut s_scroll = 0usize;

        // File send completion removes sent_a, keeps added_later, preserves snippet
        clear_completed_payload(
            &mut queue,
            &mut q_scroll,
            &mut snippet,
            &mut s_scroll,
            &PendingSendKind::Files(vec![sent_a]),
        );
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].id, "id_b");
        assert_eq!(q_scroll, 0);
        assert_eq!(snippet.text(), "keep me");

        // Text send completion clears matching snippet and monotonically bumps rev
        let rev_before = snippet.rev;
        clear_completed_payload(
            &mut queue,
            &mut q_scroll,
            &mut snippet,
            &mut s_scroll,
            &PendingSendKind::Text("keep me".into()),
        );
        assert!(snippet.text().is_empty());
        assert!(snippet.rev > rev_before);

        // Text send completion does NOT wipe newly typed text
        snippet = SnippetBuffer::new("newly typed");
        clear_completed_payload(
            &mut queue,
            &mut q_scroll,
            &mut snippet,
            &mut s_scroll,
            &PendingSendKind::Text("old sent text".into()),
        );
        assert_eq!(snippet.text(), "newly typed");
    }

    #[test]
    fn modal_text_input_display_parts_never_appends_pipe_to_placeholder() {
        let empty_pin = ModalTextInput::new("", 16);
        let parts = empty_pin.display_parts("PIN…", true);
        assert!(parts.is_empty);
        assert_eq!(parts.placeholder, "PIN…");
        assert!(parts.before_caret.is_empty());
        assert!(parts.after_caret.is_empty());
        assert!(!parts.placeholder.contains('|'));

        let mut pin = ModalTextInput::new("1234", 16);
        pin.move_left();
        let masked = pin.display_parts("PIN…", true);
        assert!(!masked.is_empty);
        assert_eq!(masked.before_caret, "•••");
        assert_eq!(masked.after_caret, "•");
        assert!(!masked.before_caret.contains('|') && !masked.after_caret.contains('|'));

        let mut ip = ModalTextInput::new("192.168.1.5", 64);
        ip.move_home();
        ip.move_right();
        let plain = ip.display_parts("IP address…", false);
        assert!(!plain.is_empty);
        assert_eq!(plain.before_caret, "1");
        assert_eq!(plain.after_caret, "92.168.1.5");
    }

    mod headless_ui_tests {
        use super::*;
        use gpui::{
            AppContext, Application, Bounds, Keystroke, Modifiers, PlatformInput, Point,
            WindowBounds, WindowOptions, size,
        };
        use gpui_renku::RenkuPlatform;
        use renku_drop_core::model::{FileDto, random_hex};
        use std::io::{Read, Write};
        use std::net::TcpListener;

        fn mouse_down_clicks(button: MouseButton, x: f32, y: f32, click_count: usize) -> PlatformInput {
            PlatformInput::MouseDown(MouseDownEvent {
                button,
                position: Point::new(px(x), px(y)),
                modifiers: Modifiers::default(),
                click_count,
                first_mouse: false,
            })
        }

        fn mouse_down(button: MouseButton, x: f32, y: f32) -> PlatformInput {
            mouse_down_clicks(button, x, y, 1)
        }

        fn mouse_up(button: MouseButton, x: f32, y: f32) -> PlatformInput {
            PlatformInput::MouseUp(MouseUpEvent {
                button,
                position: Point::new(px(x), px(y)),
                modifiers: Modifiers::default(),
                click_count: 1,
            })
        }

        fn key_event(key: &str, key_char: Option<&str>, mods: Modifiers) -> PlatformInput {
            PlatformInput::KeyDown(KeyDownEvent {
                keystroke: Keystroke {
                    modifiers: mods,
                    key: key.to_string(),
                    key_char: key_char.map(String::from),
                },
                is_held: false,
                prefer_character_input: false,
            })
        }

        fn key_down(key: &str) -> PlatformInput {
            key_event(key, None, Modifiers::default())
        }

        fn shift_key(key: &str) -> PlatformInput {
            key_event(
                key,
                None,
                Modifiers {
                    shift: true,
                    ..Modifiers::default()
                },
            )
        }

        fn alt_key(key: &str) -> PlatformInput {
            key_event(
                key,
                None,
                Modifiers {
                    alt: true,
                    ..Modifiers::default()
                },
            )
        }

        fn ctrl_key(key: &str) -> PlatformInput {
            key_event(
                key,
                None,
                Modifiers {
                    control: true,
                    ..Modifiers::default()
                },
            )
        }

        fn type_char(ch: char) -> PlatformInput {
            let s = ch.to_string();
            key_event(&s, Some(&s), Modifiers::default())
        }

        fn make_temp_dir(tag: &str) -> PathBuf {
            let dir = std::env::temp_dir().join(format!(
                "renku_drop_ui_{tag}_{}_{}",
                std::process::id(),
                random_hex(6).unwrap()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }

        fn make_test_peer(alias: &str, ip: &str, port: u16, fp: &str, proto: &str) -> PeerDevice {
            PeerDevice {
                alias: alias.into(),
                version: LOCALSEND_PROTOCOL_VERSION.into(),
                device_model: "Desktop".into(),
                device_type: "desktop".into(),
                fingerprint: fp.into(),
                ip: ip.into(),
                port,
                protocol: proto.into(),
                last_seen_epoch: now_epoch_secs(),
            }
        }

        fn click_left(cx: &mut gpui::AsyncApp, win: gpui::AnyWindowHandle, x: f32, y: f32) {
            let _ = cx.update_window(win, |_, window, cx| {
                window.dispatch_event(mouse_down(MouseButton::Left, x, y), cx);
            });
            let _ = cx.update_window(win, |_, window, cx| {
                window.dispatch_event(mouse_up(MouseButton::Left, x, y), cx);
            });
        }

        fn dispatch_ev(cx: &mut gpui::AsyncApp, win: gpui::AnyWindowHandle, ev: PlatformInput) {
            let _ = cx.update_window(win, |_, window, cx| {
                window.dispatch_event(ev, cx);
            });
        }

        fn draw_win(cx: &mut gpui::AsyncApp, win: gpui::AnyWindowHandle) {
            let _ = cx.update_window(win, |_, window, cx| {
                let _ = window.draw(cx);
            });
        }

        fn type_str(cx: &mut gpui::AsyncApp, win: gpui::AnyWindowHandle, text: &str) {
            for ch in text.chars() {
                dispatch_ev(cx, win, type_char(ch));
            }
        }

        #[test]
        fn headless_tab_navigation_pill_device_name_and_outside_blur() {
            let tmp = make_temp_dir("tabs_blur");
            let dl = tmp.join("dl");
            std::fs::create_dir_all(&dl).unwrap();
            DropSettings {
                alias: "HostA".into(),
                receive_mode: ReceiveMode::AskFirst,
                pin: None,
                download_dir: dl.clone(),
                port: 53317,
            }
            .save_to_dir(&tmp)
            .unwrap();

            let platform = RenkuPlatform::new_headless_software(200);
            let passed = std::rc::Rc::new(std::cell::Cell::new(false));
            let passed_app = passed.clone();
            let cfg_dir = tmp.clone();

            Application::with_platform(platform).run(move |cx| {
                let bounds = Bounds::centered(None, size(px(960.0), px(620.0)), cx);
                let launch = DropLaunchConfig {
                    settings_dir: cfg_dir,
                    download_dir_override: Some(dl),
                    port_override: Some(0),
                    use_https: true,
                    allow_bg_handoff: false,
                    initial_tab: DropTab::Send,
                    initial_files: Vec::new(),
                };
                let open_task = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        titlebar: None,
                        ..Default::default()
                    },
                    move |window, cx| {
                        let theme = HaikuTheme::light();
                        let catalog = Catalog::load(Some("en"));
                        cx.new(|cx| DropView::new(theme, catalog, launch, window, cx))
                    },
                );
                let passed_win = passed_app.clone();
                cx.spawn(async move |cx| {
                    let handle = open_task.await.unwrap();
                    let win: gpui::AnyWindowHandle = handle.into();
                    let menu_h = handle
                        .update(cx, |v, _, _| renku_menu_bar_height(&v.theme))
                        .unwrap();
                    let top_y = menu_h + 25.0;

                    // Add a dummy peer so we can click a peer card to verify blur too
                    let _ = handle.update(cx, |v, _, _| {
                        v.peers.push(make_test_peer(
                            "PeerOne",
                            "127.0.0.1",
                            54000,
                            &"b".repeat(64),
                            "https",
                        ));
                    });
                    draw_win(cx, win);

                    // 1. Click tab-receive, tab-history, tab-send
                    click_left(cx, win, 108.0, top_y);
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::Receive);
                    draw_win(cx, win);

                    click_left(cx, win, 178.0, top_y);
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::History);
                    draw_win(cx, win);

                    click_left(cx, win, 42.0, top_y);
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::Send);
                    draw_win(cx, win);

                    // 2. Keyboard Alt+2 / Alt+3 / Alt+1
                    dispatch_ev(cx, win, alt_key("2"));
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::Receive);
                    dispatch_ev(cx, win, alt_key("3"));
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::History);
                    dispatch_ev(cx, win, alt_key("1"));
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::Send);
                    draw_win(cx, win);

                    // 3. Focus snippet editor, then click pill-device-name -> Receive tab & snippet_focused == false (Bug 1a)
                    let (sx, sy) = handle
                        .update(cx, |v, _, _| (v.snippet_text_origin_x + 15.0, v.snippet_body_origin_y + 10.0))
                        .unwrap();
                    click_left(cx, win, sx, sy);
                    assert!(handle.update(cx, |v, _, _| v.snippet_focused).unwrap());
                    draw_win(cx, win);

                    click_left(cx, win, 890.0, top_y);
                    let (tab_after, focused_after) = handle
                        .update(cx, |v, _, _| (v.tab, v.snippet_focused))
                        .unwrap();
                    assert_eq!(tab_after, DropTab::Receive, "pill-device-name must switch to Receive");
                    assert!(!focused_after, "pill-device-name click must clear snippet_focused");

                    // 4. Switch via View menu -> Receive, History, Send
                    draw_win(cx, win);
                    // Open View menu (3rd menu item on menu bar)
                    click_left(cx, win, 90.0, menu_h * 0.5);
                    draw_win(cx, win);
                    assert_eq!(handle.update(cx, |v, _, _| v.menu_bar.open_menu).unwrap(), Some(2));
                    // Item 2: History
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, 105.0, menu_h + 60.0));
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::History);
                    draw_win(cx, win);

                    click_left(cx, win, 90.0, menu_h * 0.5);
                    draw_win(cx, win);
                    // Item 1: Receive
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, 105.0, menu_h + 38.0));
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::Receive);
                    draw_win(cx, win);

                    click_left(cx, win, 90.0, menu_h * 0.5);
                    draw_win(cx, win);
                    // Item 0: Send
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, 105.0, menu_h + 16.0));
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::Send);
                    draw_win(cx, win);

                    // 5. Clicking outside snippet-editor-box blurs snippet_focused (Bug 1b)
                    // 5a. Queue pane click
                    click_left(cx, win, sx, sy);
                    assert!(handle.update(cx, |v, _, _| v.snippet_focused).unwrap());
                    click_left(cx, win, 180.0, menu_h + 180.0);
                    assert!(
                        !handle.update(cx, |v, _, _| v.snippet_focused).unwrap(),
                        "clicking queue pane must clear snippet_focused"
                    );

                    // 5b. Peer card click
                    click_left(cx, win, sx, sy);
                    assert!(handle.update(cx, |v, _, _| v.snippet_focused).unwrap());
                    click_left(cx, win, 560.0, menu_h + 150.0);
                    assert!(
                        !handle.update(cx, |v, _, _| v.snippet_focused).unwrap(),
                        "clicking peer card must clear snippet_focused"
                    );

                    // 5c. Empty Send tab background click
                    click_left(cx, win, sx, sy);
                    assert!(handle.update(cx, |v, _, _| v.snippet_focused).unwrap());
                    click_left(cx, win, 700.0, menu_h + 400.0);
                    assert!(
                        !handle.update(cx, |v, _, _| v.snippet_focused).unwrap(),
                        "clicking empty Send tab background must clear snippet_focused"
                    );

                    passed_win.set(true);
                    cx.update(|cx| cx.quit());
                })
                .detach();
            });

            assert!(passed.get(), "headless tab navigation & blur test must finish");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn headless_modals_bugs_connect_ip_plain_http_early_cancel_and_text_shortcuts() {
            let tmp = make_temp_dir("modals_bugs");
            let dl = tmp.join("dl");
            let peer_dl = tmp.join("peer_dl");
            std::fs::create_dir_all(&dl).unwrap();
            std::fs::create_dir_all(&peer_dl).unwrap();

            // Start an in-process plain-HTTP peer server to verify Bug 3 (--plain-http in connect_by_ip)
            let peer_id = TlsIdentity::generate_ephemeral().unwrap();
            let (peer_ev_tx, _peer_ev_rx) = mpsc::sync_channel(32);
            let mut peer_srv = start_drop_server(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                peer_id,
                DropSettings {
                    alias: "PlainPeer".into(),
                    receive_mode: ReceiveMode::QuickSave,
                    pin: None,
                    download_dir: peer_dl,
                    port: 53317,
                },
                false,
                peer_ev_tx,
            )
            .unwrap();
            let peer_port = peer_srv.local_addr.port();

            let platform = RenkuPlatform::new_headless_software(400);
            let passed = std::rc::Rc::new(std::cell::Cell::new(false));
            let passed_app = passed.clone();
            let cfg_dir = tmp.clone();

            Application::with_platform(platform).run(move |cx| {
                let bounds = Bounds::centered(None, size(px(960.0), px(620.0)), cx);
                let launch = DropLaunchConfig {
                    settings_dir: cfg_dir,
                    download_dir_override: Some(dl),
                    port_override: Some(0),
                    use_https: false,
                    allow_bg_handoff: false,
                    initial_tab: DropTab::Send,
                    initial_files: Vec::new(),
                };
                let open_task = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        titlebar: None,
                        ..Default::default()
                    },
                    move |window, cx| {
                        let theme = HaikuTheme::light();
                        let catalog = Catalog::load(Some("en"));
                        cx.new(|cx| DropView::new(theme, catalog, launch, window, cx))
                    },
                );
                let passed_win = passed_app.clone();
                cx.spawn(async move |cx| {
                    let handle = open_task.await.unwrap();
                    let win: gpui::AnyWindowHandle = handle.into();
                    draw_win(cx, win);

                    // --- Bug 5: Modal shortcuts (Alt/Ctrl+A, C, X) & Left/Right/Home/End cursor navigation ---
                    let _ = handle.update(cx, |v, win, cx| {
                        v.dispatch_cmd(DropCmd::RenameDevice, win, cx);
                    });
                    draw_win(cx, win);
                    // Select All + type replaces existing device name
                    dispatch_ev(cx, win, ctrl_key("a"));
                    type_str(cx, win, "Renku");
                    // Home -> insert "My" -> "MyRenku"
                    dispatch_ev(cx, win, key_down("home"));
                    type_str(cx, win, "My");
                    // Right x 2 -> insert "-" -> "MyRe-nku"? No: cursor is at 2 ("My|Renku"), Right x 2 -> "MyRe|nku"
                    dispatch_ev(cx, win, key_down("right"));
                    dispatch_ev(cx, win, key_down("right"));
                    dispatch_ev(cx, win, key_down("left"));
                    // Cursor at 3 ("MyR|enku"), End -> "MyRenku|"
                    dispatch_ev(cx, win, key_down("end"));
                    type_str(cx, win, "1");
                    // Copy ("MyRenku1"), Cut (clears & puts on clipboard), Paste back
                    dispatch_ev(cx, win, ctrl_key("c"));
                    dispatch_ev(cx, win, ctrl_key("x"));
                    dispatch_ev(cx, win, ctrl_key("v"));
                    dispatch_ev(cx, win, key_down("enter"));
                    let saved_alias = handle.update(cx, |v, _, _| v.settings.alias.clone()).unwrap();
                    assert_eq!(
                        saved_alias, "MyRenku1",
                        "RenameDevice modal must support Ctrl+A/C/X/V and Home/End/Left/Right cursor editing"
                    );

                    // --- Bug 3: Connect by IP honors --plain-http (self.use_https == false) ---
                    let _ = handle.update(cx, |v, win, cx| {
                        v.dispatch_cmd(DropCmd::ConnectByIp, win, cx);
                    });
                    draw_win(cx, win);
                    type_str(cx, win, &format!("127.0.0.1:{peer_port}"));
                    dispatch_ev(cx, win, key_down("enter"));
                    for _ in 0..40 {
                        cx.background_executor()
                            .timer(Duration::from_millis(25))
                            .await;
                        let done = handle.update(cx, |v, _, _| !v.probing_ip).unwrap();
                        if done {
                            break;
                        }
                    }
                    let (dlg_none, found_plain) = handle
                        .update(cx, |v, _, _| {
                            (
                                v.dialog.is_none(),
                                v.peers.iter().any(|p| p.alias == "PlainPeer" && !p.is_https()),
                            )
                        })
                        .unwrap();
                    assert!(
                        dlg_none && found_plain,
                        "Connect by IP must honor --plain-http and connect to PlainPeer"
                    );

                    // --- Bug 4: IncomingOffer dismissed immediately on early sender cancel ---
                    let (srv_tx, srv_rx) = mpsc::sync_channel::<ServerEvent>(16);
                    let _ = handle.update(cx, |v, _, _| {
                        v.server_rx = srv_rx;
                    });
                    let (reply_tx, _reply_rx) = mpsc::sync_channel(1);
                    srv_tx
                        .send(ServerEvent::IncomingOffer(IncomingOffer {
                            offer_id: "early-cancel-42".into(),
                            sender_alias: "SenderPhone".into(),
                            sender_ip: "127.0.0.1".into(),
                            sender_fingerprint: "c".repeat(64),
                            files: vec![FileDto {
                                id: "f1".into(),
                                file_name: "photo.jpg".into(),
                                size: 2048,
                                file_type: "image/jpeg".into(),
                                sha256: None,
                                preview: None,
                            }],
                            total_bytes: 2048,
                            text_preview: None,
                            reply_tx,
                        }))
                        .unwrap();
                    let _ = handle.update(cx, |v, _, cx| {
                        v.poll_events(cx);
                    });
                    assert!(
                        handle
                            .update(cx, |v, _, _| matches!(v.dialog, Some(ActiveDialog::IncomingOffer { .. })))
                            .unwrap()
                    );

                    // Immediately send early cancel Completed event (< 1s elapsed, NOT 59s!)
                    srv_tx
                        .send(ServerEvent::Completed(TransferHistoryEntry {
                            id: "early-cancel-42".into(),
                            direction: TransferDirection::Received,
                            outcome: TransferOutcome::Canceled,
                            peer_alias: "SenderPhone".into(),
                            peer_ip: "127.0.0.1".into(),
                            summary: "photo.jpg".into(),
                            file_count: 1,
                            total_bytes: 2048,
                            saved_paths: Vec::new(),
                            text_preview: None,
                            timestamp_epoch: now_epoch_secs(),
                        }))
                        .unwrap();
                    let (dismissed, has_toast) = handle
                        .update(cx, |v, _, cx| {
                            v.poll_events(cx);
                            (v.dialog.is_none(), v.status_toast.is_some())
                        })
                        .unwrap();
                    assert!(
                        dismissed,
                        "IncomingOffer modal must dismiss immediately on early sender cancel"
                    );
                    assert!(has_toast, "Early sender cancel must show status toast");

                    passed_win.set(true);
                    cx.update(|cx| cx.quit());
                })
                .detach();
            });

            peer_srv.stop();
            assert!(passed.get(), "headless modal bug regression tests must finish");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn headless_snippet_editor_full_interaction() {
            let tmp = make_temp_dir("snippet_full");
            let dl = tmp.join("dl");
            std::fs::create_dir_all(&dl).unwrap();

            let platform = RenkuPlatform::new_headless_software(250);
            let passed = std::rc::Rc::new(std::cell::Cell::new(false));
            let passed_app = passed.clone();
            let cfg_dir = tmp.clone();

            Application::with_platform(platform).run(move |cx| {
                let bounds = Bounds::centered(None, size(px(960.0), px(620.0)), cx);
                let launch = DropLaunchConfig {
                    settings_dir: cfg_dir,
                    download_dir_override: Some(dl),
                    port_override: Some(0),
                    use_https: true,
                    allow_bg_handoff: false,
                    initial_tab: DropTab::Send,
                    initial_files: Vec::new(),
                };
                let open_task = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        titlebar: None,
                        ..Default::default()
                    },
                    move |window, cx| {
                        let theme = HaikuTheme::light();
                        let catalog = Catalog::load(Some("en"));
                        cx.new(|cx| DropView::new(theme, catalog, launch, window, cx))
                    },
                );
                let passed_win = passed_app.clone();
                cx.spawn(async move |cx| {
                    let handle = open_task.await.unwrap();
                    let win: gpui::AnyWindowHandle = handle.into();
                    let menu_h = handle
                        .update(cx, |v, _, _| renku_menu_bar_height(&v.theme))
                        .unwrap();
                    draw_win(cx, win);

                    // 1. Focus snippet editor by clicking inside snippet-editor-box
                    let (sx, sy) = handle
                        .update(cx, |v, _, _| {
                            (v.snippet_text_origin_x + 12.0, v.snippet_body_origin_y + 8.0)
                        })
                        .unwrap();
                    click_left(cx, win, sx, sy);
                    assert!(handle.update(cx, |v, _, _| v.snippet_focused).unwrap());

                    // 2. Type long text that soft-wraps across multiple visual rows
                    let long_text = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november";
                    type_str(cx, win, long_text);
                    draw_win(cx, win);
                    let (txt, vrows) = handle
                        .update(cx, |v, _, _| (v.snippet.text(), v.snippet_visual_rows.len()))
                        .unwrap();
                    assert_eq!(txt, long_text);
                    assert!(vrows >= 2, "long snippet line must soft-wrap into >= 2 visual rows (got {vrows})");

                    // 3. Alt+A selects all, Alt+C copies, Alt+X cuts, Alt+V pastes back
                    dispatch_ev(cx, win, alt_key("a"));
                    assert_eq!(
                        handle.update(cx, |v, _, _| v.snippet.selected_text()).unwrap().as_deref(),
                        Some(long_text)
                    );
                    dispatch_ev(cx, win, alt_key("c"));
                    let clip_c = cx.update(|cx| cx.read_from_clipboard().and_then(|i| i.text()));
                    assert_eq!(clip_c.as_deref(), Some(long_text));

                    dispatch_ev(cx, win, alt_key("x"));
                    assert!(handle.update(cx, |v, _, _| v.snippet.is_empty()).unwrap());

                    dispatch_ev(cx, win, alt_key("v"));
                    assert_eq!(handle.update(cx, |v, _, _| v.snippet.text()).unwrap(), long_text);
                    draw_win(cx, win);

                    // 4. btn-clear-snippet clears buffer
                    click_left(cx, win, 392.0, menu_h + 448.0 - 22.0);
                    let cleared = handle.update(cx, |v, _, _| v.snippet.is_empty()).unwrap();
                    if !cleared {
                        // Compute exact y of snippet header (snippet_body_origin_y - pad_y - ring_pad - snippet_gap - snippet_hdr_h/2)
                        let clear_y = handle
                            .update(cx, |v, _, _| v.snippet_body_origin_y - 28.0)
                            .unwrap();
                        click_left(cx, win, 392.0, clear_y);
                    }
                    assert!(
                        handle.update(cx, |v, _, _| v.snippet.is_empty()).unwrap(),
                        "btn-clear-snippet click must clear snippet text"
                    );
                    draw_win(cx, win);

                    // 5. Shift+Arrows selection & double-click word select
                    click_left(cx, win, sx, sy);
                    type_str(cx, win, "hello world");
                    draw_win(cx, win);
                    // Shift+Left x 5 selects "world"
                    for _ in 0..5 {
                        dispatch_ev(cx, win, shift_key("left"));
                    }
                    assert_eq!(
                        handle.update(cx, |v, _, _| v.snippet.selected_text()).unwrap().as_deref(),
                        Some("world")
                    );
                    // Escape clears selection first while keeping focus; second Escape blurs focus!
                    dispatch_ev(cx, win, key_down("escape"));
                    let (has_sel1, foc1) = handle
                        .update(cx, |v, _, _| (v.snippet.has_selection(), v.snippet_focused))
                        .unwrap();
                    assert!(!has_sel1 && foc1, "first Escape must clear selection while keeping focus");
                    dispatch_ev(cx, win, key_down("escape"));
                    assert!(
                        !handle.update(cx, |v, _, _| v.snippet_focused).unwrap(),
                        "second Escape must blur snippet_focused"
                    );

                    // Double-click word select on first word ("hello")
                    draw_win(cx, win);
                    let (rx, ry) = handle
                        .update(cx, |v, _, _| {
                            (v.snippet_text_origin_x + 12.0, v.snippet_body_origin_y + 8.0)
                        })
                        .unwrap();
                    dispatch_ev(cx, win, mouse_down_clicks(MouseButton::Left, rx, ry, 2));
                    dispatch_ev(cx, win, mouse_up(MouseButton::Left, rx, ry));
                    assert_eq!(
                        handle.update(cx, |v, _, _| v.snippet.selected_text()).unwrap().as_deref(),
                        Some("hello"),
                        "double-click on 'hello' must select the word"
                    );

                    // 6. RMB context menu on snippet: Cut -> Paste -> Copy -> Clear
                    draw_win(cx, win);
                    dispatch_ev(cx, win, mouse_down(MouseButton::Right, rx + 20.0, ry + 10.0));
                    draw_win(cx, win);
                    assert!(handle.update(cx, |v, _, _| v.context_menu.is_some()).unwrap());
                    let cm_y = handle
                        .update(cx, |v, _, _| {
                            let cm = v.context_menu.as_ref().unwrap();
                            // Context menu clamps to viewport height (620 - est_h - 8)
                            let est_h = 5.0 * 22.0 + 7.0 + 10.0;
                            (cm.x.clamp(8.0, 960.0 - 195.0 - 8.0), cm.y.clamp(8.0, 620.0 - est_h - 8.0))
                        })
                        .unwrap();
                    // Item 0: Cut ("hello" -> buffer becomes " world")
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, cm_y.0 + 40.0, cm_y.1 + 16.0));
                    assert_eq!(handle.update(cx, |v, _, _| v.snippet.text()).unwrap(), " world");
                    draw_win(cx, win);

                    // RMB -> Paste (Item 2: "hello" inserted back at 0 -> "hello world")
                    dispatch_ev(cx, win, mouse_down(MouseButton::Right, rx + 20.0, ry + 10.0));
                    draw_win(cx, win);
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, cm_y.0 + 40.0, cm_y.1 + 60.0));
                    assert_eq!(handle.update(cx, |v, _, _| v.snippet.text()).unwrap(), "hello world");
                    draw_win(cx, win);

                    // RMB -> Copy (Item 1: copies full snippet to clipboard)
                    dispatch_ev(cx, win, mouse_down(MouseButton::Right, rx + 20.0, ry + 10.0));
                    draw_win(cx, win);
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, cm_y.0 + 40.0, cm_y.1 + 38.0));
                    let clip_rmb =
                        cx.update(|cx| cx.read_from_clipboard().and_then(|i| i.text()));
                    assert_eq!(clip_rmb.as_deref(), Some("hello world"));
                    draw_win(cx, win);

                    // RMB -> Clear (Item 5 after separator)
                    dispatch_ev(cx, win, mouse_down(MouseButton::Right, rx + 20.0, ry + 10.0));
                    draw_win(cx, win);
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, cm_y.0 + 40.0, cm_y.1 + 111.0));
                    assert!(
                        handle.update(cx, |v, _, _| v.snippet.is_empty()).unwrap(),
                        "RMB Clear must empty the snippet buffer"
                    );
                    draw_win(cx, win);

                    // Outside click blurs snippet focus
                    click_left(cx, win, sx, sy);
                    assert!(handle.update(cx, |v, _, _| v.snippet_focused).unwrap());
                    click_left(cx, win, 700.0, menu_h + 300.0);
                    assert!(!handle.update(cx, |v, _, _| v.snippet_focused).unwrap());

                    passed_win.set(true);
                    cx.update(|cx| cx.quit());
                })
                .detach();
            });

            assert!(passed.get(), "headless snippet editor full interaction test must finish");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn headless_receive_mode_persistence_and_external_settings_reload() {
            let tmp = make_temp_dir("recv_mode_reload");
            let dl = tmp.join("dl");
            std::fs::create_dir_all(&dl).unwrap();
            DropSettings {
                alias: "RenkuDropBox".into(),
                receive_mode: ReceiveMode::AskFirst,
                pin: None,
                download_dir: dl.clone(),
                port: 53317,
            }
            .save_to_dir(&tmp)
            .unwrap();

            let platform = RenkuPlatform::new_headless_software(250);
            let passed = std::rc::Rc::new(std::cell::Cell::new(false));
            let passed_app = passed.clone();
            let cfg_dir = tmp.clone();
            let cfg_dir_ext = tmp.clone();
            let dl_ext = dl.clone();

            Application::with_platform(platform).run(move |cx| {
                let bounds = Bounds::centered(None, size(px(960.0), px(620.0)), cx);
                let launch = DropLaunchConfig {
                    settings_dir: cfg_dir,
                    download_dir_override: Some(dl),
                    port_override: Some(0),
                    use_https: true,
                    allow_bg_handoff: false,
                    initial_tab: DropTab::Receive,
                    initial_files: Vec::new(),
                };
                let open_task = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        titlebar: None,
                        ..Default::default()
                    },
                    move |window, cx| {
                        let theme = HaikuTheme::light();
                        let catalog = Catalog::load(Some("en"));
                        cx.new(|cx| DropView::new(theme, catalog, launch, window, cx))
                    },
                );
                let passed_win = passed_app.clone();
                cx.spawn(async move |cx| {
                    let handle = open_task.await.unwrap();
                    let win: gpui::AnyWindowHandle = handle.into();
                    let menu_h = handle
                        .update(cx, |v, _, _| renku_menu_bar_height(&v.theme))
                        .unwrap();
                    let top_y = menu_h + 25.0;
                    draw_win(cx, win);

                    // 1. Click pill-receive-mode 3 times: AskFirst -> QuickSave -> Off -> AskFirst
                    // Locate pill-receive-mode immediately left of pill-device-name.
                    let pill_x = 710.0;
                    let mut hit_x = pill_x;
                    for probe_x in [710.0, 690.0, 730.0, 670.0, 750.0] {
                        click_left(cx, win, probe_x, top_y);
                        if handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap()
                            == ReceiveMode::QuickSave
                        {
                            hit_x = probe_x;
                            break;
                        }
                    }
                    assert_eq!(
                        handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap(),
                        ReceiveMode::QuickSave
                    );
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_ext).receive_mode,
                        ReceiveMode::QuickSave
                    );
                    draw_win(cx, win);

                    click_left(cx, win, hit_x, top_y);
                    assert_eq!(
                        handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap(),
                        ReceiveMode::Off
                    );
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_ext).receive_mode,
                        ReceiveMode::Off
                    );
                    draw_win(cx, win);

                    // Off pill is narrower, click slightly right near its right edge
                    for probe_x in [hit_x + 15.0, hit_x + 25.0, hit_x + 5.0, hit_x] {
                        click_left(cx, win, probe_x, top_y);
                        if handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap()
                            == ReceiveMode::AskFirst
                        {
                            break;
                        }
                    }
                    assert_eq!(
                        handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap(),
                        ReceiveMode::AskFirst
                    );
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_ext).receive_mode,
                        ReceiveMode::AskFirst
                    );
                    draw_win(cx, win);

                    // 2. Receive tab segmented buttons: rm-quick, rm-off, rm-ask
                    // Scan Receive Mode row Y in Receive card (right side x = 570..750)
                    let mut mode_row_y = 0.0;
                    for y_try in (240..360).step_by(8) {
                        click_left(cx, win, 730.0, y_try as f32);
                        if handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap()
                            == ReceiveMode::Off
                        {
                            mode_row_y = y_try as f32;
                            break;
                        }
                    }
                    assert!(mode_row_y > 0.0, "rm-off button click must switch receive_mode to Off");
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_ext).receive_mode,
                        ReceiveMode::Off
                    );
                    draw_win(cx, win);

                    // rm-quick is to the left of rm-off
                    let mut hit_quick = false;
                    for x_try in [665.0, 650.0, 680.0, 635.0] {
                        click_left(cx, win, x_try, mode_row_y);
                        if handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap()
                            == ReceiveMode::QuickSave
                        {
                            hit_quick = true;
                            break;
                        }
                    }
                    assert!(hit_quick, "rm-quick click must switch receive_mode to QuickSave");
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_ext).receive_mode,
                        ReceiveMode::QuickSave
                    );
                    draw_win(cx, win);

                    // rm-ask is to the left of rm-quick
                    let mut hit_ask = false;
                    for x_try in [585.0, 570.0, 600.0, 555.0] {
                        click_left(cx, win, x_try, mode_row_y);
                        if handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap()
                            == ReceiveMode::AskFirst
                        {
                            hit_ask = true;
                            break;
                        }
                    }
                    assert!(hit_ask, "rm-ask click must switch receive_mode to AskFirst");
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_ext).receive_mode,
                        ReceiveMode::AskFirst
                    );
                    draw_win(cx, win);

                    // 3. View menu Receive Mode items (Ask First / Quick Save / Off)
                    click_left(cx, win, 90.0, menu_h * 0.5);
                    draw_win(cx, win);
                    // Item 5: Quick Save
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, 105.0, menu_h + 111.0));
                    assert_eq!(
                        handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap(),
                        ReceiveMode::QuickSave
                    );
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_ext).receive_mode,
                        ReceiveMode::QuickSave
                    );
                    draw_win(cx, win);

                    click_left(cx, win, 90.0, menu_h * 0.5);
                    draw_win(cx, win);
                    // Item 6: Off
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, 105.0, menu_h + 133.0));
                    assert_eq!(
                        handle.update(cx, |v, _, _| v.settings.receive_mode).unwrap(),
                        ReceiveMode::Off
                    );
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_ext).receive_mode,
                        ReceiveMode::Off
                    );
                    draw_win(cx, win);

                    // 4. Simulate Control Center renku-drop-widget writing external settings.json
                    DropSettings {
                        alias: "WidgetUpdated".into(),
                        receive_mode: ReceiveMode::AskFirst,
                        pin: Some("1357".into()),
                        download_dir: dl_ext,
                        port: 53317,
                    }
                    .save_to_dir(&cfg_dir_ext)
                    .unwrap();
                    let reloaded = handle
                        .update(cx, |v, _, cx| {
                            v.poll_events(cx);
                            (
                                v.settings.receive_mode,
                                v.settings.alias.clone(),
                                v.settings.pin.clone(),
                            )
                        })
                        .unwrap();
                    assert_eq!(reloaded.0, ReceiveMode::AskFirst);
                    assert_eq!(reloaded.1, "WidgetUpdated");
                    assert_eq!(reloaded.2.as_deref(), Some("1357"));

                    passed_win.set(true);
                    cx.update(|cx| cx.quit());
                })
                .detach();
            });

            assert!(passed.get(), "headless receive mode & live reload test must finish");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn headless_all_five_modals_end_to_end() {
            let tmp = make_temp_dir("five_modals");
            let dl = tmp.join("dl");
            let pin_dl = tmp.join("pin_dl");
            std::fs::create_dir_all(&dl).unwrap();
            std::fs::create_dir_all(&pin_dl).unwrap();

            // Live PIN-protected HTTPS peer server for ConnectIp (HTTPS) + EnterPin 401 -> retry flow
            let pin_peer_id = TlsIdentity::generate_ephemeral().unwrap();
            let (pin_ev_tx, _pin_ev_rx) = mpsc::sync_channel(32);
            let mut pin_srv = start_drop_server(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                pin_peer_id,
                DropSettings {
                    alias: "PinPeer".into(),
                    receive_mode: ReceiveMode::QuickSave,
                    pin: Some("4242".into()),
                    download_dir: pin_dl,
                    port: 53317,
                },
                true,
                pin_ev_tx,
            )
            .unwrap();
            let pin_port = pin_srv.local_addr.port();

            let platform = RenkuPlatform::new_headless_software(500);
            let passed = std::rc::Rc::new(std::cell::Cell::new(false));
            let passed_app = passed.clone();
            let cfg_dir = tmp.clone();
            let cfg_dir_check = tmp.clone();

            Application::with_platform(platform).run(move |cx| {
                let bounds = Bounds::centered(None, size(px(960.0), px(620.0)), cx);
                let launch = DropLaunchConfig {
                    settings_dir: cfg_dir,
                    download_dir_override: Some(dl),
                    port_override: Some(0),
                    use_https: true,
                    allow_bg_handoff: false,
                    initial_tab: DropTab::Send,
                    initial_files: Vec::new(),
                };
                let open_task = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        titlebar: None,
                        ..Default::default()
                    },
                    move |window, cx| {
                        let theme = HaikuTheme::light();
                        let catalog = Catalog::load(Some("en"));
                        cx.new(|cx| DropView::new(theme, catalog, launch, window, cx))
                    },
                );
                let passed_win = passed_app.clone();
                cx.spawn(async move |cx| {
                    let handle = open_task.await.unwrap();
                    let win: gpui::AnyWindowHandle = handle.into();
                    draw_win(cx, win);

                    // 1. RenameDevice: empty error keeps modal open, then valid save persists
                    let _ = handle.update(cx, |v, win, cx| {
                        v.dispatch_cmd(DropCmd::RenameDevice, win, cx);
                    });
                    dispatch_ev(cx, win, alt_key("a"));
                    dispatch_ev(cx, win, key_down("backspace"));
                    dispatch_ev(cx, win, key_down("enter"));
                    let has_rename_err = handle
                        .update(cx, |v, _, _| {
                            matches!(&v.dialog, Some(ActiveDialog::RenameDevice { error: Some(_), .. }))
                        })
                        .unwrap();
                    assert!(has_rename_err, "empty RenameDevice must display validation error");

                    type_str(cx, win, "Studio");
                    dispatch_ev(cx, win, key_down("home"));
                    type_str(cx, win, "Renku ");
                    dispatch_ev(cx, win, key_down("enter"));
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_check).alias,
                        "Renku Studio"
                    );

                    // 2. ConfigurePin: set PIN -> persisted, then clear PIN -> None persisted
                    let _ = handle.update(cx, |v, win, cx| {
                        v.dispatch_cmd(DropCmd::ConfigurePin, win, cx);
                    });
                    type_str(cx, win, "9988");
                    dispatch_ev(cx, win, key_down("left"));
                    dispatch_ev(cx, win, key_down("backspace")); // 998 -> wait: cursor after 3rd -> removes 3rd '8' -> "998"
                    dispatch_ev(cx, win, key_down("end"));
                    type_str(cx, win, "7"); // "9987"
                    dispatch_ev(cx, win, key_down("enter"));
                    assert_eq!(
                        DropSettings::load_from_dir(&cfg_dir_check).pin.as_deref(),
                        Some("9987")
                    );

                    let _ = handle.update(cx, |v, win, cx| {
                        v.dispatch_cmd(DropCmd::ConfigurePin, win, cx);
                    });
                    dispatch_ev(cx, win, alt_key("a"));
                    dispatch_ev(cx, win, key_down("backspace"));
                    dispatch_ev(cx, win, key_down("enter"));
                    assert_eq!(DropSettings::load_from_dir(&cfg_dir_check).pin, None);

                    // 3. ConnectIp: invalid IP error, then live HTTPS loopback peer connect
                    let _ = handle.update(cx, |v, win, cx| {
                        v.dispatch_cmd(DropCmd::ConnectByIp, win, cx);
                    });
                    type_str(cx, win, "not-an-ip");
                    dispatch_ev(cx, win, key_down("enter"));
                    let has_ip_err = handle
                        .update(cx, |v, _, _| {
                            matches!(&v.dialog, Some(ActiveDialog::ConnectIp { error: Some(_), .. }))
                        })
                        .unwrap();
                    assert!(has_ip_err, "invalid IP must set error and keep ConnectIp open");

                    dispatch_ev(cx, win, alt_key("a"));
                    type_str(cx, win, &format!("127.0.0.1:{pin_port}"));
                    dispatch_ev(cx, win, key_down("enter"));
                    for _ in 0..40 {
                        cx.background_executor()
                            .timer(Duration::from_millis(25))
                            .await;
                        if handle.update(cx, |v, _, _| !v.probing_ip).unwrap() {
                            break;
                        }
                    }
                    assert!(handle
                        .update(cx, |v, _, _| {
                            v.dialog.is_none()
                                && v.peers.iter().any(|p| p.alias == "PinPeer" && p.is_https())
                        })
                        .unwrap());

                    // 4. EnterPin: send text to PIN-protected PinPeer -> 401 opens EnterPin -> type 4242 -> succeeds & records history
                    let _ = handle.update(cx, |v, _, cx| {
                        v.snippet.set_text("Secret hello via PIN");
                        let peer = v.peers[0].clone();
                        v.start_send_to_peer(peer, None, cx);
                    });
                    for _ in 0..40 {
                        cx.background_executor()
                            .timer(Duration::from_millis(25))
                            .await;
                        let opened = handle
                            .update(cx, |v, _, _| {
                                !v.sending && matches!(v.dialog, Some(ActiveDialog::EnterPin { .. }))
                            })
                            .unwrap();
                        if opened {
                            break;
                        }
                    }
                    assert!(
                        handle
                            .update(cx, |v, _, _| matches!(v.dialog, Some(ActiveDialog::EnterPin { .. })))
                            .unwrap(),
                        "401 from PIN-protected peer must open EnterPin modal"
                    );
                    type_str(cx, win, "424");
                    dispatch_ev(cx, win, key_down("end"));
                    type_str(cx, win, "2");
                    dispatch_ev(cx, win, key_down("enter"));
                    for _ in 0..40 {
                        cx.background_executor()
                            .timer(Duration::from_millis(25))
                            .await;
                        if handle
                            .update(cx, |v, _, _| !v.sending && !v.history.is_empty())
                            .unwrap()
                        {
                            break;
                        }
                    }
                    let hist = load_history(&cfg_dir_check);
                    assert_eq!(hist.len(), 1, "PIN-authenticated send must persist history.json");
                    assert_eq!(hist[0].peer_alias, "PinPeer");
                    assert_eq!(hist[0].text_preview.as_deref(), Some("Secret hello via PIN"));

                    // 5. IncomingOffer: Enter (Accept), Escape (Decline), button clicks, and unrelated Completed non-dismissal
                    let (srv_tx, srv_rx) = mpsc::sync_channel::<ServerEvent>(16);
                    let _ = handle.update(cx, |v, _, _| {
                        v.server_rx = srv_rx;
                    });

                    let mk_offer = |id: &str| {
                        let (tx, rx) = mpsc::sync_channel(1);
                        let offer = IncomingOffer {
                            offer_id: id.into(),
                            sender_alias: "FriendMac".into(),
                            sender_ip: "127.0.0.1".into(),
                            sender_fingerprint: "d".repeat(64),
                            files: vec![FileDto {
                                id: "f1".into(),
                                file_name: "doc.pdf".into(),
                                size: 4096,
                                file_type: "application/pdf".into(),
                                sha256: None,
                                preview: None,
                            }],
                            total_bytes: 4096,
                            text_preview: None,
                            reply_tx: tx,
                        };
                        (offer, rx)
                    };

                    // 5a. Enter accepts
                    let (o1, r1) = mk_offer("offer-enter");
                    srv_tx.send(ServerEvent::IncomingOffer(o1)).unwrap();
                    let _ = handle.update(cx, |v, _, cx| v.poll_events(cx));
                    draw_win(cx, win);
                    dispatch_ev(cx, win, key_down("enter"));
                    assert_eq!(r1.recv_timeout(Duration::from_secs(1)).unwrap(), OfferDecision::Accept);
                    assert!(handle.update(cx, |v, _, _| v.dialog.is_none()).unwrap());

                    // 5b. Escape declines
                    let (o2, r2) = mk_offer("offer-esc");
                    srv_tx.send(ServerEvent::IncomingOffer(o2)).unwrap();
                    let _ = handle.update(cx, |v, _, cx| v.poll_events(cx));
                    draw_win(cx, win);
                    dispatch_ev(cx, win, key_down("escape"));
                    assert_eq!(r2.recv_timeout(Duration::from_secs(1)).unwrap(), OfferDecision::Decline);
                    assert!(handle.update(cx, |v, _, _| v.dialog.is_none()).unwrap());

                    // 5c. Accept button click on modal + unrelated Completed event must NOT dismiss open offer
                    let (o3, r3) = mk_offer("offer-btn-accept");
                    srv_tx.send(ServerEvent::IncomingOffer(o3)).unwrap();
                    let _ = handle.update(cx, |v, _, cx| v.poll_events(cx));
                    // Unrelated previous transfer completion from another peer must NOT close offer-btn-accept
                    srv_tx
                        .send(ServerEvent::Completed(TransferHistoryEntry {
                            id: "older-session-99".into(),
                            direction: TransferDirection::Received,
                            outcome: TransferOutcome::Completed,
                            peer_alias: "OtherDevice".into(),
                            peer_ip: "10.0.0.9".into(),
                            summary: "prev.txt".into(),
                            file_count: 1,
                            total_bytes: 12,
                            saved_paths: Vec::new(),
                            text_preview: None,
                            timestamp_epoch: now_epoch_secs(),
                        }))
                        .unwrap();
                    let _ = handle.update(cx, |v, _, cx| v.poll_events(cx));
                    assert!(
                        handle
                            .update(cx, |v, _, _| matches!(v.dialog, Some(ActiveDialog::IncomingOffer { .. })))
                            .unwrap(),
                        "unrelated Completed transfer must not dismiss active IncomingOffer"
                    );
                    draw_win(cx, win);
                    // Click Accept (rightmost primary button in centered ~420px dialog footer)
                    let mut accepted = false;
                    for y_try in (340..420).step_by(6) {
                        for x_try in [635.0, 650.0, 620.0] {
                            dispatch_ev(cx, win, mouse_down(MouseButton::Left, x_try, y_try as f32));
                            if handle.update(cx, |v, _, _| v.dialog.is_none()).unwrap() {
                                accepted = true;
                                break;
                            }
                        }
                        if accepted {
                            break;
                        }
                    }
                    assert!(accepted, "clicking Accept button on IncomingOffer modal must dismiss it");
                    assert_eq!(r3.recv_timeout(Duration::from_secs(1)).unwrap(), OfferDecision::Accept);

                    // 5d. Decline button click on modal
                    let (o4, r4) = mk_offer("offer-btn-decline");
                    srv_tx.send(ServerEvent::IncomingOffer(o4)).unwrap();
                    let _ = handle.update(cx, |v, _, cx| v.poll_events(cx));
                    draw_win(cx, win);
                    let mut declined = false;
                    for y_try in (340..420).step_by(6) {
                        for x_try in [560.0, 545.0, 575.0] {
                            dispatch_ev(cx, win, mouse_down(MouseButton::Left, x_try, y_try as f32));
                            if handle.update(cx, |v, _, _| v.dialog.is_none()).unwrap() {
                                declined = true;
                                break;
                            }
                        }
                        if declined {
                            break;
                        }
                    }
                    assert!(declined, "clicking Decline button on IncomingOffer modal must dismiss it");
                    assert_eq!(r4.recv_timeout(Duration::from_secs(1)).unwrap(), OfferDecision::Decline);

                    passed_win.set(true);
                    cx.update(|cx| cx.quit());
                })
                .detach();
            });

            pin_srv.stop();
            assert!(passed.get(), "headless all 5 modals test must finish");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn headless_queue_history_and_loopback_send_progress_cancel_and_complete() {
            let tmp = make_temp_dir("queue_hist_send");
            let dl = tmp.join("dl");
            let recv_dl = tmp.join("recv_dl");
            let src_dir = tmp.join("src");
            std::fs::create_dir_all(&dl).unwrap();
            std::fs::create_dir_all(&recv_dl).unwrap();
            std::fs::create_dir_all(&src_dir).unwrap();

            let f1 = src_dir.join("alpha.txt");
            let f2 = src_dir.join("beta.txt");
            let f3 = src_dir.join("gamma.txt");
            std::fs::write(&f1, b"alpha payload bytes").unwrap();
            std::fs::write(&f2, b"beta payload bytes").unwrap();
            std::fs::write(&f3, b"gamma payload bytes").unwrap();

            // Live HTTPS receiver server for loopback file + text transfer
            let recv_id = TlsIdentity::generate_ephemeral().unwrap();
            let recv_fp = recv_id.fingerprint.clone();
            let (recv_ev_tx, _recv_ev_rx) = mpsc::sync_channel(64);
            let mut recv_srv = start_drop_server(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                recv_id,
                DropSettings {
                    alias: "RecvTarget".into(),
                    receive_mode: ReceiveMode::QuickSave,
                    pin: None,
                    download_dir: recv_dl.clone(),
                    port: 53317,
                },
                true,
                recv_ev_tx,
            )
            .unwrap();
            let recv_port = recv_srv.local_addr.port();

            // Slow mock plain-HTTP peer for deterministic mid-transfer progress banner & cancel button:
            // File 1 completes immediately (emitting TransferProgress), File 2 pauses briefly while
            // the UI renders the progress banner and clicks btn-cancel-transfer, then File 3 aborts
            // cleanly with SendError::Canceled.
            let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let slow_port = slow_listener.local_addr().unwrap().port();
            let slow_stop = Arc::new(AtomicBool::new(false));
            let slow_stop_t = Arc::clone(&slow_stop);
            let slow_upload_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let slow_upload_count_t = Arc::clone(&slow_upload_count);
            let slow_thread = std::thread::spawn(move || {
                let _ = slow_listener.set_nonblocking(true);
                while !slow_stop_t.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = slow_listener.accept() else {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    };
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut hdr_buf = Vec::new();
                    let mut b = [0u8; 1];
                    while !hdr_buf.ends_with(b"\r\n\r\n") && hdr_buf.len() < 8192 {
                        match stream.read(&mut b) {
                            Ok(1) => hdr_buf.push(b[0]),
                            _ => break,
                        }
                    }
                    let req_head = String::from_utf8_lossy(&hdr_buf).to_string();
                    let cl = req_head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = vec![0u8; cl];
                    if cl > 0 {
                        let _ = stream.read_exact(&mut body);
                    }
                    if req_head.starts_with("POST /api/localsend/v2/prepare-upload") {
                        let v: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or_default();
                        let mut tok_map = serde_json::Map::new();
                        if let Some(files) = v.get("files").and_then(|f| f.as_object()) {
                            for k in files.keys() {
                                tok_map.insert(k.clone(), serde_json::Value::String("tok1".into()));
                            }
                        }
                        let resp_body = serde_json::json!({
                            "sessionId": "slow-sess-1",
                            "files": tok_map,
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    } else if req_head.starts_with("POST /api/localsend/v2/upload") {
                        let n = slow_upload_count_t.fetch_add(1, Ordering::SeqCst);
                        if n == 1 {
                            std::thread::sleep(Duration::from_millis(450));
                        }
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        let _ = stream.flush();
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
            });

            let platform = RenkuPlatform::new_headless_software(600);
            let passed = std::rc::Rc::new(std::cell::Cell::new(false));
            let passed_app = passed.clone();
            let cfg_dir = tmp.clone();
            let cfg_dir_check = tmp.clone();

            Application::with_platform(platform).run(move |cx| {
                let bounds = Bounds::centered(None, size(px(960.0), px(620.0)), cx);
                let launch = DropLaunchConfig {
                    settings_dir: cfg_dir,
                    download_dir_override: Some(dl),
                    port_override: Some(0),
                    use_https: true,
                    allow_bg_handoff: false,
                    initial_tab: DropTab::Send,
                    initial_files: vec![f1.clone(), f2.clone()],
                };
                let open_task = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        titlebar: None,
                        ..Default::default()
                    },
                    move |window, cx| {
                        let theme = HaikuTheme::light();
                        let catalog = Catalog::load(Some("en"));
                        cx.new(|cx| DropView::new(theme, catalog, launch, window, cx))
                    },
                );
                let passed_win = passed_app.clone();
                cx.spawn(async move |cx| {
                    let handle = open_task.await.unwrap();
                    let win: gpui::AnyWindowHandle = handle.into();
                    let menu_h = handle
                        .update(cx, |v, _, _| renku_menu_bar_height(&v.theme))
                        .unwrap();
                    draw_win(cx, win);

                    // 1. Queue removal: click q-rm-0 removes first item
                    assert_eq!(handle.update(cx, |v, _, _| v.queue.len()).unwrap(), 2);
                    click_left(cx, win, 382.0, menu_h + 180.0);
                    assert_eq!(
                        handle.update(cx, |v, _, _| v.queue.len()).unwrap(),
                        1,
                        "clicking q-rm-0 must remove first queued file"
                    );
                    draw_win(cx, win);

                    // RMB on remaining q-item-0 -> Remove from Queue
                    dispatch_ev(cx, win, mouse_down(MouseButton::Right, 180.0, menu_h + 180.0));
                    draw_win(cx, win);
                    let cm_q = handle
                        .update(cx, |v, _, _| {
                            let cm = v.context_menu.as_ref().unwrap();
                            (cm.x, cm.y)
                        })
                        .unwrap();
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, cm_q.0 + 40.0, cm_q.1 + 16.0));
                    assert!(
                        handle.update(cx, |v, _, _| v.queue.is_empty()).unwrap(),
                        "RMB Remove from Queue must remove the item"
                    );
                    draw_win(cx, win);

                    // Re-populate queue and click btn-clear-queue
                    let _ = handle.update(cx, |v, _, _| {
                        v.queue = collect_files_from_path(&f1).unwrap();
                    });
                    draw_win(cx, win);
                    click_left(cx, win, 392.0, menu_h + 82.0);
                    assert!(
                        handle.update(cx, |v, _, _| v.queue.is_empty()).unwrap(),
                        "btn-clear-queue must empty queue"
                    );
                    draw_win(cx, win);

                    // 2. Loopback live file send via peer-send-0 -> clears queue & persists history.json
                    let _ = handle.update(cx, |v, _, _| {
                        v.queue = collect_files_from_path(&f1).unwrap();
                        v.peers = vec![make_test_peer(
                            "RecvTarget",
                            "127.0.0.1",
                            recv_port,
                            &recv_fp,
                            "https",
                        )];
                    });
                    draw_win(cx, win);
                    click_left(cx, win, 892.0, menu_h + 154.0);
                    for _ in 0..60 {
                        cx.background_executor()
                            .timer(Duration::from_millis(25))
                            .await;
                        if handle
                            .update(cx, |v, _, _| !v.sending && v.queue.is_empty())
                            .unwrap()
                        {
                            break;
                        }
                    }
                    assert!(
                        handle.update(cx, |v, _, _| v.queue.is_empty()).unwrap(),
                        "completed file send via peer-send-0 must clear queue"
                    );
                    assert_eq!(
                        std::fs::read(recv_dl.join("alpha.txt")).unwrap(),
                        b"alpha payload bytes"
                    );
                    assert_eq!(load_history(&cfg_dir_check).len(), 1);

                    // 3. Loopback live text send via peer-send-0 -> clears snippet & persists history.json
                    let _ = handle.update(cx, |v, _, _| {
                        v.snippet.set_text("Loopback snippet text!");
                    });
                    draw_win(cx, win);
                    click_left(cx, win, 892.0, menu_h + 154.0);
                    for _ in 0..60 {
                        cx.background_executor()
                            .timer(Duration::from_millis(25))
                            .await;
                        if handle
                            .update(cx, |v, _, _| !v.sending && v.snippet.is_empty())
                            .unwrap()
                        {
                            break;
                        }
                    }
                    assert!(
                        handle.update(cx, |v, _, _| v.snippet.is_empty()).unwrap(),
                        "completed text send via peer-send-0 must clear snippet"
                    );
                    assert_eq!(load_history(&cfg_dir_check).len(), 2);

                    // 4. Progress banner + mid-transfer cancel via btn-cancel-transfer
                    let _ = handle.update(cx, |v, _, _| {
                        let mut q = collect_files_from_path(&f1).unwrap();
                        q.extend(collect_files_from_path(&f2).unwrap());
                        q.extend(collect_files_from_path(&f3).unwrap());
                        v.queue = q;
                        v.peers = vec![make_test_peer(
                            "SlowPeer",
                            "127.0.0.1",
                            slow_port,
                            &"e".repeat(64),
                            "http",
                        )];
                    });
                    draw_win(cx, win);
                    click_left(cx, win, 892.0, menu_h + 154.0);
                    for _ in 0..80 {
                        cx.background_executor()
                            .timer(Duration::from_millis(25))
                            .await;
                        let prog_ready = handle
                            .update(cx, |v, _, cx| {
                                v.poll_events(cx);
                                v.sending && v.active_progress.is_some()
                            })
                            .unwrap();
                        if prog_ready {
                            break;
                        }
                    }
                    assert!(
                        handle
                            .update(cx, |v, _, _| v.sending && v.active_progress.is_some())
                            .unwrap(),
                        "slow upload must display active progress banner"
                    );
                    draw_win(cx, win);
                    // Click btn-cancel-transfer on right side of progress banner (y = 620 - 28 - 23 = 569)
                    click_left(cx, win, 916.0, 569.0);
                    assert!(
                        handle
                            .update(cx, |v, _, _| v.cancel_send.load(Ordering::SeqCst))
                            .unwrap(),
                        "clicking btn-cancel-transfer must set cancel_send flag"
                    );
                    for _ in 0..60 {
                        cx.background_executor()
                            .timer(Duration::from_millis(25))
                            .await;
                        if handle.update(cx, |v, _, _| !v.sending).unwrap() {
                            break;
                        }
                    }
                    assert!(
                        handle
                            .update(cx, |v, _, _| !v.sending && !v.queue.is_empty())
                            .unwrap(),
                        "canceled send must finish cleanly without wiping queue"
                    );

                    // 5. History tab: Copy Text button + RMB Copy Text + RMB Clear History
                    dispatch_ev(cx, win, alt_key("3"));
                    draw_win(cx, win);
                    assert_eq!(handle.update(cx, |v, _, _| v.tab).unwrap(), DropTab::History);
                    // Row 0 is the most recent transfer ("Loopback snippet text!"), has hist-copy-0 on right edge
                    click_left(cx, win, 898.0, menu_h + 98.0);
                    let clip_hist =
                        cx.update(|cx| cx.read_from_clipboard().and_then(|i| i.text()));
                    assert_eq!(
                        clip_hist.as_deref(),
                        Some("Loopback snippet text!"),
                        "clicking hist-copy-0 must copy snippet text to clipboard"
                    );

                    // Clear clipboard, then use RMB on hist-row-0 -> Copy Text (Item 0)
                    cx.update(|cx| cx.write_to_clipboard(ClipboardItem::new_string("reset".into())));
                    dispatch_ev(cx, win, mouse_down(MouseButton::Right, 260.0, menu_h + 98.0));
                    draw_win(cx, win);
                    let cm_h = handle
                        .update(cx, |v, _, _| {
                            let cm = v.context_menu.as_ref().unwrap();
                            (cm.x, cm.y)
                        })
                        .unwrap();
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, cm_h.0 + 40.0, cm_h.1 + 16.0));
                    let clip_rmb_h =
                        cx.update(|cx| cx.read_from_clipboard().and_then(|i| i.text()));
                    assert_eq!(clip_rmb_h.as_deref(), Some("Loopback snippet text!"));
                    draw_win(cx, win);

                    // RMB on hist-row-0 -> Clear History (Item 2 after separator: Copy Text [22] + Sep [7] + Clear History [22])
                    dispatch_ev(cx, win, mouse_down(MouseButton::Right, 260.0, menu_h + 98.0));
                    draw_win(cx, win);
                    dispatch_ev(cx, win, mouse_down(MouseButton::Left, cm_h.0 + 40.0, cm_h.1 + 45.0));
                    assert!(
                        handle.update(cx, |v, _, _| v.history.is_empty()).unwrap(),
                        "RMB Clear History must empty history"
                    );
                    assert!(load_history(&cfg_dir_check).is_empty());

                    passed_win.set(true);
                    cx.update(|cx| cx.quit());
                })
                .detach();
            });

            slow_stop.store(true, Ordering::SeqCst);
            let _ = slow_thread.join();
            recv_srv.stop();
            assert!(
                passed.get(),
                "headless queue, history & loopback send test must finish"
            );
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn headless_blinking_caret_arms_on_focus_and_disarms_to_zero_hz_when_idle() {
            let tmp = make_temp_dir("caret_blink");
            let dl = tmp.join("dl");
            std::fs::create_dir_all(&dl).unwrap();
            DropSettings {
                alias: "CaretHost".into(),
                receive_mode: ReceiveMode::AskFirst,
                pin: None,
                download_dir: dl.clone(),
                port: 0,
            }
            .save_to_dir(&tmp)
            .unwrap();

            let passed = std::rc::Rc::new(std::cell::Cell::new(false));
            let passed_cb = std::rc::Rc::clone(&passed);
            let cfg_dir = tmp.clone();

            Application::with_platform(RenkuPlatform::new_headless_software(200)).run(move |cx| {
                let theme = HaikuTheme::light();
                let catalog = Catalog::load(Some("en"));
                let launch = DropLaunchConfig {
                    settings_dir: cfg_dir,
                    download_dir_override: Some(dl),
                    port_override: Some(0),
                    use_https: false,
                    allow_bg_handoff: false,
                    initial_tab: DropTab::Send,
                    initial_files: Vec::new(),
                };
                let bounds = Bounds::centered(None, size(px(960.0), px(620.0)), cx);
                let open_task = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        ..Default::default()
                    },
                    move |window, cx| {
                        cx.new(|cx| DropView::new(theme, catalog, launch, window, cx))
                    },
                );
                let passed_win = std::rc::Rc::clone(&passed_cb);
                cx.spawn(async move |cx| {
                    let handle = open_task.await.unwrap();
                    let win: gpui::AnyWindowHandle = handle.into();
                    draw_win(cx, win);

                    // 1. Unfocused on startup -> 0 Hz (timer disarmed)
                    assert!(
                        !handle
                            .update(cx, |v, _, _| v.caret_blink.is_timer_armed())
                            .unwrap(),
                        "caret blink timer must be disarmed (0 Hz) when unfocused"
                    );

                    // 2. Focus SnippetEditor -> blink timer arms
                    let _ = handle.update(cx, |v, _, cx| {
                        v.snippet_focused = true;
                        v.caret_blink.reset();
                        cx.notify();
                    });
                    draw_win(cx, win);
                    assert!(
                        handle
                            .update(cx, |v, _, _| v.caret_blink.is_timer_armed())
                            .unwrap(),
                        "caret blink timer must arm when SnippetEditor is focused"
                    );

                    // 3. Select all in SnippetEditor -> caret hidden, timer disarms to 0 Hz
                    type_str(cx, win, "hello");
                    dispatch_ev(cx, win, ctrl_key("a"));
                    draw_win(cx, win);
                    assert!(
                        !handle
                            .update(cx, |v, _, _| v.caret_blink.is_timer_armed())
                            .unwrap(),
                        "caret blink timer must disarm when snippet has selection"
                    );

                    // 4. Blur SnippetEditor -> 0 Hz
                    dispatch_ev(cx, win, key_down("escape"));
                    dispatch_ev(cx, win, key_down("escape"));
                    draw_win(cx, win);
                    assert!(
                        !handle
                            .update(cx, |v, _, _| v.caret_blink.is_timer_armed())
                            .unwrap(),
                        "caret blink timer must disarm when SnippetEditor blurs"
                    );

                    // 5. Open ConfigurePin modal -> blink timer arms, Escape -> disarms to 0 Hz
                    let _ = handle.update(cx, |v, win, cx| {
                        v.dispatch_cmd(DropCmd::ConfigurePin, win, cx);
                    });
                    draw_win(cx, win);
                    assert!(
                        handle
                            .update(cx, |v, _, _| v.caret_blink.is_timer_armed())
                            .unwrap(),
                        "caret blink timer must arm when modal text input opens"
                    );
                    dispatch_ev(cx, win, key_down("escape"));
                    draw_win(cx, win);
                    assert!(
                        !handle
                            .update(cx, |v, _, _| v.caret_blink.is_timer_armed())
                            .unwrap(),
                        "caret blink timer must disarm when modal closes"
                    );

                    passed_win.set(true);
                    cx.update(|cx| cx.quit());
                })
                .detach();
            });

            assert!(passed.get(), "headless caret blink test must finish");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn headless_graceful_tls_identity_error_renders_banner_without_panicking() {
            let tmp = make_temp_dir("tls_err");
            let dl = tmp.join("dl");
            std::fs::create_dir_all(&dl).unwrap();
            DropSettings {
                alias: "TlsFailHost".into(),
                receive_mode: ReceiveMode::AskFirst,
                pin: None,
                download_dir: dl.clone(),
                port: 0,
            }
            .save_to_dir(&tmp)
            .unwrap();

            let passed = std::rc::Rc::new(std::cell::Cell::new(false));
            let passed_cb = std::rc::Rc::clone(&passed);
            let cfg_dir = tmp.clone();

            Application::with_platform(RenkuPlatform::new_headless_software(200)).run(move |cx| {
                let theme = HaikuTheme::dark();
                let catalog = Catalog::load(Some("fr"));
                let launch = DropLaunchConfig {
                    settings_dir: cfg_dir,
                    download_dir_override: Some(dl),
                    port_override: Some(0),
                    use_https: true,
                    allow_bg_handoff: false,
                    initial_tab: DropTab::Send,
                    initial_files: Vec::new(),
                };
                let bounds = Bounds::centered(None, size(px(960.0), px(620.0)), cx);
                let open_task = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        ..Default::default()
                    },
                    move |window, cx| {
                        cx.new(|cx| {
                            DropView::new_with_identity(
                                theme,
                                catalog,
                                launch,
                                Err("simulated TLS keygen failure".into()),
                                window,
                                cx,
                            )
                        })
                    },
                );
                let passed_win = std::rc::Rc::clone(&passed_cb);
                cx.spawn(async move |cx| {
                    let handle = open_task.await.unwrap();
                    let win: gpui::AnyWindowHandle = handle.into();
                    draw_win(cx, win);

                    let (has_id, has_err, listening) = handle
                        .update(cx, |v, _, _| {
                            (v.identity.is_some(), v.tls_error.is_some(), v.server_listening)
                        })
                        .unwrap();
                    assert!(!has_id, "identity must be None on TLS failure");
                    assert!(has_err, "tls_error banner must be populated on TLS failure");
                    assert!(!listening, "server must not report listening on TLS failure");

                    // Attempting HTTPS Connect by IP or HTTPS send must fail gracefully with no panic
                    let _ = handle.update(cx, |v, _, cx| {
                        v.connect_by_ip("127.0.0.1:53317", cx);
                        v.snippet.set_text("hello");
                        let peer = make_test_peer(
                            "Remote",
                            "127.0.0.1",
                            53317,
                            &"a".repeat(64),
                            "https",
                        );
                        v.start_send_to_peer(peer, None, cx);
                    });
                    draw_win(cx, win);
                    let (sending, has_toast) = handle
                        .update(cx, |v, _, _| (v.sending, v.status_toast.is_some()))
                        .unwrap();
                    assert!(!sending);
                    assert!(has_toast);

                    passed_win.set(true);
                    cx.update(|cx| cx.quit());
                })
                .detach();
            });

            assert!(passed.get(), "graceful TLS failure test must finish");
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }
}
