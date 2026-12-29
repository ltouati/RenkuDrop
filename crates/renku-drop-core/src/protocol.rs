// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{
    AnnouncementDto, DropSettings, FileDto, LOCALSEND_PROTOCOL_VERSION, LocalSendInfoDto,
    MAX_OFFER_FILES, MAX_OFFER_TOTAL_BYTES, MAX_TEXT_SNIPPET_BYTES, OutgoingFileItem, PeerDevice,
    PrepareUploadRequestDto, PrepareUploadResponseDto, ReceiveMode, TransferDirection,
    TransferHistoryEntry, TransferOutcome, constant_time_eq, constant_time_hash_eq,
    ensure_private_or_safe_dir, finalize_unique_dest_file, is_valid_sha256_hex, now_epoch_secs,
    random_hex, sanitize_alias, sanitize_display_text, sanitize_display_text_capped,
    sanitize_multiline_text, sanitize_received_filename,
};
use crate::tls::{TlsIdentity, build_client_config_with_identity, build_server_config};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_JSON_BODY_BYTES: usize = 512 * 1024;
const MAX_CONCURRENT_CONNS: usize = 16;
const MAX_ACTIVE_SESSIONS: usize = 16;
const MAX_SESSIONS_PER_IP: usize = 2;
const MAX_PIN_TRACKED_IPS: usize = 256;
const PIN_MAX_FAILURES: u32 = 5;
const PIN_LOCKOUT_SECS: u64 = 60;
const HEADER_DEADLINE_SECS: u64 = 10;
const SESSION_TTL_SECS: u64 = 600;
const OFFER_DECISION_TIMEOUT_SECS: u64 = 60;
const IO_BUF_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferDecision {
    Accept,
    Decline,
}

#[derive(Debug)]
pub struct IncomingOffer {
    pub offer_id: String,
    pub sender_alias: String,
    pub sender_ip: String,
    pub sender_fingerprint: String,
    pub files: Vec<FileDto>,
    pub total_bytes: u64,
    pub text_preview: Option<String>,
    pub reply_tx: mpsc::SyncSender<OfferDecision>,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub session_id: String,
    pub direction: TransferDirection,
    pub peer_alias: String,
    pub current_file: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_per_sec: f64,
}

#[derive(Debug)]
pub enum ServerEvent {
    PeerRegistered(PeerDevice),
    IncomingOffer(IncomingOffer),
    Progress(TransferProgress),
    ClearProgress(String),
    Completed(TransferHistoryEntry),
    StatusNote(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    PinRequired,
    Declined,
    Canceled,
    Protocol(String),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PinRequired => write!(f, "PIN required by recipient"),
            Self::Declined => write!(f, "Transfer declined by recipient"),
            Self::Canceled => write!(f, "Transfer canceled"),
            Self::Protocol(s) => write!(f, "{s}"),
        }
    }
}

#[derive(Debug, Clone)]
struct PendingFileSlot {
    dto: FileDto,
    token: String,
    in_progress: bool,
    completed: bool,
    saved_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy)]
struct PinAttemptState {
    failures: u32,
    locked_until: Option<Instant>,
    last_attempt: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinCheckResult {
    Ok,
    Invalid,
    RateLimited,
}

#[derive(Debug)]
struct ActiveSession {
    peer_alias: String,
    peer_ip: String,
    download_dir: PathBuf,
    total_bytes: u64,
    bytes_received: u64,
    created_at: Instant,
    files: HashMap<String, PendingFileSlot>,
    canceled: bool,
}

struct CreatedSession {
    session_id: String,
    tokens: BTreeMap<String, String>,
}

struct UploadGrant {
    file_dto: FileDto,
    download_dir: PathBuf,
    peer_alias: String,
    prior_bytes: u64,
    total_bytes: u64,
    completed_files: usize,
    total_files: usize,
}

enum FinishUploadOutcome {
    Committed(Option<TransferHistoryEntry>),
    SessionGone,
}

enum CoordMsg {
    UpdateSettings(DropSettings),
    GetSettings(mpsc::SyncSender<DropSettings>),
    CheckPin {
        peer_ip: String,
        supplied: String,
        reply: mpsc::SyncSender<PinCheckResult>,
    },
    CreateSession {
        peer_alias: String,
        peer_ip: String,
        files: Vec<FileDto>,
        reply: mpsc::SyncSender<Result<CreatedSession, String>>,
    },
    BeginUpload {
        session_id: String,
        file_id: String,
        token: String,
        reply: mpsc::SyncSender<Result<UploadGrant, u16>>,
    },
    AbortUpload {
        session_id: String,
        file_id: String,
    },
    FinishUpload {
        session_id: String,
        file_id: String,
        bytes: u64,
        saved_path: Option<PathBuf>,
        text_preview: Option<String>,
        reply: mpsc::SyncSender<FinishUploadOutcome>,
    },
    CancelSession {
        session_id: String,
        reply: mpsc::SyncSender<bool>,
    },
    Stop,
}

fn spawn_session_coordinator(initial: DropSettings) -> mpsc::Sender<CoordMsg> {
    let (tx, rx) = mpsc::channel::<CoordMsg>();
    let _ = std::thread::Builder::new()
        .name("renku-drop-coord".to_string())
        .spawn(move || {
            let mut settings = initial;
            let mut sessions: HashMap<String, ActiveSession> = HashMap::new();
            let mut pin_attempts: HashMap<String, PinAttemptState> = HashMap::new();
            while let Ok(msg) = rx.recv() {
                // Prune expired sessions and stale PIN tracking entries
                sessions.retain(|_, s| s.created_at.elapsed().as_secs() < SESSION_TTL_SECS);
                pin_attempts.retain(|_, st| st.last_attempt.elapsed().as_secs() < 300);
                match msg {
                    CoordMsg::UpdateSettings(s) => {
                        settings = s.sanitized();
                    }
                    CoordMsg::GetSettings(reply) => {
                        let _ = reply.send(settings.clone());
                    }
                    CoordMsg::CheckPin {
                        peer_ip,
                        supplied,
                        reply,
                    } => {
                        let Some(ref expected) = settings.pin else {
                            let _ = reply.send(PinCheckResult::Ok);
                            continue;
                        };
                        let now = Instant::now();
                        if let Some(st) = pin_attempts.get(&peer_ip)
                            && let Some(until) = st.locked_until
                            && now < until
                        {
                            let _ = reply.send(PinCheckResult::RateLimited);
                            continue;
                        }
                        if constant_time_hash_eq(expected, &supplied) {
                            pin_attempts.remove(&peer_ip);
                            let _ = reply.send(PinCheckResult::Ok);
                        } else {
                            if pin_attempts.len() >= MAX_PIN_TRACKED_IPS
                                && !pin_attempts.contains_key(&peer_ip)
                                && let Some(oldest_k) = pin_attempts
                                    .iter()
                                    .min_by_key(|(_, v)| v.last_attempt)
                                    .map(|(k, _)| k.clone())
                            {
                                pin_attempts.remove(&oldest_k);
                            }
                            let entry = pin_attempts.entry(peer_ip).or_insert(PinAttemptState {
                                failures: 0,
                                locked_until: None,
                                last_attempt: now,
                            });
                            entry.failures = entry.failures.saturating_add(1);
                            entry.last_attempt = now;
                            if entry.failures >= PIN_MAX_FAILURES {
                                entry.locked_until =
                                    Some(now + Duration::from_secs(PIN_LOCKOUT_SECS));
                                entry.failures = 0;
                                let _ = reply.send(PinCheckResult::RateLimited);
                            } else {
                                let _ = reply.send(PinCheckResult::Invalid);
                            }
                        }
                    }
                    CoordMsg::CreateSession {
                        peer_alias,
                        peer_ip,
                        files,
                        reply,
                    } => {
                        let ip_sessions =
                            sessions.values().filter(|s| s.peer_ip == peer_ip).count();
                        if sessions.len() >= MAX_ACTIVE_SESSIONS
                            || ip_sessions >= MAX_SESSIONS_PER_IP
                        {
                            let _ = reply.send(Err("too many active transfer sessions".into()));
                            continue;
                        }
                        let Ok(session_id) = random_hex(16) else {
                            let _ = reply.send(Err("CSPRNG failure".into()));
                            continue;
                        };
                        let mut token_map = BTreeMap::new();
                        let mut file_slots = HashMap::new();
                        let mut total_bytes = 0u64;
                        let mut ok = true;
                        for f in files {
                            let Ok(tok) = random_hex(16) else {
                                ok = false;
                                break;
                            };
                            total_bytes = total_bytes.saturating_add(f.size);
                            token_map.insert(f.id.clone(), tok.clone());
                            file_slots.insert(
                                f.id.clone(),
                                PendingFileSlot {
                                    dto: f,
                                    token: tok,
                                    in_progress: false,
                                    completed: false,
                                    saved_path: None,
                                },
                            );
                        }
                        if !ok {
                            let _ = reply.send(Err("CSPRNG failure".into()));
                            continue;
                        }
                        sessions.insert(
                            session_id.clone(),
                            ActiveSession {
                                peer_alias,
                                peer_ip,
                                download_dir: settings.download_dir.clone(),
                                total_bytes,
                                bytes_received: 0,
                                created_at: Instant::now(),
                                files: file_slots,
                                canceled: false,
                            },
                        );
                        let _ = reply.send(Ok(CreatedSession {
                            session_id,
                            tokens: token_map,
                        }));
                    }
                    CoordMsg::BeginUpload {
                        session_id,
                        file_id,
                        token,
                        reply,
                    } => {
                        let Some(sess) = sessions.get_mut(&session_id) else {
                            let _ = reply.send(Err(403));
                            continue;
                        };
                        if sess.canceled {
                            let _ = reply.send(Err(403));
                            continue;
                        }
                        let download_dir = sess.download_dir.clone();
                        let peer_alias = sess.peer_alias.clone();
                        let prior_bytes = sess.bytes_received;
                        let total_bytes = sess.total_bytes;
                        let completed_files = sess.files.values().filter(|s| s.completed).count();
                        let total_files = sess.files.len();
                        let Some(slot) = sess.files.get_mut(&file_id) else {
                            let _ = reply.send(Err(400));
                            continue;
                        };
                        if slot.completed
                            || slot.in_progress
                            || !constant_time_eq(slot.token.as_bytes(), token.as_bytes())
                        {
                            let _ = reply.send(Err(403));
                            continue;
                        }
                        slot.in_progress = true;
                        let _ = reply.send(Ok(UploadGrant {
                            file_dto: slot.dto.clone(),
                            download_dir,
                            peer_alias,
                            prior_bytes,
                            total_bytes,
                            completed_files,
                            total_files,
                        }));
                    }
                    CoordMsg::AbortUpload {
                        session_id,
                        file_id,
                    } => {
                        if let Some(sess) = sessions.get_mut(&session_id)
                            && let Some(slot) = sess.files.get_mut(&file_id)
                        {
                            slot.in_progress = false;
                        }
                    }
                    CoordMsg::FinishUpload {
                        session_id,
                        file_id,
                        bytes,
                        saved_path,
                        text_preview,
                        reply,
                    } => {
                        let mut outcome = FinishUploadOutcome::SessionGone;
                        let mut remove_session = false;
                        if let Some(sess) = sessions.get_mut(&session_id)
                            && !sess.canceled
                        {
                            if let Some(slot) = sess.files.get_mut(&file_id) {
                                slot.in_progress = false;
                                slot.completed = true;
                                slot.saved_path = saved_path;
                                sess.bytes_received = sess.bytes_received.saturating_add(bytes);
                            }
                            let mut finished_entry = None;
                            if sess.files.values().all(|s| s.completed) {
                                remove_session = true;
                                let saved_paths: Vec<PathBuf> = sess
                                    .files
                                    .values()
                                    .filter_map(|s| s.saved_path.clone())
                                    .collect();
                                let count = sess.files.len();
                                let summary = if let Some(ref txt) = text_preview {
                                    let single = sanitize_display_text(txt);
                                    if single.chars().count() > 64 {
                                        let mut p: String = single.chars().take(63).collect();
                                        p.push('…');
                                        p
                                    } else {
                                        single
                                    }
                                } else if count == 1 {
                                    sess.files
                                        .values()
                                        .next()
                                        .map(|s| sanitize_received_filename(&s.dto.file_name))
                                        .unwrap_or_else(|| "file".into())
                                } else {
                                    format!("{count} files")
                                };
                                finished_entry = Some(TransferHistoryEntry {
                                    id: session_id.clone(),
                                    direction: TransferDirection::Received,
                                    outcome: TransferOutcome::Completed,
                                    peer_alias: sess.peer_alias.clone(),
                                    peer_ip: sess.peer_ip.clone(),
                                    summary,
                                    file_count: count,
                                    total_bytes: sess.bytes_received.max(sess.total_bytes),
                                    saved_paths,
                                    text_preview,
                                    timestamp_epoch: now_epoch_secs(),
                                });
                            }
                            outcome = FinishUploadOutcome::Committed(finished_entry);
                        }
                        if remove_session {
                            sessions.remove(&session_id);
                        }
                        let _ = reply.send(outcome);
                    }
                    CoordMsg::CancelSession { session_id, reply } => {
                        let removed = sessions.remove(&session_id).is_some();
                        let _ = reply.send(removed);
                    }
                    CoordMsg::Stop => break,
                }
            }
        });
    tx
}

pub struct DropServerHandle {
    pub local_addr: SocketAddr,
    pub fingerprint: String,
    pub use_https: bool,
    coord_tx: mpsc::Sender<CoordMsg>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<std::thread::JoinHandle<()>>,
}

impl DropServerHandle {
    pub fn update_settings(&self, settings: DropSettings) {
        let _ = self.coord_tx.send(CoordMsg::UpdateSettings(settings));
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.coord_tx.send(CoordMsg::Stop);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DropServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn start_drop_server(
    bind_addr: SocketAddr,
    identity: TlsIdentity,
    initial_settings: DropSettings,
    use_https: bool,
    event_tx: mpsc::SyncSender<ServerEvent>,
) -> Result<DropServerHandle, String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind Drop server on {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read Drop server addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set nonblocking listener: {e}"))?;

    let tls_cfg = if use_https {
        Some(build_server_config(&identity)?)
    } else {
        None
    };
    let fingerprint = identity.fingerprint.clone();
    let coord_tx = spawn_session_coordinator(initial_settings);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let fp_clone = fingerprint.clone();
    let coord_clone = coord_tx.clone();

    let accept_thread = std::thread::Builder::new()
        .name("renku-drop-server".to_string())
        .spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer_addr)) => {
                        if active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                            drop(stream);
                            continue;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                        active_conns.fetch_add(1, Ordering::SeqCst);
                        let guard = ConnGuard(Arc::clone(&active_conns));
                        let tls = tls_cfg.clone();
                        let fp = fp_clone.clone();
                        let ctx = coord_clone.clone();
                        let etx = event_tx.clone();
                        let _ = std::thread::Builder::new()
                            .name("renku-drop-conn".to_string())
                            .spawn(move || {
                                let _guard = guard;
                                handle_connection(stream, peer_addr, tls, &fp, &ctx, &etx);
                            });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        })
        .map_err(|e| format!("failed to spawn Drop server thread: {e}"))?;

    Ok(DropServerHandle {
        local_addr,
        fingerprint,
        use_https,
        coord_tx,
        stop,
        accept_thread: Some(accept_thread),
    })
}

fn graceful_close_tcp(mut sock: TcpStream) {
    let _ = sock.shutdown(std::net::Shutdown::Write);
    // Drain any unread inbound request body bytes (bounded) before closing so
    // the OS does not emit a TCP RST on early 401/429/400 rejections.
    let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
    let mut drain = [0u8; 4096];
    let mut drained = 0usize;
    while drained < 64 * 1024 {
        match sock.read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}

fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    tls_cfg: Option<Arc<ServerConfig>>,
    fingerprint: &str,
    coord_tx: &mpsc::Sender<CoordMsg>,
    event_tx: &mpsc::SyncSender<ServerEvent>,
) {
    if let Some(cfg) = tls_cfg {
        let Ok(conn) = ServerConnection::new(cfg) else {
            return;
        };
        let mut tls_stream = StreamOwned::new(conn, stream);
        let _ = serve_http_request(&mut tls_stream, peer_addr, fingerprint, coord_tx, event_tx);
        tls_stream.conn.send_close_notify();
        let _ = tls_stream.flush();
        graceful_close_tcp(tls_stream.sock);
    } else {
        let mut plain = stream;
        let _ = serve_http_request(&mut plain, peer_addr, fingerprint, coord_tx, event_tx);
        let _ = plain.flush();
        graceful_close_tcp(plain);
    }
}

struct HttpRequestHead {
    method: String,
    path: String,
    query: HashMap<String, String>,
    content_length: Option<u64>,
    chunked: bool,
    expect_continue: bool,
}

fn read_http_head<R: Read>(reader: &mut BufReader<R>) -> Result<HttpRequestHead, String> {
    let deadline = Instant::now() + Duration::from_secs(HEADER_DEADLINE_SECS);
    let mut header_bytes = 0usize;
    let mut req_line = String::new();
    let n = read_bounded_line(reader, &mut req_line, 4096)?;
    if n == 0 {
        return Err("empty request".into());
    }
    header_bytes += n;
    let mut parts = req_line.trim_end_matches(['\r', '\n']).split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_string();
    let target = parts.next().ok_or("missing target")?;
    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let query = raw_query.map(parse_query_string).unwrap_or_default();

    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut expect_continue = false;
    loop {
        if Instant::now() > deadline {
            return Err("header timeout".into());
        }
        let mut line = String::new();
        let read_n = read_bounded_line(reader, &mut line, 4096)?;
        if read_n == 0 {
            return Err("unexpected EOF in headers".into());
        }
        header_bytes += read_n;
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err("HTTP headers too large".into());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                let parsed = vl.parse::<u64>().map_err(|_| "invalid Content-Length")?;
                if content_length.is_some() {
                    return Err("duplicate Content-Length".into());
                }
                content_length = Some(parsed);
            } else if kl == "transfer-encoding" {
                if vl.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else {
                    return Err("unsupported Transfer-Encoding".into());
                }
            } else if kl == "expect" && vl.eq_ignore_ascii_case("100-continue") {
                expect_continue = true;
            }
        }
    }
    if chunked && content_length.is_some() {
        return Err("conflicting Transfer-Encoding and Content-Length".into());
    }

    Ok(HttpRequestHead {
        method,
        path: raw_path.to_string(),
        query,
        content_length,
        chunked,
        expect_continue,
    })
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    limit: usize,
) -> Result<usize, String> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("read error: {e}"))?;
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > limit {
                return Err("line exceeded limit".into());
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            total += take;
            break;
        }
        let take = avail.len();
        if total + take > limit {
            return Err("line exceeded limit".into());
        }
        buf.extend_from_slice(avail);
        reader.consume(take);
        total += take;
    }
    *out = String::from_utf8(buf).map_err(|_| "invalid UTF-8 in HTTP header")?;
    Ok(total)
}

fn read_body_to_vec<R: BufRead>(
    reader: &mut R,
    head: &HttpRequestHead,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if head.chunked {
        stream_chunked_body(reader, max_bytes as u64, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })?;
        return Ok(out);
    }
    let len = head.content_length.unwrap_or(0);
    if len > max_bytes as u64 {
        return Err("request body too large".into());
    }
    out.resize(len as usize, 0);
    reader
        .read_exact(&mut out)
        .map_err(|e| format!("failed reading body: {e}"))?;
    Ok(out)
}

fn stream_chunked_body<R: BufRead, F: FnMut(&[u8]) -> Result<(), String>>(
    reader: &mut R,
    max_bytes: u64,
    mut sink: F,
) -> Result<u64, String> {
    let mut total = 0u64;
    let mut buf = vec![0u8; IO_BUF_SIZE];
    loop {
        let mut size_line = String::new();
        let n = read_bounded_line(reader, &mut size_line, 256)?;
        if n == 0 {
            return Err("unexpected EOF in chunked body".into());
        }
        let hex_part = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = u64::from_str_radix(hex_part, 16).map_err(|_| "invalid chunk size")?;
        if chunk_len == 0 {
            // Drain bounded trailing headers until empty line
            let mut trailer_bytes = 0usize;
            loop {
                let mut trailer = String::new();
                let tn = read_bounded_line(reader, &mut trailer, 1024)?;
                if tn == 0 {
                    return Err("unexpected EOF in chunked trailer".into());
                }
                trailer_bytes += tn;
                if trailer_bytes > 4096 {
                    return Err("chunked trailers too large".into());
                }
                if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            break;
        }
        if chunk_len > max_bytes.saturating_sub(total) {
            return Err("upload exceeded size limit".into());
        }
        let mut rem = chunk_len;
        while rem > 0 {
            let to_read = usize::try_from(rem.min(buf.len() as u64)).unwrap_or(buf.len());
            reader
                .read_exact(&mut buf[..to_read])
                .map_err(|e| format!("chunk read failed: {e}"))?;
            total = total.saturating_add(to_read as u64);
            sink(&buf[..to_read])?;
            rem -= to_read as u64;
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("missing chunk CRLF: {e}"))?;
        if crlf != *b"\r\n" {
            return Err("invalid chunk terminator".into());
        }
    }
    Ok(total)
}

fn stream_fixed_body<R: Read, F: FnMut(&[u8]) -> Result<(), String>>(
    reader: &mut R,
    expected_len: u64,
    max_bytes: u64,
    mut sink: F,
) -> Result<u64, String> {
    if expected_len > max_bytes {
        return Err("upload exceeded size limit".into());
    }
    let mut rem = expected_len;
    let mut total = 0u64;
    let mut buf = vec![0u8; IO_BUF_SIZE];
    while rem > 0 {
        let to_read = usize::try_from(rem.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = reader
            .read(&mut buf[..to_read])
            .map_err(|e| format!("upload stream read failed: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF during upload".into());
        }
        total += n as u64;
        rem -= n as u64;
        sink(&buf[..n])?;
    }
    Ok(total)
}

fn write_http_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(), String> {
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        header.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    header.push_str("\r\n");
    let mut response = Vec::with_capacity(header.len() + body.len());
    response.extend_from_slice(header.as_bytes());
    response.extend_from_slice(body);
    writer
        .write_all(&response)
        .map_err(|e| format!("write response failed: {e}"))?;
    let _ = writer.flush();
    Ok(())
}

fn fetch_settings(coord_tx: &mpsc::Sender<CoordMsg>) -> DropSettings {
    let (tx, rx) = mpsc::sync_channel(1);
    if coord_tx.send(CoordMsg::GetSettings(tx)).is_ok()
        && let Ok(s) = rx.recv_timeout(Duration::from_secs(2))
    {
        return s;
    }
    DropSettings::default()
}

fn local_info_dto(settings: &DropSettings, fingerprint: &str) -> LocalSendInfoDto {
    LocalSendInfoDto {
        alias: settings.alias.clone(),
        version: LOCALSEND_PROTOCOL_VERSION.to_string(),
        device_model: Some("RenkuOS".to_string()),
        device_type: Some("desktop".to_string()),
        fingerprint: fingerprint.to_string(),
        port: None,
        protocol: None,
        download: false,
    }
}

struct RemotePeerMeta<'a> {
    alias: &'a str,
    version: &'a str,
    device_model: Option<&'a str>,
    device_type: Option<&'a str>,
    fingerprint: &'a str,
}

fn build_remote_peer(
    meta: RemotePeerMeta<'_>,
    ip: String,
    port: u16,
    protocol: String,
    own_fingerprint: &str,
) -> Option<PeerDevice> {
    let fp = sanitize_display_text_capped(meta.fingerprint, 128);
    if fp.is_empty() || fp.eq_ignore_ascii_case(own_fingerprint) || port == 0 {
        return None;
    }
    let alias = {
        let a = sanitize_alias(meta.alias);
        if a.is_empty() { ip.clone() } else { a }
    };
    Some(PeerDevice {
        alias,
        version: sanitize_display_text_capped(meta.version, 16),
        device_model: meta
            .device_model
            .map(|s| sanitize_display_text_capped(s, 64))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Device".into()),
        device_type: meta
            .device_type
            .map(|s| sanitize_display_text_capped(s, 24))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "desktop".into()),
        fingerprint: fp,
        ip,
        port,
        protocol,
        last_seen_epoch: now_epoch_secs(),
    })
}

fn serve_http_request<S: Read + Write>(
    stream: &mut S,
    peer_addr: SocketAddr,
    fingerprint: &str,
    coord_tx: &mpsc::Sender<CoordMsg>,
    event_tx: &mpsc::SyncSender<ServerEvent>,
) -> Result<(), String> {
    let mut reader = BufReader::new(stream);
    let head = read_http_head(&mut reader)?;

    match (head.method.as_str(), head.path.as_str()) {
        ("GET", "/api/localsend/v2/info") => {
            let settings = fetch_settings(coord_tx);
            let body = serde_json::to_vec(&local_info_dto(&settings, fingerprint))
                .map_err(|e| format!("json error: {e}"))?;
            write_http_response(
                reader.get_mut(),
                200,
                "OK",
                Some("application/json"),
                &body,
            )
        }
        ("POST", "/api/localsend/v2/register") => {
            let body = read_body_to_vec(&mut reader, &head, 16 * 1024)?;
            if let Ok(dto) = serde_json::from_slice::<crate::model::AnnouncementDto>(&body)
                && let Some(peer) = build_remote_peer(
                    RemotePeerMeta {
                        alias: &dto.alias,
                        version: &dto.version,
                        device_model: dto.device_model.as_deref(),
                        device_type: dto.device_type.as_deref(),
                        fingerprint: &dto.fingerprint,
                    },
                    peer_addr.ip().to_string(),
                    dto.port,
                    if dto.protocol.eq_ignore_ascii_case("http") {
                        "http".into()
                    } else {
                        "https".into()
                    },
                    fingerprint,
                )
            {
                let _ = event_tx.try_send(ServerEvent::PeerRegistered(peer));
            }
            let settings = fetch_settings(coord_tx);
            let resp = serde_json::to_vec(&local_info_dto(&settings, fingerprint))
                .map_err(|e| format!("json error: {e}"))?;
            write_http_response(
                reader.get_mut(),
                200,
                "OK",
                Some("application/json"),
                &resp,
            )
        }
        ("POST", "/api/localsend/v2/prepare-upload") => {
            let settings = fetch_settings(coord_tx);
            if settings.receive_mode == ReceiveMode::Off {
                return write_http_response(
                    reader.get_mut(),
                    403,
                    "Forbidden",
                    Some("application/json"),
                    br#"{"message":"Receiving is disabled"}"#,
                );
            }
            if settings.pin.is_some() {
                let supplied = head.query.get("pin").cloned().unwrap_or_default();
                let (ptx, prx) = mpsc::sync_channel(1);
                let _ = coord_tx.send(CoordMsg::CheckPin {
                    peer_ip: peer_addr.ip().to_string(),
                    supplied,
                    reply: ptx,
                });
                match prx.recv_timeout(Duration::from_secs(2)) {
                    Ok(PinCheckResult::Ok) => {}
                    Ok(PinCheckResult::RateLimited) => {
                        return write_http_response(
                            reader.get_mut(),
                            429,
                            "Too Many Requests",
                            Some("application/json"),
                            br#"{"message":"Too many PIN attempts"}"#,
                        );
                    }
                    _ => {
                        return write_http_response(
                            reader.get_mut(),
                            401,
                            "Unauthorized",
                            Some("application/json"),
                            br#"{"message":"Invalid PIN"}"#,
                        );
                    }
                }
            }
            let body = read_body_to_vec(&mut reader, &head, MAX_JSON_BODY_BYTES)?;
            let req: PrepareUploadRequestDto = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(_) => {
                    return write_http_response(
                        reader.get_mut(),
                        400,
                        "Bad Request",
                        Some("application/json"),
                        br#"{"message":"Invalid JSON"}"#,
                    );
                }
            };
            if req.files.is_empty() || req.files.len() > MAX_OFFER_FILES {
                return write_http_response(
                    reader.get_mut(),
                    400,
                    "Bad Request",
                    Some("application/json"),
                    br#"{"message":"Invalid file count"}"#,
                );
            }
            let mut total_bytes = 0u64;
            let mut seen_ids = HashSet::with_capacity(req.files.len());
            let mut file_list = Vec::with_capacity(req.files.len());
            for (key_id, mut dto) in req.files {
                if dto.id.is_empty() {
                    dto.id = key_id;
                }
                if !seen_ids.insert(dto.id.clone()) {
                    return write_http_response(
                        reader.get_mut(),
                        400,
                        "Bad Request",
                        Some("application/json"),
                        br#"{"message":"Duplicate file ID"}"#,
                    );
                }
                dto.file_name = sanitize_received_filename(&dto.file_name);
                total_bytes = total_bytes.saturating_add(dto.size);
                if total_bytes > MAX_OFFER_TOTAL_BYTES {
                    return write_http_response(
                        reader.get_mut(),
                        400,
                        "Bad Request",
                        Some("application/json"),
                        br#"{"message":"Transfer exceeds size cap"}"#,
                    );
                }
                file_list.push(dto);
            }

            let sender_alias = {
                let a = sanitize_alias(&req.info.alias);
                if a.is_empty() {
                    peer_addr.ip().to_string()
                } else {
                    a
                }
            };
            let sender_ip = peer_addr.ip().to_string();
            let sender_fp = sanitize_display_text_capped(&req.info.fingerprint, 128);

            // Only take the 204 inline-text fast-path if the preview covers the ENTIRE payload
            // (real .txt file transfers may carry a truncated preview and still need /upload!).
            let inline_text = if file_list.len() == 1
                && file_list[0]
                    .file_type
                    .split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/plain"))
                && let Some(ref prev) = file_list[0].preview
                && prev.len() <= MAX_TEXT_SNIPPET_BYTES
                && prev.len() as u64 == file_list[0].size
            {
                Some(sanitize_multiline_text(prev))
            } else {
                None
            };

            if settings.receive_mode == ReceiveMode::AskFirst {
                let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                let offer_id = random_hex(8).unwrap_or_else(|_| "offer".into());
                let offer = IncomingOffer {
                    offer_id,
                    sender_alias: sender_alias.clone(),
                    sender_ip: sender_ip.clone(),
                    sender_fingerprint: sender_fp.clone(),
                    files: file_list.clone(),
                    total_bytes,
                    text_preview: inline_text.clone(),
                    reply_tx,
                };
                if event_tx.send(ServerEvent::IncomingOffer(offer)).is_err() {
                    return write_http_response(
                        reader.get_mut(),
                        403,
                        "Forbidden",
                        Some("application/json"),
                        br#"{"message":"Receiver unavailable"}"#,
                    );
                }
                let decision = reply_rx
                    .recv_timeout(Duration::from_secs(OFFER_DECISION_TIMEOUT_SECS))
                    .unwrap_or(OfferDecision::Decline);
                if decision != OfferDecision::Accept {
                    let _ = event_tx.send(ServerEvent::Completed(TransferHistoryEntry {
                        id: random_hex(8).unwrap_or_else(|_| "declined".into()),
                        direction: TransferDirection::Received,
                        outcome: TransferOutcome::Declined,
                        peer_alias: sender_alias,
                        peer_ip: sender_ip,
                        summary: format!("{} file(s)", file_list.len()),
                        file_count: file_list.len(),
                        total_bytes,
                        saved_paths: Vec::new(),
                        text_preview: None,
                        timestamp_epoch: now_epoch_secs(),
                    }));
                    return write_http_response(
                        reader.get_mut(),
                        403,
                        "Forbidden",
                        Some("application/json"),
                        br#"{"message":"Declined by user"}"#,
                    );
                }
            }

            // Post-validation & post-consent: auto-register verified HTTPS peers with valid
            // SHA-256 fingerprint and explicit unprivileged port so accepted senders appear
            // in Nearby Devices without enabling unauthenticated MAX_PEERS DoS or HTTP downgrade.
            let sender_is_https = !req
                .info
                .protocol
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("http"));
            if sender_is_https
                && is_valid_sha256_hex(&sender_fp)
                && let Some(sender_port) = req.info.port.filter(|&p| p >= 1024)
                && let Some(peer) = build_remote_peer(
                    RemotePeerMeta {
                        alias: &req.info.alias,
                        version: &req.info.version,
                        device_model: req.info.device_model.as_deref(),
                        device_type: req.info.device_type.as_deref(),
                        fingerprint: &sender_fp,
                    },
                    sender_ip.clone(),
                    sender_port,
                    "https".into(),
                    fingerprint,
                )
            {
                let _ = event_tx.try_send(ServerEvent::PeerRegistered(peer));
            }

            // If pure inline text message with preview, LocalSend protocol returns 204 (no upload needed)!
            if let Some(txt) = inline_text {
                let single = sanitize_display_text(&txt);
                let summary = if single.chars().count() > 64 {
                    let mut p: String = single.chars().take(63).collect();
                    p.push('…');
                    p
                } else {
                    single
                };
                let _ = event_tx.send(ServerEvent::Completed(TransferHistoryEntry {
                    id: random_hex(8).unwrap_or_else(|_| "text".into()),
                    direction: TransferDirection::Received,
                    outcome: TransferOutcome::Completed,
                    peer_alias: sender_alias,
                    peer_ip: sender_ip,
                    summary,
                    file_count: 1,
                    total_bytes: txt.len() as u64,
                    saved_paths: Vec::new(),
                    text_preview: Some(txt),
                    timestamp_epoch: now_epoch_secs(),
                }));
                return write_http_response(reader.get_mut(), 204, "No Content", None, b"");
            }

            let (tx, rx) = mpsc::sync_channel(1);
            let _ = coord_tx.send(CoordMsg::CreateSession {
                peer_alias: sender_alias,
                peer_ip: sender_ip,
                files: file_list,
                reply: tx,
            });
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(created)) => {
                    let sid = created.session_id.clone();
                    let resp = serde_json::to_vec(&PrepareUploadResponseDto {
                        session_id: created.session_id,
                        files: created.tokens,
                    })
                    .map_err(|e| format!("json error: {e}"))?;
                    let res = write_http_response(
                        reader.get_mut(),
                        200,
                        "OK",
                        Some("application/json"),
                        &resp,
                    );
                    if res.is_err() {
                        let (ctx, crx) = mpsc::sync_channel(1);
                        let _ = coord_tx.send(CoordMsg::CancelSession {
                            session_id: sid,
                            reply: ctx,
                        });
                        let _ = crx.recv_timeout(Duration::from_secs(1));
                    }
                    res
                }
                _ => write_http_response(
                    reader.get_mut(),
                    500,
                    "Internal Server Error",
                    Some("application/json"),
                    br#"{"message":"Failed to initialize session"}"#,
                ),
            }
        }
        ("POST", "/api/localsend/v2/upload") => {
            let session_id = head.query.get("sessionId").cloned().unwrap_or_default();
            let file_id = head.query.get("fileId").cloned().unwrap_or_default();
            let token = head.query.get("token").cloned().unwrap_or_default();
            if session_id.is_empty() || file_id.is_empty() || token.is_empty() {
                return write_http_response(
                    reader.get_mut(),
                    400,
                    "Bad Request",
                    Some("application/json"),
                    br#"{"message":"Missing upload parameters"}"#,
                );
            }
            let (tx, rx) = mpsc::sync_channel(1);
            let _ = coord_tx.send(CoordMsg::BeginUpload {
                session_id: session_id.clone(),
                file_id: file_id.clone(),
                token,
                reply: tx,
            });
            let UploadGrant {
                file_dto,
                download_dir,
                peer_alias,
                prior_bytes,
                total_bytes,
                completed_files,
                total_files,
            } = match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(info)) => info,
                Ok(Err(code)) => {
                    let reason = if code == 403 { "Forbidden" } else { "Bad Request" };
                    return write_http_response(
                        reader.get_mut(),
                        code,
                        reason,
                        Some("application/json"),
                        br#"{"message":"Invalid session or token"}"#,
                    );
                }
                Err(_) => {
                    return write_http_response(
                        reader.get_mut(),
                        500,
                        "Internal Server Error",
                        None,
                        b"",
                    );
                }
            };

            if head.expect_continue {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .and_then(|()| reader.get_mut().flush());
            }

            let safe_name = sanitize_received_filename(&file_dto.file_name);
            let abort_upload = |ctx: &mpsc::Sender<CoordMsg>,
                                etx: &mpsc::SyncSender<ServerEvent>,
                                sid: &str,
                                fid: &str| {
                let _ = ctx.send(CoordMsg::AbortUpload {
                    session_id: sid.to_string(),
                    file_id: fid.to_string(),
                });
                let _ = etx.try_send(ServerEvent::ClearProgress(sid.to_string()));
            };
            if ensure_private_or_safe_dir(&download_dir, false).is_err() {
                abort_upload(coord_tx, event_tx, &session_id, &file_id);
                return write_http_response(
                    reader.get_mut(),
                    500,
                    "Internal Server Error",
                    Some("application/json"),
                    br#"{"message":"Destination directory unavailable"}"#,
                );
            }
            let tmp_name = format!(
                ".renku-drop-{}.part",
                random_hex(8).unwrap_or_else(|_| format!("{}", std::process::id()))
            );
            let tmp_path = download_dir.join(tmp_name);
            let mut out_file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&tmp_path)
            {
                Ok(f) => f,
                Err(_) => {
                    abort_upload(coord_tx, event_tx, &session_id, &file_id);
                    return write_http_response(
                        reader.get_mut(),
                        500,
                        "Internal Server Error",
                        Some("application/json"),
                        br#"{"message":"Failed to stage upload"}"#,
                    );
                }
            };

            let started = Instant::now();
            let mut last_emit = Instant::now();
            let mut file_bytes = 0u64;
            let mut hasher = Sha256::new();
            let max_file_limit = file_dto.size.min(MAX_OFFER_TOTAL_BYTES);

            let stream_res = {
                let write_chunk = |chunk: &[u8]| -> Result<(), String> {
                    out_file
                        .write_all(chunk)
                        .map_err(|_| "disk write failed".to_string())?;
                    hasher.update(chunk);
                    file_bytes = file_bytes.saturating_add(chunk.len() as u64);
                    if last_emit.elapsed() >= Duration::from_millis(80) {
                        let elapsed = started.elapsed().as_secs_f64().max(0.001);
                        let _ = event_tx.try_send(ServerEvent::Progress(TransferProgress {
                            session_id: session_id.clone(),
                            direction: TransferDirection::Received,
                            peer_alias: peer_alias.clone(),
                            current_file: safe_name.clone(),
                            bytes_done: prior_bytes.saturating_add(file_bytes),
                            bytes_total: total_bytes.max(1),
                            files_done: completed_files,
                            files_total: total_files,
                            bytes_per_sec: (file_bytes as f64) / elapsed,
                        }));
                        last_emit = Instant::now();
                    }
                    Ok(())
                };
                if head.chunked {
                    stream_chunked_body(&mut reader, max_file_limit, write_chunk)
                } else if let Some(cl) = head.content_length {
                    stream_fixed_body(&mut reader, cl, max_file_limit, write_chunk)
                } else {
                    Err("missing Content-Length".into())
                }
            };

            if stream_res.is_err() || file_bytes != file_dto.size {
                drop(out_file);
                let _ = std::fs::remove_file(&tmp_path);
                abort_upload(coord_tx, event_tx, &session_id, &file_id);
                return write_http_response(
                    reader.get_mut(),
                    400,
                    "Bad Request",
                    Some("application/json"),
                    br#"{"message":"Upload stream error or size mismatch"}"#,
                );
            }

            let _ = out_file.sync_all();
            drop(out_file);

            // Verify SHA-256 if sender supplied one
            if let Some(ref expected_sha) = file_dto.sha256
                && !expected_sha.is_empty()
            {
                let digest = hasher.finalize();
                let mut actual = String::with_capacity(64);
                for b in digest {
                    use std::fmt::Write;
                    let _ = write!(&mut actual, "{b:02x}");
                }
                if !actual.eq_ignore_ascii_case(expected_sha) {
                    let _ = std::fs::remove_file(&tmp_path);
                    abort_upload(coord_tx, event_tx, &session_id, &file_id);
                    return write_http_response(
                        reader.get_mut(),
                        400,
                        "Bad Request",
                        Some("application/json"),
                        br#"{"message":"SHA-256 checksum mismatch"}"#,
                    );
                }
            }

            let final_path = match finalize_unique_dest_file(&tmp_path, &download_dir, &safe_name) {
                Ok(p) => p,
                Err(_) => {
                    let _ = std::fs::remove_file(&tmp_path);
                    abort_upload(coord_tx, event_tx, &session_id, &file_id);
                    return write_http_response(
                        reader.get_mut(),
                        500,
                        "Internal Server Error",
                        Some("application/json"),
                        br#"{"message":"Failed to save file"}"#,
                    );
                }
            };

            let (ftx, frx) = mpsc::sync_channel(1);
            let _ = coord_tx.send(CoordMsg::FinishUpload {
                session_id: session_id.clone(),
                file_id,
                bytes: file_bytes,
                saved_path: Some(final_path.clone()),
                text_preview: None,
                reply: ftx,
            });
            match frx.recv_timeout(Duration::from_secs(5)) {
                Ok(FinishUploadOutcome::Committed(maybe_entry)) => {
                    if let Some(entry) = maybe_entry {
                        let _ = event_tx.send(ServerEvent::Completed(entry));
                    }
                    write_http_response(reader.get_mut(), 200, "OK", None, b"")
                }
                _ => {
                    // Session was canceled while upload was in flight — roll back committed file!
                    let _ = std::fs::remove_file(&final_path);
                    let _ = event_tx.try_send(ServerEvent::ClearProgress(session_id));
                    write_http_response(
                        reader.get_mut(),
                        403,
                        "Forbidden",
                        Some("application/json"),
                        br#"{"message":"Session canceled"}"#,
                    )
                }
            }
        }
        ("POST", "/api/localsend/v2/cancel") => {
            let session_id = head.query.get("sessionId").cloned().unwrap_or_default();
            let (tx, rx) = mpsc::sync_channel(1);
            let _ = coord_tx.send(CoordMsg::CancelSession {
                session_id: session_id.clone(),
                reply: tx,
            });
            let _ = rx.recv_timeout(Duration::from_secs(2));
            let _ = event_tx.try_send(ServerEvent::ClearProgress(session_id));
            write_http_response(reader.get_mut(), 200, "OK", None, b"")
        }
        _ => write_http_response(reader.get_mut(), 404, "Not Found", None, b""),
    }
}

// --- Client side (probe, send files, send text) ---

enum ClientStream {
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
    Plain(TcpStream),
}

impl ClientStream {
    fn set_read_timeout(&self, dur: Duration) -> Result<(), String> {
        let sock = match self {
            Self::Tls(s) => &s.sock,
            Self::Plain(s) => s,
        };
        sock.set_read_timeout(Some(dur))
            .map_err(|e| format!("failed to set socket read timeout: {e}"))
    }

    fn set_write_timeout(&self, dur: Duration) -> Result<(), String> {
        let sock = match self {
            Self::Tls(s) => &s.sock,
            Self::Plain(s) => s,
        };
        sock.set_write_timeout(Some(dur))
            .map_err(|e| format!("failed to set socket write timeout: {e}"))
    }
}

struct DeadlineReader<'a> {
    stream: &'a mut ClientStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(rem) = self.deadline.checked_duration_since(Instant::now()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "overall response deadline exceeded",
            ));
        };
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "overall response deadline exceeded",
            ));
        }
        self.stream
            .set_read_timeout(rem)
            .map_err(std::io::Error::other)?;
        self.stream.read(buf)
    }
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tls(s) => s.read(buf),
            Self::Plain(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Tls(s) => s.write(buf),
            Self::Plain(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tls(s) => s.flush(),
            Self::Plain(s) => s.flush(),
        }
    }
}

fn connect_peer_durations(
    ip: &str,
    port: u16,
    use_https: bool,
    expected_fp: Option<String>,
    client_identity: Option<&TlsIdentity>,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<(ClientStream, Arc<std::sync::OnceLock<String>>), String> {
    let parsed_ip: IpAddr = ip
        .parse()
        .map_err(|_| format!("invalid IP address '{ip}'"))?;
    let addr = SocketAddr::new(parsed_ip, port);
    let tcp = TcpStream::connect_timeout(&addr, connect_timeout)
        .map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    wrap_client_stream(tcp, use_https, expected_fp, client_identity, io_timeout)
}

fn wrap_client_stream(
    tcp: TcpStream,
    use_https: bool,
    expected_fp: Option<String>,
    client_identity: Option<&TlsIdentity>,
    io_timeout: Duration,
) -> Result<(ClientStream, Arc<std::sync::OnceLock<String>>), String> {
    let clamped = io_timeout.max(Duration::from_millis(50));
    tcp.set_read_timeout(Some(clamped))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    tcp.set_write_timeout(Some(clamped))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    if use_https {
        let (cfg, observed) = build_client_config_with_identity(expected_fp, client_identity)?;
        let sni = ServerName::try_from("localhost").map_err(|_| "invalid SNI")?;
        let conn = ClientConnection::new(cfg, sni)
            .map_err(|e| format!("TLS init error: {e}"))?;
        Ok((ClientStream::Tls(Box::new(StreamOwned::new(conn, tcp))), observed))
    } else {
        Ok((ClientStream::Plain(tcp), Arc::new(std::sync::OnceLock::new())))
    }
}

fn connect_peer_timeout(
    ip: &str,
    port: u16,
    use_https: bool,
    expected_fp: Option<String>,
    client_identity: Option<&TlsIdentity>,
    read_timeout_secs: u64,
) -> Result<(ClientStream, Arc<std::sync::OnceLock<String>>), String> {
    connect_peer_durations(
        ip,
        port,
        use_https,
        expected_fp,
        client_identity,
        Duration::from_secs(5),
        Duration::from_secs(read_timeout_secs),
    )
}

fn connect_peer(
    ip: &str,
    port: u16,
    use_https: bool,
    expected_fp: Option<String>,
    client_identity: Option<&TlsIdentity>,
) -> Result<(ClientStream, Arc<std::sync::OnceLock<String>>), String> {
    connect_peer_timeout(ip, port, use_https, expected_fp, client_identity, 65)
}

fn format_host_header(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn read_http_response(
    stream: &mut ClientStream,
    max_headers: usize,
    max_body: usize,
    deadline: Instant,
) -> Result<HttpResponse, String> {
    let mut dr = DeadlineReader { stream, deadline };
    let mut reader = BufReader::new(&mut dr);
    let mut status_line = String::new();
    let n = read_bounded_line(&mut reader, &mut status_line, 4096)?;
    if n == 0 {
        return Err("empty HTTP response".into());
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("malformed HTTP status line")?;
    let mut content_length = None;
    let mut chunked = false;
    let mut total_hdr = n;
    loop {
        let mut line = String::new();
        let rn = read_bounded_line(&mut reader, &mut line, 4096)?;
        if rn == 0 {
            return Err("unexpected EOF in response headers".into());
        }
        total_hdr += rn;
        if total_hdr > max_headers {
            return Err("response headers too large".into());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                content_length = Some(vl.parse::<u64>().map_err(|_| "invalid Content-Length")?);
            } else if kl == "transfer-encoding" && vl.eq_ignore_ascii_case("chunked") {
                chunked = true;
            }
        }
    }

    let mut body = Vec::new();
    if status == 204 {
        return Ok(HttpResponse { status, body });
    }
    if chunked {
        stream_chunked_body(&mut reader, max_body as u64, |c| {
            body.extend_from_slice(c);
            Ok(())
        })?;
    } else if let Some(cl) = content_length {
        if cl > max_body as u64 {
            return Err("response body exceeded limit".into());
        }
        body.resize(cl as usize, 0);
        reader
            .read_exact(&mut body)
            .map_err(|e| format!("failed reading response body: {e}"))?;
    } else {
        let mut buf = [0u8; 4096];
        loop {
            let remaining_cap = max_body.saturating_sub(body.len());
            if remaining_cap == 0 {
                break;
            }
            let want = buf.len().min(remaining_cap);
            match reader.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(k) => body.extend_from_slice(&buf[..k]),
                Err(e) => return Err(format!("failed reading response body: {e}")),
            }
        }
    }
    Ok(HttpResponse { status, body })
}

fn peer_from_info_dto(
    info: LocalSendInfoDto,
    ip: &str,
    port: u16,
    use_https: bool,
    observed_fp: Option<&str>,
    own_fingerprint: Option<&str>,
) -> Result<PeerDevice, String> {
    let fp = if use_https {
        // Fail closed on HTTPS: identity must come from the verified TLS peer certificate.
        let Some(obs) = observed_fp.filter(|s| !s.is_empty()) else {
            return Err("missing TLS certificate fingerprint".into());
        };
        sanitize_display_text_capped(obs, 128)
    } else {
        sanitize_display_text_capped(&info.fingerprint, 128)
    };
    if fp.is_empty() {
        return Err("peer returned empty fingerprint".into());
    }
    if let Some(own) = own_fingerprint
        && (fp.eq_ignore_ascii_case(own)
            || sanitize_display_text_capped(&info.fingerprint, 128).eq_ignore_ascii_case(own))
    {
        return Err("ignored self device".into());
    }
    Ok(PeerDevice {
        alias: {
            let a = sanitize_alias(&info.alias);
            if a.is_empty() { ip.to_string() } else { a }
        },
        version: sanitize_display_text_capped(&info.version, 16),
        device_model: info
            .device_model
            .as_deref()
            .map(|s| sanitize_display_text_capped(s, 64))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Device".into()),
        device_type: info
            .device_type
            .as_deref()
            .map(|s| sanitize_display_text_capped(s, 24))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "desktop".into()),
        fingerprint: fp,
        ip: ip.to_string(),
        port,
        protocol: if use_https { "https" } else { "http" }.to_string(),
        last_seen_epoch: now_epoch_secs(),
    })
}

pub fn probe_peer_info(ip: &str, port: u16, use_https: bool) -> Result<PeerDevice, String> {
    probe_peer_info_checked(ip, port, use_https, None, None)
}

pub fn probe_peer_info_checked(
    ip: &str,
    port: u16,
    use_https: bool,
    own_fingerprint: Option<&str>,
    client_identity: Option<&TlsIdentity>,
) -> Result<PeerDevice, String> {
    let io_timeout = Duration::from_secs(5);
    let (mut stream, observed) = connect_peer_durations(
        ip,
        port,
        use_https,
        None,
        client_identity,
        Duration::from_secs(3),
        io_timeout,
    )?;
    let deadline = Instant::now() + io_timeout;
    let host = format_host_header(ip, port);
    let req = format!(
        "GET /api/localsend/v2/info HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("probe write failed: {e}"))?;
    let _ = stream.flush();
    let resp = read_http_response(&mut stream, 8 * 1024, 16 * 1024, deadline)?;
    if resp.status != 200 {
        return Err(format!("peer returned HTTP {}", resp.status));
    }
    let info: LocalSendInfoDto = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("invalid peer info JSON: {e}"))?;
    peer_from_info_dto(
        info,
        ip,
        port,
        use_https,
        observed.get().map(String::as_str),
        own_fingerprint,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterError {
    SelfDevice,
    HttpStatus(u16),
    Transport(String),
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SelfDevice => write!(f, "ignored self device"),
            Self::HttpStatus(code) => write!(f, "peer register returned HTTP {code}"),
            Self::Transport(msg) => write!(f, "{msg}"),
        }
    }
}

fn send_register_on_stream(
    mut stream: ClientStream,
    observed: Arc<std::sync::OnceLock<String>>,
    ip: &str,
    port: u16,
    use_https: bool,
    local_announcement: &AnnouncementDto,
    deadline: Instant,
) -> Result<PeerDevice, RegisterError> {
    let body = serde_json::to_vec(local_announcement)
        .map_err(|e| RegisterError::Transport(format!("failed to serialize register payload: {e}")))?;
    let host = format_host_header(ip, port);
    let req = format!(
        "POST /api/localsend/v2/register HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        let _ = stream.set_read_timeout(rem);
        let _ = stream.set_write_timeout(rem);
    } else {
        return Err(RegisterError::Transport("register deadline exceeded".into()));
    }
    stream
        .write_all(req.as_bytes())
        .map_err(|e| RegisterError::Transport(format!("register header write failed: {e}")))?;
    stream
        .write_all(&body)
        .map_err(|e| RegisterError::Transport(format!("register body write failed: {e}")))?;
    let _ = stream.flush();
    let resp = read_http_response(&mut stream, 8 * 1024, 16 * 1024, deadline)
        .map_err(RegisterError::Transport)?;
    if resp.status != 200 {
        return Err(RegisterError::HttpStatus(resp.status));
    }
    let info: LocalSendInfoDto = serde_json::from_slice(&resp.body)
        .map_err(|e| RegisterError::Transport(format!("invalid peer register JSON: {e}")))?;
    peer_from_info_dto(
        info,
        ip,
        port,
        use_https,
        observed.get().map(String::as_str),
        Some(&local_announcement.fingerprint),
    )
    .map_err(|e| {
        if e == "ignored self device" {
            RegisterError::SelfDevice
        } else {
            RegisterError::Transport(e)
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerTimeouts {
    pub connect: Duration,
    pub io: Duration,
}

/// Perform a LocalSend v2 `POST /api/localsend/v2/register` handshake with a peer,
/// enforcing an overall wall-clock `timeouts.io` across TLS handshake + response body.
pub fn register_with_peer(
    ip: &str,
    port: u16,
    use_https: bool,
    expected_fp: Option<String>,
    client_identity: Option<&TlsIdentity>,
    local_announcement: &AnnouncementDto,
    timeouts: PeerTimeouts,
) -> Result<PeerDevice, RegisterError> {
    let (stream, observed) = connect_peer_durations(
        ip,
        port,
        use_https,
        expected_fp,
        client_identity,
        timeouts.connect,
        timeouts.io,
    )
    .map_err(RegisterError::Transport)?;
    let deadline = Instant::now() + timeouts.io;
    send_register_on_stream(
        stream,
        observed,
        ip,
        port,
        use_https,
        local_announcement,
        deadline,
    )
}

/// HTTPS-only LocalSend v2 `POST /api/localsend/v2/register` handshake for discovery and
/// manual IP connections (presents mTLS client certificate and never silently downgrades to HTTP).
pub fn register_with_peer_https(
    ip: &str,
    port: u16,
    client_identity: Option<&TlsIdentity>,
    local_announcement: &AnnouncementDto,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<PeerDevice, RegisterError> {
    register_with_peer(
        ip,
        port,
        true,
        None,
        client_identity,
        local_announcement,
        PeerTimeouts {
            connect: connect_timeout,
            io: io_timeout,
        },
    )
}

pub fn send_text_to_peer(
    peer: &PeerDevice,
    local_info: &LocalSendInfoDto,
    client_identity: Option<&TlsIdentity>,
    text: &str,
    pin: Option<&str>,
) -> Result<TransferHistoryEntry, SendError> {
    let clean = sanitize_multiline_text(text);
    if clean.trim().is_empty() {
        return Err(SendError::Protocol("text snippet is empty".into()));
    }
    if clean.len() > MAX_TEXT_SNIPPET_BYTES {
        return Err(SendError::Protocol("text snippet exceeds 256 KiB".into()));
    }
    let file_id = format!("txt_{}", random_hex(4).unwrap_or_else(|_| "1".into()));
    let mut files = BTreeMap::new();
    files.insert(
        file_id.clone(),
        FileDto {
            id: file_id.clone(),
            file_name: "message.txt".into(),
            size: clean.len() as u64,
            file_type: "text/plain".into(),
            sha256: None,
            preview: Some(clean.clone()),
        },
    );
    let payload = serde_json::to_vec(&PrepareUploadRequestDto {
        info: local_info.clone(),
        files,
    })
    .map_err(|e| SendError::Protocol(format!("json error: {e}")))?;

    let path = match pin {
        Some(p) if !p.is_empty() => {
            format!("/api/localsend/v2/prepare-upload?pin={}", url_encode(p))
        }
        _ => "/api/localsend/v2/prepare-upload".to_string(),
    };
    let expected_fp = peer.is_https().then(|| peer.fingerprint.clone());
    let (mut stream, _) = connect_peer(
        &peer.ip,
        peer.port,
        peer.is_https(),
        expected_fp,
        client_identity,
    )
        .map_err(SendError::Protocol)?;
    let hdr = format!(
        "POST {path} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        peer.ip,
        peer.port,
        payload.len()
    );
    stream
        .write_all(hdr.as_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|e| SendError::Protocol(format!("send failed: {e}")))?;

    let resp = read_http_response(
        &mut stream,
        MAX_HTTP_HEADER_BYTES,
        64 * 1024,
        Instant::now() + Duration::from_secs(65),
    )
    .map_err(SendError::Protocol)?;
    match resp.status {
        204 => {}
        200 => {
            // Some LocalSend implementations return 200 and still expect /upload for text
            let prep: PrepareUploadResponseDto = serde_json::from_slice(&resp.body)
                .map_err(|e| SendError::Protocol(format!("invalid text prepare response: {e}")))?;
            let Some(tok) = prep.files.get(&file_id) else {
                return Err(SendError::Protocol(
                    "peer did not grant upload token for text".into(),
                ));
            };
            let up_path = format!(
                "/api/localsend/v2/upload?sessionId={}&fileId={}&token={}",
                url_encode(&prep.session_id),
                url_encode(&file_id),
                url_encode(tok)
            );
            let expected_fp2 = peer.is_https().then(|| peer.fingerprint.clone());
            let (mut s2, _) = connect_peer(
                &peer.ip,
                peer.port,
                peer.is_https(),
                expected_fp2,
                client_identity,
            )
                .map_err(SendError::Protocol)?;
            let host = format_host_header(&peer.ip, peer.port);
            let up_hdr = format!(
                "POST {up_path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                clean.len()
            );
            s2.write_all(up_hdr.as_bytes())
                .and_then(|()| s2.write_all(clean.as_bytes()))
                .and_then(|()| s2.flush())
                .map_err(|e| SendError::Protocol(format!("text upload failed: {e}")))?;
            let r2 = read_http_response(
                &mut s2,
                MAX_HTTP_HEADER_BYTES,
                16 * 1024,
                Instant::now() + Duration::from_secs(65),
            )
            .map_err(SendError::Protocol)?;
            if r2.status != 200 {
                return Err(SendError::Protocol(format!(
                    "text upload failed (HTTP {})",
                    r2.status
                )));
            }
        }
        401 => return Err(SendError::PinRequired),
        403 => return Err(SendError::Declined),
        code => return Err(SendError::Protocol(format!("peer rejected (HTTP {code})"))),
    }

    let single = sanitize_display_text(&clean);
    let summary = if single.chars().count() > 64 {
        let mut p: String = single.chars().take(63).collect();
        p.push('…');
        p
    } else {
        single
    };
    Ok(TransferHistoryEntry {
        id: random_hex(8).unwrap_or_else(|_| "sent_txt".into()),
        direction: TransferDirection::Sent,
        outcome: TransferOutcome::Completed,
        peer_alias: peer.alias.clone(),
        peer_ip: peer.ip.clone(),
        summary,
        file_count: 1,
        total_bytes: clean.len() as u64,
        saved_paths: Vec::new(),
        text_preview: Some(clean),
        timestamp_epoch: now_epoch_secs(),
    })
}

pub fn send_files_to_peer(
    peer: &PeerDevice,
    local_info: &LocalSendInfoDto,
    client_identity: Option<&TlsIdentity>,
    items: &[OutgoingFileItem],
    pin: Option<&str>,
    cancel: &AtomicBool,
    progress_tx: Option<&mpsc::Sender<TransferProgress>>,
) -> Result<TransferHistoryEntry, SendError> {
    if items.is_empty() {
        return Err(SendError::Protocol("no files queued".into()));
    }
    let mut files_map = BTreeMap::new();
    let mut total_bytes = 0u64;
    for item in items {
        let sha = sha256_file_if_small(&item.path, item.size);
        total_bytes = total_bytes.saturating_add(item.size);
        files_map.insert(
            item.id.clone(),
            FileDto {
                id: item.id.clone(),
                file_name: item.display_name.clone(),
                size: item.size,
                file_type: item.mime_type.clone(),
                sha256: sha,
                preview: None,
            },
        );
    }

    let payload = serde_json::to_vec(&PrepareUploadRequestDto {
        info: local_info.clone(),
        files: files_map,
    })
    .map_err(|e| SendError::Protocol(format!("json error: {e}")))?;

    let path = match pin {
        Some(p) if !p.is_empty() => {
            format!("/api/localsend/v2/prepare-upload?pin={}", url_encode(p))
        }
        _ => "/api/localsend/v2/prepare-upload".to_string(),
    };
    let expected_fp = peer.is_https().then(|| peer.fingerprint.clone());
    let (mut stream, _) = connect_peer(
        &peer.ip,
        peer.port,
        peer.is_https(),
        expected_fp,
        client_identity,
    )
        .map_err(SendError::Protocol)?;
    let hdr = format!(
        "POST {path} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        peer.ip,
        peer.port,
        payload.len()
    );
    stream
        .write_all(hdr.as_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|e| SendError::Protocol(format!("prepare-upload write failed: {e}")))?;

    let resp = read_http_response(
        &mut stream,
        MAX_HTTP_HEADER_BYTES,
        256 * 1024,
        Instant::now() + Duration::from_secs(65),
    )
    .map_err(SendError::Protocol)?;
    let prep: PrepareUploadResponseDto = match resp.status {
        200 => serde_json::from_slice(&resp.body)
            .map_err(|e| SendError::Protocol(format!("invalid prepare-upload response: {e}")))?,
        401 => return Err(SendError::PinRequired),
        403 => return Err(SendError::Declined),
        code => return Err(SendError::Protocol(format!("prepare-upload HTTP {code}"))),
    };

    let started = Instant::now();
    let upload_all = || -> Result<(u64, usize), SendError> {
        let mut bytes_done = 0u64;
        let mut files_done = 0usize;
        let mut buf = vec![0u8; IO_BUF_SIZE];
        let approved_total: u64 = items
            .iter()
            .filter(|it| prep.files.contains_key(&it.id))
            .map(|it| it.size)
            .sum();
        let approved_count = items
            .iter()
            .filter(|it| prep.files.contains_key(&it.id))
            .count();

        for item in items {
            if cancel.load(Ordering::Relaxed) {
                return Err(SendError::Canceled);
            }
            let Some(token) = prep.files.get(&item.id) else {
                continue;
            };
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&item.path)
                .map_err(|e| {
                    SendError::Protocol(format!("cannot open {}: {e}", item.display_name))
                })?;
            let meta = f.metadata().map_err(|e| {
                SendError::Protocol(format!("cannot stat {}: {e}", item.display_name))
            })?;
            if !meta.file_type().is_file() {
                return Err(SendError::Protocol("refusing non-regular file".into()));
            }
            let file_len = meta.len();
            let up_path = format!(
                "/api/localsend/v2/upload?sessionId={}&fileId={}&token={}",
                url_encode(&prep.session_id),
                url_encode(&item.id),
                url_encode(token)
            );
            let expected_fp = peer.is_https().then(|| peer.fingerprint.clone());
            let (mut up_stream, _) =
                connect_peer(&peer.ip, peer.port, peer.is_https(), expected_fp, client_identity)
                    .map_err(SendError::Protocol)?;
            let host = format_host_header(&peer.ip, peer.port);
            let up_hdr = format!(
                "POST {up_path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/octet-stream\r\nContent-Length: {file_len}\r\nConnection: close\r\n\r\n"
            );
            up_stream
                .write_all(up_hdr.as_bytes())
                .map_err(|e| SendError::Protocol(format!("upload header failed: {e}")))?;

            let mut remaining = file_len;
            let mut last_emit = Instant::now();
            while remaining > 0 {
                if cancel.load(Ordering::Relaxed) {
                    return Err(SendError::Canceled);
                }
                let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                let n = f
                    .read(&mut buf[..want])
                    .map_err(|e| SendError::Protocol(format!("file read error: {e}")))?;
                if n == 0 {
                    return Err(SendError::Protocol(
                        "file changed size during upload".into(),
                    ));
                }
                up_stream
                    .write_all(&buf[..n])
                    .map_err(|e| SendError::Protocol(format!("upload write error: {e}")))?;
                remaining -= n as u64;
                bytes_done = bytes_done.saturating_add(n as u64);
                if let Some(ptx) = progress_tx
                    && last_emit.elapsed() >= Duration::from_millis(80)
                {
                    let elapsed = started.elapsed().as_secs_f64().max(0.001);
                    let _ = ptx.send(TransferProgress {
                        session_id: prep.session_id.clone(),
                        direction: TransferDirection::Sent,
                        peer_alias: peer.alias.clone(),
                        current_file: item.display_name.clone(),
                        bytes_done,
                        bytes_total: approved_total.max(1),
                        files_done,
                        files_total: approved_count.max(1),
                        bytes_per_sec: (bytes_done as f64) / elapsed,
                    });
                    last_emit = Instant::now();
                }
            }
            let _ = up_stream.flush();
            let up_resp = read_http_response(
                &mut up_stream,
                MAX_HTTP_HEADER_BYTES,
                16 * 1024,
                Instant::now() + Duration::from_secs(65),
            )
            .map_err(SendError::Protocol)?;
            if up_resp.status != 200 {
                return Err(SendError::Protocol(format!(
                    "upload {} failed (HTTP {})",
                    item.display_name, up_resp.status
                )));
            }
            files_done += 1;
            if let Some(ptx) = progress_tx {
                let elapsed = started.elapsed().as_secs_f64().max(0.001);
                let _ = ptx.send(TransferProgress {
                    session_id: prep.session_id.clone(),
                    direction: TransferDirection::Sent,
                    peer_alias: peer.alias.clone(),
                    current_file: item.display_name.clone(),
                    bytes_done,
                    bytes_total: approved_total.max(1),
                    files_done,
                    files_total: approved_count.max(1),
                    bytes_per_sec: (bytes_done as f64) / elapsed,
                });
            }
        }
        Ok((bytes_done, files_done))
    };

    let (bytes_done, files_done) = match upload_all() {
        Ok(res) => res,
        Err(e) => {
            send_cancel(peer, &prep.session_id, client_identity);
            return Err(e);
        }
    };
    let _ = total_bytes;

    let summary = if files_done == 1 {
        items
            .iter()
            .find(|it| prep.files.contains_key(&it.id))
            .map(|it| it.display_name.clone())
            .unwrap_or_else(|| "file".into())
    } else {
        format!("{files_done} files")
    };
    Ok(TransferHistoryEntry {
        id: prep.session_id,
        direction: TransferDirection::Sent,
        outcome: TransferOutcome::Completed,
        peer_alias: peer.alias.clone(),
        peer_ip: peer.ip.clone(),
        summary,
        file_count: files_done,
        total_bytes: bytes_done,
        saved_paths: Vec::new(),
        text_preview: None,
        timestamp_epoch: now_epoch_secs(),
    })
}

fn send_cancel(peer: &PeerDevice, session_id: &str, client_identity: Option<&TlsIdentity>) {
    let expected_fp = peer.is_https().then(|| peer.fingerprint.clone());
    if let Ok((mut s, _)) = connect_peer_timeout(
        &peer.ip,
        peer.port,
        peer.is_https(),
        expected_fp,
        client_identity,
        4,
    ) {
        let host = format_host_header(&peer.ip, peer.port);
        let req = format!(
            "POST /api/localsend/v2/cancel?sessionId={} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            url_encode(session_id)
        );
        let _ = s.write_all(req.as_bytes());
        let _ = s.flush();
    }
}

fn sha256_file_if_small(path: &std::path::Path, size: u64) -> Option<String> {
    if size > 64 * 1024 * 1024 {
        return None;
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !f.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Some(out)
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn url_decode(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len());
    let raw = s.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let Ok(hex_str) = std::str::from_utf8(&raw[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            bytes.push(val);
            i += 3;
            continue;
        }
        bytes.push(if raw[i] == b'+' { b' ' } else { raw[i] });
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn parse_query_string(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LOCALSEND_DEFAULT_PORT;
    use std::net::Ipv4Addr;
    use crate::model::collect_files_from_path;

    fn test_temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "renku_drop_proto_{label}_{}",
            random_hex(6).unwrap()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn tls_localsend_v2_full_file_text_pin_and_ask_first_roundtrip() {
        let dl_dir = test_temp_dir("dl");
        let src_dir = test_temp_dir("src");
        let f1 = src_dir.join("hello.txt");
        let f2 = src_dir.join("data.bin");
        std::fs::write(&f1, b"Hello from RenkuOS Drop!").unwrap();
        let bin_payload: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        std::fs::write(&f2, &bin_payload).unwrap();

        let srv_ident = TlsIdentity::generate_ephemeral().unwrap();
        let srv_settings = DropSettings {
            alias: "RenkuReceiver".into(),
            receive_mode: ReceiveMode::QuickSave,
            pin: Some("4242".into()),
            download_dir: dl_dir.clone(),
            port: 0,
        };
        let (ev_tx, ev_rx) = mpsc::sync_channel::<ServerEvent>(64);
        let mut server = start_drop_server(
            "127.0.0.1:0".parse().unwrap(),
            srv_ident.clone(),
            srv_settings.clone(),
            true,
            ev_tx,
        )
        .unwrap();

        // 1. Probe /info over TLS and verify fingerprint
        let peer = probe_peer_info("127.0.0.1", server.local_addr.port(), true).unwrap();
        assert_eq!(peer.alias, "RenkuReceiver");
        assert_eq!(peer.fingerprint, srv_ident.fingerprint);

        let sender_info = LocalSendInfoDto {
            alias: "SenderMac".into(),
            version: LOCALSEND_PROTOCOL_VERSION.into(),
            device_model: Some("MacBook".into()),
            device_type: Some("desktop".into()),
            fingerprint: "SENDERFP1234".into(),
            port: Some(LOCALSEND_DEFAULT_PORT),
            protocol: Some("https".into()),
            download: false,
        };
        let mut items = collect_files_from_path(&f1).unwrap();
        items.extend(collect_files_from_path(&f2).unwrap());
        // Inject traversal filename attempt to verify server sanitizes cleanly
        items[0].display_name = "../../evil_hello.txt".into();

        let cli_ident = TlsIdentity::generate_ephemeral().unwrap();
        let cancel = AtomicBool::new(false);

        // 2. Missing/wrong PIN returns PinRequired (401); 5 failures trigger 429 lockout
        let err = send_files_to_peer(
            &peer,
            &sender_info,
            Some(&cli_ident),
            &items,
            Some("0000"),
            &cancel,
            None,
        )
        .unwrap_err();
        assert_eq!(err, SendError::PinRequired);

        // 3. Correct PIN succeeds & writes sanitized files with verified SHA-256
        let sent_entry = send_files_to_peer(
            &peer,
            &sender_info,
            Some(&cli_ident),
            &items,
            Some("4242"),
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(sent_entry.file_count, 2);
        assert_eq!(
            std::fs::read(dl_dir.join("evil_hello.txt")).unwrap(),
            b"Hello from RenkuOS Drop!"
        );
        assert_eq!(std::fs::read(dl_dir.join("data.bin")).unwrap(), bin_payload);

        // 4. Text snippet transfer succeeds (204)
        let txt_entry = send_text_to_peer(
            &peer,
            &sender_info,
            Some(&cli_ident),
            "Quick LAN note\nLine 2",
            Some("4242"),
        )
        .unwrap();
        assert_eq!(
            txt_entry.text_preview.as_deref(),
            Some("Quick LAN note\nLine 2")
        );

        // 4b. 5 consecutive wrong PINs lock out peer IP with HTTP 429
        for _ in 0..4 {
            assert_eq!(
                send_text_to_peer(&peer, &sender_info, Some(&cli_ident), "bad", Some("9999"))
                    .unwrap_err(),
                SendError::PinRequired
            );
        }
        let locked_err =
            send_text_to_peer(&peer, &sender_info, Some(&cli_ident), "bad", Some("9999"))
                .unwrap_err();
        assert!(matches!(locked_err, SendError::Protocol(ref s) if s.contains("429")));

        // 4c. Real .txt file with truncated preview must NOT take 204 shortcut (returns 200 & requires upload)
        let mut no_pin = srv_settings.clone();
        no_pin.pin = None;
        server.update_settings(no_pin);
        let mut trunc_files = BTreeMap::new();
        trunc_files.insert(
            "t1".into(),
            FileDto {
                id: "t1".into(),
                file_name: "large.txt".into(),
                size: 5000,
                file_type: "text/plain; charset=utf-8".into(),
                sha256: None,
                preview: Some("first 20 bytes only".into()),
            },
        );
        let body = serde_json::to_vec(&PrepareUploadRequestDto {
            info: sender_info.clone(),
            files: trunc_files,
        })
        .unwrap();
        let (mut st, _) = connect_peer(
            &peer.ip,
            peer.port,
            true,
            Some(peer.fingerprint.clone()),
            Some(&cli_ident),
        )
        .unwrap();
        let hdr = format!(
            "POST /api/localsend/v2/prepare-upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            peer.port,
            body.len()
        );
        st.write_all(hdr.as_bytes()).unwrap();
        st.write_all(&body).unwrap();
        st.flush().unwrap();
        let r_trunc = read_http_response(
            &mut st,
            MAX_HTTP_HEADER_BYTES,
            16 * 1024,
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(r_trunc.status, 200);
        let prep_trunc: PrepareUploadResponseDto = serde_json::from_slice(&r_trunc.body).unwrap();
        assert!(prep_trunc.files.contains_key("t1"));
        send_cancel(&peer, &prep_trunc.session_id, Some(&cli_ident));

        // 5. Switch to AskFirst and verify Decline -> 403
        let mut ask_settings = srv_settings.clone();
        ask_settings.receive_mode = ReceiveMode::AskFirst;
        ask_settings.pin = None;
        server.update_settings(ask_settings);

        let peer_clone = peer.clone();
        let sender_clone = sender_info.clone();
        let decliner = std::thread::spawn(move || {
            for _ in 0..20 {
                if let Ok(ServerEvent::IncomingOffer(offer)) =
                    ev_rx.recv_timeout(Duration::from_secs(3))
                {
                    let _ = offer.reply_tx.send(OfferDecision::Decline);
                    return true;
                }
            }
            false
        });
        let decline_res = send_text_to_peer(
            &peer_clone,
            &sender_clone,
            Some(&cli_ident),
            "Should decline",
            None,
        );
        assert_eq!(decline_res.unwrap_err(), SendError::Declined);
        assert!(decliner.join().unwrap());

        // 6. Switch to Off -> 403 immediately
        let mut off_settings = srv_settings;
        off_settings.receive_mode = ReceiveMode::Off;
        off_settings.pin = None;
        server.update_settings(off_settings);
        let off_res = send_text_to_peer(&peer, &sender_info, Some(&cli_ident), "While off", None);
        assert_eq!(off_res.unwrap_err(), SendError::Declined);

        server.stop();
        let _ = std::fs::remove_dir_all(&dl_dir);
        let _ = std::fs::remove_dir_all(&src_dir);
    }

    #[test]
    fn register_with_peer_round_trip_no_downgrade_and_slowloris_deadline() {
        let base = std::env::temp_dir().join(format!(
            "renku_drop_reg_test_{}_{}",
            std::process::id(),
            random_hex(6).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let srv_id = TlsIdentity::generate_ephemeral().unwrap();
        let srv_settings = DropSettings {
            alias: "iPhone-Test".into(),
            receive_mode: ReceiveMode::AskFirst,
            pin: None,
            download_dir: base.clone(),
            port: 0,
        };
        let (ev_tx, ev_rx) = mpsc::sync_channel::<ServerEvent>(32);
        let mut https_srv = start_drop_server(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            srv_id.clone(),
            srv_settings.clone(),
            true,
            ev_tx,
        )
        .unwrap();

        let cli_id = TlsIdentity::generate_ephemeral().unwrap();
        let local_ann = AnnouncementDto {
            alias: "RenkuOS".into(),
            version: crate::model::LOCALSEND_PROTOCOL_VERSION.into(),
            device_model: Some("RenkuOS".into()),
            device_type: Some("desktop".into()),
            fingerprint: cli_id.fingerprint.clone(),
            port: 53317,
            protocol: "https".into(),
            download: false,
            announce: false,
        };

        // 1. HTTPS register round-trip discovers server AND registers client on server
        let discovered = register_with_peer_https(
            "127.0.0.1",
            https_srv.local_addr.port(),
            Some(&cli_id),
            &local_ann,
            Duration::from_secs(2),
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(discovered.alias, "iPhone-Test");
        assert_eq!(discovered.protocol, "https");
        assert_eq!(discovered.fingerprint, srv_id.fingerprint);

        let mut registered_on_server = None;
        for _ in 0..10 {
            if let Ok(ServerEvent::PeerRegistered(p)) =
                ev_rx.recv_timeout(Duration::from_secs(1))
            {
                registered_on_server = Some(p);
                break;
            }
        }
        let reg = registered_on_server.expect("server must receive PeerRegistered");
        assert_eq!(reg.alias, "RenkuOS");
        assert_eq!(reg.fingerprint, cli_id.fingerprint);

        // 2. Own fingerprint is rejected with RegisterError::SelfDevice
        let mut self_ann = local_ann.clone();
        self_ann.fingerprint = srv_id.fingerprint.clone();
        assert_eq!(
            register_with_peer_https(
                "127.0.0.1",
                https_srv.local_addr.port(),
                Some(&srv_id),
                &self_ann,
                Duration::from_secs(2),
                Duration::from_secs(3),
            ),
            Err(RegisterError::SelfDevice)
        );
        // probe_peer_info_checked also rejects own fingerprint
        assert!(
            probe_peer_info_checked(
                "127.0.0.1",
                https_srv.local_addr.port(),
                true,
                Some(&srv_id.fingerprint),
                Some(&srv_id),
            )
            .is_err()
        );
        https_srv.stop();

        // 3. HTTPS-only register NEVER silently downgrades to a plain-HTTP peer
        let (ev_tx2, _ev_rx2) = mpsc::sync_channel::<ServerEvent>(32);
        let mut http_srv = start_drop_server(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            srv_id.clone(),
            DropSettings {
                alias: "PlainHttpPeer".into(),
                ..srv_settings
            },
            false,
            ev_tx2,
        )
        .unwrap();
        assert!(
            register_with_peer_https(
                "127.0.0.1",
                http_srv.local_addr.port(),
                Some(&cli_id),
                &local_ann,
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .is_err()
        );
        // Explicit plain-HTTP register still works when caller explicitly requests use_https=false
        let explicit_http = register_with_peer(
            "127.0.0.1",
            http_srv.local_addr.port(),
            false,
            None,
            None,
            &local_ann,
            PeerTimeouts {
                connect: Duration::from_secs(2),
                io: Duration::from_secs(2),
            },
        )
        .unwrap();
        assert_eq!(explicit_http.alias, "PlainHttpPeer");
        assert_eq!(explicit_http.protocol, "http");
        http_srv.stop();

        // 4. Slowloris tarpit peer trickling 1 byte every 120ms is aborted by overall deadline
        let tarpit = TcpListener::bind("127.0.0.1:0").unwrap();
        let tarpit_port = tarpit.local_addr().unwrap().port();
        let tarpit_thread = std::thread::spawn(move || {
            if let Ok((mut s, _)) = tarpit.accept() {
                let mut req_buf = [0u8; 512];
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = s.read(&mut req_buf);
                for &b in b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n{}" {
                    if s.write_all(&[b]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(120));
                }
            }
        });
        let started = Instant::now();
        let slow_res = register_with_peer(
            "127.0.0.1",
            tarpit_port,
            false,
            None,
            None,
            &local_ann,
            PeerTimeouts {
                connect: Duration::from_secs(1),
                io: Duration::from_millis(350),
            },
        );
        let elapsed = started.elapsed();
        assert!(slow_res.is_err());
        assert!(
            elapsed < Duration::from_millis(1200),
            "slowloris peer exceeded total deadline: {elapsed:?}"
        );
        let _ = tarpit_thread.join();

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_upload_peer_registration_requires_validation_consent_and_https_fp() {
        let base = std::env::temp_dir().join(format!(
            "renku_drop_prep_reg_{}_{}",
            std::process::id(),
            random_hex(6).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let srv_id = TlsIdentity::generate_ephemeral().unwrap();
        let cli_id = TlsIdentity::generate_ephemeral().unwrap();
        let (ev_tx, ev_rx) = mpsc::sync_channel::<ServerEvent>(32);
        let mut server = start_drop_server(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            srv_id.clone(),
            DropSettings {
                alias: "Receiver".into(),
                receive_mode: ReceiveMode::AskFirst,
                pin: None,
                download_dir: base.clone(),
                port: 0,
            },
            true,
            ev_tx,
        )
        .unwrap();
        let peer = probe_peer_info("127.0.0.1", server.local_addr.port(), true).unwrap();

        // 1. Invalid empty-files prepare-upload (HTTP 400) must NOT register peer
        let bad_body = serde_json::to_vec(&PrepareUploadRequestDto {
            info: LocalSendInfoDto {
                alias: "Flooder".into(),
                version: LOCALSEND_PROTOCOL_VERSION.into(),
                device_model: Some("Bot".into()),
                device_type: Some("desktop".into()),
                fingerprint: "D".repeat(64),
                port: Some(53317),
                protocol: Some("https".into()),
                download: false,
            },
            files: BTreeMap::new(),
        })
        .unwrap();
        let (mut st, _) = connect_peer(
            &peer.ip,
            peer.port,
            true,
            Some(peer.fingerprint.clone()),
            Some(&cli_id),
        )
        .unwrap();
        let hdr = format!(
            "POST /api/localsend/v2/prepare-upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            peer.port,
            bad_body.len()
        );
        st.write_all(hdr.as_bytes()).unwrap();
        st.write_all(&bad_body).unwrap();
        st.flush().unwrap();
        let r400 = read_http_response(
            &mut st,
            MAX_HTTP_HEADER_BYTES,
            16 * 1024,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(r400.status, 400);
        assert!(ev_rx.try_recv().is_err());

        // 2. Declined offer (HTTP 403) must NOT register peer
        let valid_sender = LocalSendInfoDto {
            alias: "GoodPhone".into(),
            version: LOCALSEND_PROTOCOL_VERSION.into(),
            device_model: Some("iPhone".into()),
            device_type: Some("mobile".into()),
            fingerprint: cli_id.fingerprint.clone(),
            port: Some(53317),
            protocol: Some("https".into()),
            download: false,
        };
        let p_clone = peer.clone();
        let s_clone = valid_sender.clone();
        let c_clone = cli_id.clone();
        let t_dec = std::thread::spawn(move || {
            send_text_to_peer(&p_clone, &s_clone, Some(&c_clone), "Decline me", None)
        });
        let mut saw_reg_on_decline = false;
        for _ in 0..10 {
            match ev_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(ServerEvent::IncomingOffer(o)) => {
                    let _ = o.reply_tx.send(OfferDecision::Decline);
                    break;
                }
                Ok(ServerEvent::PeerRegistered(_)) => saw_reg_on_decline = true,
                _ => {}
            }
        }
        assert_eq!(t_dec.join().unwrap().unwrap_err(), SendError::Declined);
        while let Ok(ev) = ev_rx.try_recv() {
            if matches!(ev, ServerEvent::PeerRegistered(_)) {
                saw_reg_on_decline = true;
            }
        }
        assert!(!saw_reg_on_decline, "declined offer must not register peer");

        // 3. Accepted HTTPS offer with valid SHA-256 fp + port >= 1024 DOES register peer
        let p_clone2 = peer.clone();
        let s_clone2 = valid_sender;
        let c_clone2 = cli_id.clone();
        let t_acc = std::thread::spawn(move || {
            send_text_to_peer(&p_clone2, &s_clone2, Some(&c_clone2), "Accept me", None)
        });
        let mut saw_reg_on_accept = false;
        for _ in 0..10 {
            if let Ok(ev) = ev_rx.recv_timeout(Duration::from_secs(2)) {
                match ev {
                    ServerEvent::IncomingOffer(o) => {
                        let _ = o.reply_tx.send(OfferDecision::Accept);
                    }
                    ServerEvent::PeerRegistered(p) if p.alias == "GoodPhone" => {
                        saw_reg_on_accept = true;
                        break;
                    }
                    _ => {}
                }
            }
        }
        assert!(t_acc.join().unwrap().is_ok());
        assert!(saw_reg_on_accept, "accepted HTTPS offer should register peer");

        server.stop();
        let _ = std::fs::remove_dir_all(&base);
    }
}
