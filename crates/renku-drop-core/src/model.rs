// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LOCALSEND_DEFAULT_PORT: u16 = 53317;
pub const LOCALSEND_MULTICAST_ADDR: &str = "224.0.0.167";
pub const LOCALSEND_PROTOCOL_VERSION: &str = "2.1";
pub const MAX_OFFER_FILES: usize = 256;
pub const MAX_OFFER_TOTAL_BYTES: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB
pub const MAX_TEXT_SNIPPET_BYTES: usize = 256 * 1024; // 256 KiB
pub const MAX_HISTORY_ENTRIES: usize = 100;
pub const MAX_SETTINGS_BYTES: u64 = 64 * 1024;
pub const MAX_HISTORY_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReceiveMode {
    #[default]
    AskFirst,
    QuickSave,
    Off,
}

impl ReceiveMode {
    pub fn next_cycle(self) -> Self {
        match self {
            Self::AskFirst => Self::QuickSave,
            Self::QuickSave => Self::Off,
            Self::Off => Self::AskFirst,
        }
    }

    pub fn is_accepting(self) -> bool {
        !matches!(self, Self::Off)
    }

    pub fn label_key(self) -> &'static str {
        match self {
            Self::AskFirst => "Ask First",
            Self::QuickSave => "Quick Save",
            Self::Off => "Off",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropSettings {
    pub alias: String,
    pub receive_mode: ReceiveMode,
    pub pin: Option<String>,
    pub download_dir: PathBuf,
    pub port: u16,
}

impl Default for DropSettings {
    fn default() -> Self {
        Self {
            alias: default_device_alias(),
            receive_mode: ReceiveMode::AskFirst,
            pin: None,
            download_dir: default_download_dir(),
            port: LOCALSEND_DEFAULT_PORT,
        }
    }
}

impl DropSettings {
    pub fn sanitized(mut self) -> Self {
        let alias = sanitize_alias(&self.alias);
        self.alias = if alias.is_empty() {
            default_device_alias()
        } else {
            alias
        };
        self.pin = self.pin.and_then(|p| sanitize_pin(&p));
        if self.port == 0 {
            self.port = LOCALSEND_DEFAULT_PORT;
        }
        if !self.download_dir.is_absolute()
            || self
                .download_dir
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            self.download_dir = default_download_dir();
        }
        self
    }

    pub fn load_from_dir(settings_dir: &Path) -> Self {
        let path = settings_dir.join("settings.json");
        let Ok(bytes) = read_private_file_capped(&path, MAX_SETTINGS_BYTES) else {
            return Self::default();
        };
        serde_json::from_slice::<Self>(&bytes)
            .map(Self::sanitized)
            .unwrap_or_default()
    }

    pub fn save_to_dir(&self, settings_dir: &Path) -> Result<(), String> {
        let clean = self.clone().sanitized();
        let json = serde_json::to_vec_pretty(&clean)
            .map_err(|e| format!("failed to serialize settings: {e}"))?;
        let path = settings_dir.join("settings.json");
        atomic_write_private(&path, &json)?;
        ping_wake_socket(settings_dir, BG_WAKE_SOCKET);
        ping_wake_socket(settings_dir, UI_WAKE_SOCKET);
        Ok(())
    }

    pub fn load_default() -> Self {
        Self::load_from_dir(&default_settings_dir())
    }

    pub fn save_default(&self) -> Result<(), String> {
        self.save_to_dir(&default_settings_dir())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSendInfoDto {
    pub alias: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default)]
    pub download: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnnouncementDto {
    pub alias: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    pub fingerprint: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default)]
    pub download: bool,
    #[serde(default)]
    pub announce: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileDto {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    pub file_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadRequestDto {
    pub info: LocalSendInfoDto,
    pub files: BTreeMap<String, FileDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadResponseDto {
    pub session_id: String,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDevice {
    pub alias: String,
    pub version: String,
    pub device_model: String,
    pub device_type: String,
    pub fingerprint: String,
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub last_seen_epoch: u64,
}

impl PeerDevice {
    pub fn short_fingerprint(&self) -> String {
        let fp = sanitize_display_text(&self.fingerprint);
        let prefix: String = fp.chars().take(8).collect();
        if prefix.is_empty() {
            "--------".to_string()
        } else {
            prefix.to_ascii_uppercase()
        }
    }

    pub fn address_display(&self) -> String {
        format!("{}:{}", self.ip, self.port)
    }

    pub fn is_https(&self) -> bool {
        !self.protocol.eq_ignore_ascii_case("http")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingFileItem {
    pub id: String,
    pub path: PathBuf,
    pub display_name: String,
    pub size: u64,
    pub mime_type: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Sent,
    Received,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferOutcome {
    Completed,
    Declined,
    Canceled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferHistoryEntry {
    pub id: String,
    pub direction: TransferDirection,
    pub outcome: TransferOutcome,
    pub peer_alias: String,
    pub peer_ip: String,
    pub summary: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub saved_paths: Vec<PathBuf>,
    pub text_preview: Option<String>,
    pub timestamp_epoch: u64,
}

pub fn load_history(settings_dir: &Path) -> Vec<TransferHistoryEntry> {
    let path = settings_dir.join("history.json");
    let Ok(bytes) = read_private_file_capped(&path, MAX_HISTORY_BYTES) else {
        return Vec::new();
    };
    let mut entries: Vec<TransferHistoryEntry> =
        serde_json::from_slice(&bytes).unwrap_or_default();
    for e in &mut entries {
        e.peer_alias = sanitize_display_text(&e.peer_alias);
        e.peer_ip = sanitize_display_text(&e.peer_ip);
        e.summary = sanitize_display_text(&e.summary);
        e.text_preview = e.text_preview.as_deref().map(sanitize_multiline_text);
        e.saved_paths
            .retain(|p| p.is_absolute() && !p.components().any(|c| matches!(c, Component::ParentDir)));
    }
    entries.truncate(MAX_HISTORY_ENTRIES);
    entries
}

pub fn save_history(settings_dir: &Path, entries: &[TransferHistoryEntry]) -> Result<(), String> {
    let capped = &entries[..entries.len().min(MAX_HISTORY_ENTRIES)];
    let json = serde_json::to_vec_pretty(capped)
        .map_err(|e| format!("failed to serialize history: {e}"))?;
    atomic_write_private(&settings_dir.join("history.json"), &json)
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn home_dir() -> PathBuf {
    if let Some(h) = std::env::var_os("HOME")
        && !h.is_empty()
    {
        return PathBuf::from(h);
    }
    PathBuf::from("/boot/home")
}

pub fn default_settings_dir() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("RENKU_DROP_SETTINGS_DIR")
        && !override_dir.is_empty()
    {
        return PathBuf::from(override_dir);
    }
    let home = home_dir();
    if cfg!(target_os = "haiku") {
        home.join("config/settings/RenkuDrop")
    } else {
        home.join(".config/RenkuDrop")
    }
}

pub fn default_download_dir() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("RENKU_DROP_DOWNLOAD_DIR")
        && !override_dir.is_empty()
    {
        return PathBuf::from(override_dir);
    }
    home_dir().join("Downloads")
}

pub fn default_device_alias() -> String {
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let clean = sanitize_alias(&raw);
        if !clean.is_empty() {
            return clean;
        }
    }
    if let Ok(host) = std::env::var("HOSTNAME") {
        let clean = sanitize_alias(&host);
        if !clean.is_empty() {
            return clean;
        }
    }
    "RenkuOS".to_string()
}

/// Parse the primary preferred language tag (e.g. `"fr_FR"` -> `"fr"`) from Haiku's
/// flattened `BMessage` (`HMF1`) file `/boot/home/config/settings/Locale settings`.
///
/// Walks the 68-byte HMF1 message header and 24-byte `field_header` records using checked
/// arithmetic so earlier string fields cannot produce false substring matches.
pub fn parse_haiku_locale_settings(bytes: &[u8]) -> Option<String> {
    const HEADER_LEN: usize = 68;
    const FIELD_HDR_LEN: usize = 24;
    const FLAG_VALID: u16 = 0x0001;
    const FLAG_FIXED_SIZE: u16 = 0x0002;
    const B_STRING_TYPE_LE: [u8; 4] = *b"RTSC"; // 'CSTR' in little-endian

    if bytes.len() < HEADER_LEN || bytes.len() > 64 * 1024 || &bytes[0..4] != b"HMF1" {
        return None;
    }
    let data_size = u32::from_le_bytes(bytes[36..40].try_into().ok()?) as usize;
    let field_count = u32::from_le_bytes(bytes[40..44].try_into().ok()?) as usize;
    let fields_end = HEADER_LEN.checked_add(field_count.checked_mul(FIELD_HDR_LEN)?)?;
    let total_end = fields_end.checked_add(data_size)?;
    if total_end > bytes.len() {
        return None;
    }
    let data = &bytes[fields_end..total_end];

    for idx in 0..field_count {
        let fh_start = HEADER_LEN + idx * FIELD_HDR_LEN;
        let fh = &bytes[fh_start..fh_start + FIELD_HDR_LEN];
        let flags = u16::from_le_bytes(fh[0..2].try_into().ok()?);
        let name_len = u16::from_le_bytes(fh[2..4].try_into().ok()?) as usize;
        let type_code = &fh[4..8];
        let count = u32::from_le_bytes(fh[8..12].try_into().ok()?);
        let field_data_size = u32::from_le_bytes(fh[12..16].try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(fh[16..20].try_into().ok()?) as usize;

        if (flags & FLAG_VALID) == 0
            || (flags & FLAG_FIXED_SIZE) != 0
            || type_code != B_STRING_TYPE_LE
            || count == 0
        {
            continue;
        }
        let name_end = offset.checked_add(name_len)?;
        let name_bytes = data.get(offset..name_end)?;
        if name_bytes != b"language\0" {
            continue;
        }
        let field_end = name_end.checked_add(field_data_size)?;
        let field_data = data.get(name_end..field_end)?;
        if field_data.len() < 4 {
            return None;
        }
        let str_len = u32::from_le_bytes(field_data[0..4].try_into().ok()?) as usize;
        if !(2..=64).contains(&str_len) {
            return None;
        }
        let raw = field_data.get(4..4 + str_len)?;
        if *raw.last()? != 0 {
            return None;
        }
        let text = std::str::from_utf8(&raw[..str_len - 1]).ok()?;
        return normalize_locale_tag(text);
    }
    None
}

/// Normalize an untrusted locale string (`fr_FR.UTF-8`, `ja-JP`) to a lowercase 2–3 letter
/// ASCII language code (`"fr"`, `"ja"`), rejecting traversal or non-ASCII input.
pub fn normalize_locale_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("C") || trimmed.eq_ignore_ascii_case("POSIX") {
        return None;
    }
    let primary = trimmed
        .split(['_', '-', '.', '@'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if (2..=3).contains(&primary.len()) && primary.bytes().all(|b| b.is_ascii_lowercase()) {
        Some(primary)
    } else {
        None
    }
}

/// Detect the active system language code.
/// On Haiku/RenkuOS, prefers `~/config/settings/Locale settings` over boot-time
/// `LC_MESSAGES`/`LANG` so live Locale preflet changes take effect without rebooting.
pub fn detect_system_locale(override_code: Option<&str>) -> String {
    if let Some(code) = override_code.and_then(normalize_locale_tag) {
        return code;
    }
    if let Ok(raw) = std::env::var("LC_ALL")
        && let Some(code) = normalize_locale_tag(&raw)
    {
        return code;
    }
    if cfg!(target_os = "haiku") {
        let haiku_locale_file = home_dir().join("config/settings/Locale settings");
        if let Ok(bytes) = read_private_file_capped(&haiku_locale_file, 64 * 1024)
            && let Some(code) = parse_haiku_locale_settings(&bytes)
        {
            return code;
        }
    }
    for var in ["LC_MESSAGES", "LANG"] {
        if let Ok(raw) = std::env::var(var)
            && let Some(code) = normalize_locale_tag(&raw)
        {
            return code;
        }
    }
    if !cfg!(target_os = "haiku") {
        let haiku_locale_file = home_dir().join("config/settings/Locale settings");
        if let Ok(bytes) = read_private_file_capped(&haiku_locale_file, 64 * 1024)
            && let Some(code) = parse_haiku_locale_settings(&bytes)
        {
            return code;
        }
    }
    "en".to_string()
}

pub fn safe_ui_scale(plain_font_size: f32) -> f32 {
    if !plain_font_size.is_finite() || plain_font_size <= 0.0 {
        return 1.0;
    }
    (plain_font_size / 12.0).clamp(0.85, 2.25)
}

pub fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{009B}'
                | '\u{009D}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{061C}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub fn sanitize_display_text(input: &str) -> String {
    let stripped = strip_ansi_sequences(input);
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if !is_unsafe_display_char(ch) {
            out.push(ch);
        }
    }
    out
}

pub fn sanitize_display_text_capped(input: &str, max_chars: usize) -> String {
    let stripped = strip_ansi_sequences(input);
    let mut out = String::new();
    let mut count = 0usize;
    for ch in stripped.chars() {
        if !is_unsafe_display_char(ch) {
            if count >= max_chars {
                break;
            }
            out.push(ch);
            count += 1;
        }
    }
    out
}

pub fn sanitize_multiline_text(input: &str) -> String {
    let stripped = strip_ansi_sequences(input);
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if ch == '\r' {
            continue;
        }
        if ch == '\n' || ch == '\t' || !is_unsafe_display_char(ch) {
            out.push(ch);
        }
    }
    out
}

fn strip_ansi_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        out.push(c);
    }
    out
}

pub fn sanitize_alias(input: &str) -> String {
    let clean = sanitize_display_text(input);
    clean.trim().chars().take(48).collect()
}

pub fn sanitize_pin(input: &str) -> Option<String> {
    let clean: String = sanitize_display_text(input)
        .trim()
        .chars()
        .take(16)
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Sanitizes an untrusted filename sent over the LAN to a single safe path segment
/// bounded to <= 200 UTF-8 bytes so collision suffixes fit within 255-byte NAME_MAX.
pub fn sanitize_received_filename(raw: &str) -> String {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let clean = sanitize_display_text(leaf);
    let mut filtered = String::with_capacity(clean.len().min(200));
    for ch in clean.chars() {
        let out_ch = if matches!(ch, '/' | '\\' | ':' | '\0') {
            '_'
        } else {
            ch
        };
        if filtered.len() + out_ch.len_utf8() > 200 {
            break;
        }
        filtered.push(out_ch);
    }
    let trimmed = filtered.trim().trim_start_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "received_file".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Atomically finalizes a received temp file into a collision-free path inside `dest_dir`
/// using `hard_link` + `remove_file` so existing files or symlinks are never overwritten.
pub fn finalize_unique_dest_file(
    tmp_path: &Path,
    dest_dir: &Path,
    safe_name: &str,
) -> Result<PathBuf, String> {
    let clean_name = sanitize_received_filename(safe_name);
    ensure_private_or_safe_dir(dest_dir, false)?;

    let (stem, ext) = match clean_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() && e.len() <= 16 => (s, Some(e)),
        _ => (clean_name.as_str(), None),
    };

    for i in 0..=9999u32 {
        let name = if i == 0 {
            clean_name.clone()
        } else {
            match ext {
                Some(e) => format!("{stem} ({i}).{e}"),
                None => format!("{stem} ({i})"),
            }
        };
        let candidate = dest_dir.join(name);
        match std::fs::hard_link(tmp_path, &candidate) {
            Ok(()) => {
                let _ = std::fs::remove_file(tmp_path);
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                // Fallback if filesystem lacks hard links (e.g. FAT/EXDEV): only link into non-existent slot
                if std::fs::symlink_metadata(&candidate).is_ok() {
                    continue;
                }
                std::fs::rename(tmp_path, &candidate)
                    .map_err(|re| format!("failed to finalize file: {re}"))?;
                return Ok(candidate);
            }
        }
    }
    Err("too many duplicate filenames in destination folder".to_string())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Fixed-length SHA-256 constant-time equality check (never leaks secret length).
pub fn constant_time_hash_eq(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    constant_time_eq(&da, &db)
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn random_hex(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

pub fn guess_mime_type(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "txt" | "md" | "rs" | "c" | "cpp" | "h" | "py" | "sh" | "toml" | "yaml" | "yml" => {
            "text/plain".to_string()
        }
        "html" | "htm" => "text/html".to_string(),
        "json" => "application/json".to_string(),
        "pdf" => "application/pdf".to_string(),
        "png" => "image/png".to_string(),
        "jpg" | "jpeg" => "image/jpeg".to_string(),
        "gif" => "image/gif".to_string(),
        "webp" => "image/webp".to_string(),
        "svg" => "image/svg+xml".to_string(),
        "mp4" | "m4v" => "video/mp4".to_string(),
        "mp3" => "audio/mpeg".to_string(),
        "wav" => "audio/wav".to_string(),
        "zip" => "application/zip".to_string(),
        "tar" | "gz" | "xz" | "zst" => "application/octet-stream".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_speed(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return "0 B/s".to_string();
    }
    format!("{}/s", format_bytes(bytes_per_sec as u64))
}

pub fn format_epoch_short(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

pub fn is_regular_file_nofollow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

pub fn ensure_private_or_safe_dir(dir: &Path, private_mode: bool) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to use symlink directory {}", dir.display()));
        }
        if !meta.file_type().is_dir() {
            return Err(format!("path is not a directory: {}", dir.display()));
        }
        if private_mode {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        return Ok(());
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create directory {}: {e}", dir.display()))?;
    if private_mode {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn read_private_file_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("refusing non-regular file {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!("file exceeds {max_bytes} byte limit"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    use std::io::Read;
    f.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("file exceeded {max_bytes} byte limit while reading"));
    }
    Ok(buf)
}

pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_or_safe_dir(parent, true)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing to overwrite symlink {}", path.display()));
    }
    let rand_suffix = random_hex(8).unwrap_or_else(|_| format!("{}", std::process::id()));
    let tmp = path.with_extension(format!("tmp.{rand_suffix}"));
    let write_res: Result<(), String> = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("failed to create temp file: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed to write temp file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync temp file: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("failed to rename temp file: {e}"));
    }
    Ok(())
}

/// Recursively collects regular files (skipping symlinks) from a folder up to `MAX_OFFER_FILES`.
pub fn collect_files_from_path(path: &Path) -> Result<Vec<OutgoingFileItem>, String> {
    let mut out = Vec::new();
    collect_files_recursive(path, path.parent(), 0, &mut out)?;
    Ok(out)
}

fn collect_files_recursive(
    path: &Path,
    base: Option<&Path>,
    depth: usize,
    out: &mut Vec<OutgoingFileItem>,
) -> Result<(), String> {
    if depth > 8 || out.len() >= MAX_OFFER_FILES {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot access {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.file_type().is_file() {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(sanitize_received_filename)
            .unwrap_or_else(|| "file".to_string());
        let display = base
            .and_then(|b| path.strip_prefix(b).ok())
            .and_then(|rel| rel.to_str())
            .map(sanitize_display_text)
            .filter(|s| !s.is_empty())
            .unwrap_or(name);
        let id = format!("f{}_{}", out.len() + 1, random_hex(4)?);
        out.push(OutgoingFileItem {
            id,
            path: path.to_path_buf(),
            display_name: display,
            size: meta.len(),
            mime_type: guess_mime_type(path),
        });
        return Ok(());
    }
    if meta.file_type().is_dir() {
        let entries = std::fs::read_dir(path)
            .map_err(|e| format!("cannot read dir {}: {e}", path.display()))?;
        let mut children: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|de| de.path()))
            .collect();
        children.sort();
        let root_base = base.or(Some(path));
        for child in children {
            if out.len() >= MAX_OFFER_FILES {
                break;
            }
            collect_files_recursive(&child, root_base, depth + 1, out)?;
        }
    }
    Ok(())
}

pub const BG_WAKE_SOCKET: &str = "bg.sock";
pub const UI_WAKE_SOCKET: &str = "ui.sock";
const MAX_UNIX_SOCK_PATH_BYTES: usize = 100;

#[cfg(unix)]
pub type WakeSocketDevIno = (u64, u64);

#[cfg(unix)]
pub type BoundWakeSocket = (
    std::os::unix::net::UnixDatagram,
    PathBuf,
    Option<WakeSocketDevIno>,
);

/// Bind a private (`0600`) local `AF_UNIX` datagram wakeup socket inside `settings_dir`.
/// Returns `(socket, path, Some((dev, ino)))` so callers can guard teardown against
/// unlinking or joining against a newer instance's replacement socket.
/// Refuses symlinks, non-socket pre-existing files, and paths exceeding `sun_path` limits.
#[cfg(unix)]
pub fn bind_wake_socket(settings_dir: &Path, socket_name: &str) -> Option<BoundWakeSocket> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixDatagram;

    ensure_private_or_safe_dir(settings_dir, true).ok()?;
    let path = settings_dir.join(socket_name);
    if path.as_os_str().len() >= MAX_UNIX_SOCK_PATH_BYTES {
        return None;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if !meta.file_type().is_socket() {
            return None;
        }
        let _ = std::fs::remove_file(&path);
    }
    let sock = UnixDatagram::bind(&path).ok()?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    let dev_ino = std::fs::symlink_metadata(&path)
        .ok()
        .filter(|m| m.file_type().is_socket())
        .map(|m| (m.dev(), m.ino()));
    Some((sock, path, dev_ino))
}

#[cfg(unix)]
fn wake_socket_matches(path: &Path, expected_dev_ino: Option<(u64, u64)>) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Some(expected) = expected_dev_ino else {
        return false;
    };
    std::fs::symlink_metadata(path)
        .ok()
        .is_some_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == expected)
}

/// Send a non-blocking 1-byte wakeup datagram to a local control socket inside `settings_dir`.
#[cfg(unix)]
pub fn ping_wake_socket(settings_dir: &Path, socket_name: &str) {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixDatagram;

    let path = settings_dir.join(socket_name);
    if path.as_os_str().len() >= MAX_UNIX_SOCK_PATH_BYTES {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return;
    };
    if !meta.file_type().is_socket() {
        return;
    }
    if let Ok(sock) = UnixDatagram::unbound() {
        let _ = sock.set_nonblocking(true);
        let _ = sock.send_to(b"w", &path);
    }
}

/// Send a non-blocking 1-byte wakeup datagram only if `path` is still the exact
/// socket `(dev, ino)` bound by this instance. Returns `true` only when the
/// datagram was delivered to the matching inode.
#[cfg(unix)]
pub fn ping_wake_socket_if_matching(path: &Path, expected_dev_ino: Option<(u64, u64)>) -> bool {
    use std::os::unix::net::UnixDatagram;

    if path.as_os_str().len() >= MAX_UNIX_SOCK_PATH_BYTES
        || !wake_socket_matches(path, expected_dev_ino)
    {
        return false;
    }
    let Ok(sock) = UnixDatagram::unbound() else {
        return false;
    };
    let _ = sock.set_nonblocking(true);
    sock.send_to(b"w", path).is_ok() && wake_socket_matches(path, expected_dev_ino)
}

/// Safely remove a wakeup socket file created by `bind_wake_socket`, refusing to
/// unlink if a newer instance has already replaced it with a different `(dev, ino)`.
#[cfg(unix)]
pub fn remove_wake_socket(path: &Path, expected_dev_ino: Option<(u64, u64)>) {
    if wake_socket_matches(path, expected_dev_ino) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_sanitization_blocks_traversal_and_bidi() {
        assert_eq!(sanitize_received_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_received_filename("..\\..\\windows\\win.ini"), "win.ini");
        assert_eq!(sanitize_received_filename(".hidden"), "hidden");
        assert_eq!(sanitize_received_filename("..."), "received_file");
        assert_eq!(
            sanitize_received_filename("report\u{202E}fdp.exe"),
            "reportfdp.exe"
        );
        assert_eq!(sanitize_received_filename("\x1b[31mnotes.md\x1b[0m"), "notes.md");
    }

    #[cfg(unix)]
    #[test]
    fn wake_socket_teardown_guards_against_replacing_newer_instance() {
        let dir = std::env::temp_dir().join(format!(
            "rdrop_ws_{}_{}",
            std::process::id(),
            random_hex(4).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (sock_old, path_old, dev_ino_old) =
            bind_wake_socket(&dir, BG_WAKE_SOCKET).expect("bind old socket");
        assert!(dev_ino_old.is_some());

        // Newer instance replaces the socket file with a fresh inode
        let (sock_new, path_new, dev_ino_new) =
            bind_wake_socket(&dir, BG_WAKE_SOCKET).expect("bind new socket");
        assert_eq!(path_old, path_new);
        assert!(dev_ino_new.is_some());
        assert_ne!(dev_ino_old, dev_ino_new);

        // Old instance teardown must NOT ping or remove the newer instance's socket
        assert!(!ping_wake_socket_if_matching(&path_old, dev_ino_old));
        remove_wake_socket(&path_old, dev_ino_old);
        assert!(path_new.exists(), "old instance must not unlink newer socket");

        // Newer instance teardown matches its own inode, delivers ping, and unlinks cleanly
        assert!(ping_wake_socket_if_matching(&path_new, dev_ino_new));
        let mut buf = [0u8; 4];
        assert_eq!(sock_new.recv(&mut buf).unwrap(), 1);
        assert_eq!(buf[0], b'w');
        remove_wake_socket(&path_new, dev_ino_new);
        assert!(!path_new.exists());

        drop(sock_old);
        drop(sock_new);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_roundtrip_and_receive_mode_cycle() {
        let dir = std::env::temp_dir().join(format!(
            "renku_drop_model_test_{}",
            random_hex(6).unwrap()
        ));
        let mut s = DropSettings {
            alias: "  My \x1b[31mMac\u{202E}  ".to_string(),
            receive_mode: ReceiveMode::AskFirst,
            pin: Some("1234".to_string()),
            download_dir: dir.join("dl"),
            port: 53317,
        };
        s.save_to_dir(&dir).unwrap();
        let loaded = DropSettings::load_from_dir(&dir);
        assert_eq!(loaded.alias, "My Mac");
        assert_eq!(loaded.receive_mode, ReceiveMode::AskFirst);
        assert_eq!(loaded.pin.as_deref(), Some("1234"));

        s.receive_mode = s.receive_mode.next_cycle();
        assert_eq!(s.receive_mode, ReceiveMode::QuickSave);
        s.receive_mode = s.receive_mode.next_cycle();
        assert_eq!(s.receive_mode, ReceiveMode::Off);
        s.receive_mode = s.receive_mode.next_cycle();
        assert_eq!(s.receive_mode, ReceiveMode::AskFirst);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unique_dest_file_avoids_overwriting_existing_files_and_caps_utf8_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "renku_drop_unique_test_{}",
            random_hex(6).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tmp0 = dir.join(".tmp0");
        std::fs::write(&tmp0, b"first").unwrap();
        let p0 = finalize_unique_dest_file(&tmp0, &dir, "photo.png").unwrap();
        assert_eq!(p0.file_name().unwrap(), "photo.png");

        let tmp1 = dir.join(".tmp1");
        std::fs::write(&tmp1, b"second").unwrap();
        let p1 = finalize_unique_dest_file(&tmp1, &dir, "photo.png").unwrap();
        assert_eq!(p1.file_name().unwrap(), "photo (1).png");
        assert_eq!(std::fs::read(&p0).unwrap(), b"first");
        assert_eq!(std::fs::read(&p1).unwrap(), b"second");

        // 4-byte emoji filename capped safely under 255-byte NAME_MAX
        let long_utf8 = "🔥".repeat(120);
        assert!(sanitize_received_filename(&long_utf8).len() <= 200);
        assert!(constant_time_hash_eq("1234", "1234"));
        assert!(!constant_time_hash_eq("1234", "12345"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn localsend_dto_serializes_exact_camel_case_wire_keys() {
        let dto = AnnouncementDto {
            alias: "Renku".into(),
            version: LOCALSEND_PROTOCOL_VERSION.into(),
            device_model: Some("RenkuOS".into()),
            device_type: Some("desktop".into()),
            fingerprint: "ABCDEF".into(),
            port: 53317,
            protocol: "https".into(),
            download: false,
            announce: true,
        };
        let v: serde_json::Value = serde_json::to_value(&dto).unwrap();
        assert_eq!(v["deviceModel"], "RenkuOS");
        assert_eq!(v["deviceType"], "desktop");
        assert_eq!(v["port"], 53317);
        assert_eq!(v["announce"], true);

        // PrepareUploadRequestDto.info must include port and protocol for iOS LocalSend v2.2
        let info = LocalSendInfoDto {
            alias: "RenkuOS".into(),
            version: LOCALSEND_PROTOCOL_VERSION.into(),
            device_model: Some("RenkuOS".into()),
            device_type: Some("desktop".into()),
            fingerprint: "ABCDEF".into(),
            port: Some(53317),
            protocol: Some("https".into()),
            download: false,
        };
        let iv: serde_json::Value = serde_json::to_value(&info).unwrap();
        assert_eq!(iv["port"], 53317);
        assert_eq!(iv["protocol"], "https");
    }

    #[test]
    fn parses_haiku_locale_settings_hmf1_and_rejects_malformed() {
        fn build_hmf1(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
            let mut data = Vec::new();
            let mut fhs = Vec::new();
            for (name_nul, val_nul) in fields {
                let offset = data.len() as u32;
                data.extend_from_slice(name_nul);
                let val_len = val_nul.len() as u32;
                data.extend_from_slice(&val_len.to_le_bytes());
                data.extend_from_slice(val_nul);
                let field_data_size = 4u32 + val_len;
                fhs.extend_from_slice(&1u16.to_le_bytes()); // FLAG_VALID
                fhs.extend_from_slice(&(name_nul.len() as u16).to_le_bytes());
                fhs.extend_from_slice(b"RTSC"); // B_STRING_TYPE
                fhs.extend_from_slice(&1u32.to_le_bytes()); // count
                fhs.extend_from_slice(&field_data_size.to_le_bytes());
                fhs.extend_from_slice(&offset.to_le_bytes());
                fhs.extend_from_slice(&u32::MAX.to_le_bytes()); // next_field
            }
            let mut msg = vec![0u8; 68];
            msg[0..4].copy_from_slice(b"HMF1");
            msg[36..40].copy_from_slice(&(data.len() as u32).to_le_bytes());
            msg[40..44].copy_from_slice(&(fields.len() as u32).to_le_bytes());
            msg.extend_from_slice(&fhs);
            msg.extend_from_slice(&data);
            msg
        }

        // Decoy earlier field ending in "language\0" must NOT fool the HMF1 header parser
        let hmf = build_hmf1(&[
            (b"dateFormat\0", b"custom_language\0"),
            (b"language\0", b"fr_FR\0"),
        ]);
        assert_eq!(parse_haiku_locale_settings(&hmf).as_deref(), Some("fr"));

        // Invalid magic rejected
        assert!(parse_haiku_locale_settings(b"NOPElanguage\0\x06\0\0\0fr_FR\0").is_none());
        // Traversal rejected
        let evil = build_hmf1(&[(b"language\0", b"../../etc/pw\0")]);
        assert!(parse_haiku_locale_settings(&evil).is_none());
        // POSIX/C treated as unset so Haiku Locale settings can take over
        assert!(normalize_locale_tag("C.UTF-8").is_none());
        assert_eq!(normalize_locale_tag("ja_JP.UTF-8").as_deref(), Some("ja"));
    }
}
