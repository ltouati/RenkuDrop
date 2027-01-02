// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_drop_core::model::{format_bytes, read_private_file_capped, sanitize_display_text};
use renku_kit::{detect_system_locale, format_localized_single_pass};
use std::collections::HashMap;
use std::path::PathBuf;

pub const APP_SIGNATURE: &str = "application/x-vnd.RenkuOS-Drop";

const EN_CATKEYS: &str = include_str!("../data/catalogs/en.catkeys");
const FR_CATKEYS: &str = include_str!("../data/catalogs/fr.catkeys");
const DE_CATKEYS: &str = include_str!("../data/catalogs/de.catkeys");
const ES_CATKEYS: &str = include_str!("../data/catalogs/es.catkeys");
const JA_CATKEYS: &str = include_str!("../data/catalogs/ja.catkeys");

#[derive(Debug, Clone)]
pub struct Catalog {
    entries: HashMap<String, String>,
    locale: String,
}

impl Catalog {
    pub fn load(locale_override: Option<&str>) -> Self {
        let locale = detect_system_locale(locale_override);
        let mut entries = parse_catkeys(EN_CATKEYS);
        if locale != "en" {
            let embedded = match locale.as_str() {
                "fr" => Some(FR_CATKEYS),
                "de" => Some(DE_CATKEYS),
                "es" => Some(ES_CATKEYS),
                "ja" => Some(JA_CATKEYS),
                _ => None,
            };
            if let Some(raw) = embedded {
                for (k, v) in parse_catkeys(raw) {
                    entries.insert(k, v);
                }
            }
            for base in [
                PathBuf::from("/boot/system/data/locale/catalogs").join(APP_SIGNATURE),
                PathBuf::from("/boot/home/config/non-packaged/data/locale/catalogs")
                    .join(APP_SIGNATURE),
            ] {
                let p = base.join(format!("{locale}.catkeys"));
                if let Ok(bytes) = read_private_file_capped(&p, 256 * 1024)
                    && let Ok(text) = String::from_utf8(bytes)
                {
                    for (k, v) in parse_catkeys(&text) {
                        entries.insert(k, v);
                    }
                }
            }
        }
        Self { entries, locale }
    }

    pub fn locale(&self) -> &str {
        &self.locale
    }

    pub fn tr<'a>(&'a self, key: &'a str) -> &'a str {
        self.entries.get(key).map(String::as_str).unwrap_or(key)
    }

    pub fn tr_fmt(&self, key: &str, args: &[(&str, &str)]) -> String {
        format_localized_single_pass(self.tr(key), args)
    }

    /// Formats the incoming transfer modal subtitle in a single substitution pass
    /// so locale-specific word order (e.g., German verb-final, Japanese postpositions)
    /// stays grammatically natural and immune to placeholder re-expansion.
    pub fn format_incoming_offer_subtitle(
        &self,
        sender_alias: &str,
        sender_ip: &str,
        is_text: bool,
        file_count: usize,
        total_bytes: u64,
    ) -> String {
        let clean_alias = sanitize_display_text(sender_alias);
        let sender = if clean_alias.trim().is_empty() {
            self.tr("Device")
        } else {
            clean_alias.trim()
        };
        let ip = sanitize_display_text(sender_ip);
        if is_text {
            self.tr_fmt(
                "{sender} ({ip}) wants to send you a text message.",
                &[("{sender}", sender), ("{ip}", &ip)],
            )
        } else {
            let size = format_bytes(total_bytes);
            if file_count == 1 {
                self.tr_fmt(
                    "{sender} ({ip}) wants to send you 1 file ({size}).",
                    &[("{sender}", sender), ("{ip}", &ip), ("{size}", &size)],
                )
            } else {
                let count = file_count.to_string();
                self.tr_fmt(
                    "{sender} ({ip}) wants to send you {count} files ({size}).",
                    &[
                        ("{sender}", sender),
                        ("{ip}", &ip),
                        ("{count}", &count),
                        ("{size}", &size),
                    ],
                )
            }
        }
    }

    /// Maps raw transport/protocol failure strings from `SendError::Protocol`
    /// into calm, localized user-facing messages without leaking HTTP/JSON/OS internals.
    pub fn friendly_protocol_error(&self, raw: &str) -> String {
        let lower = raw.to_ascii_lowercase();
        let key = if lower.contains("429") || lower.contains("too many") || lower.contains("rate") {
            "Too many PIN attempts. Please wait a moment and try again."
        } else if lower.contains("401") || lower.contains("pin") {
            "This device requires a valid PIN."
        } else if lower.contains("403")
            || lower.contains("declined")
            || lower.contains("rejected")
        {
            "Transfer declined"
        } else if lower.contains("409") || lower.contains("busy") {
            "The other device is busy with another transfer."
        } else if lower.contains("timed out") || lower.contains("timeout") {
            "Connection timed out. Make sure both devices are on the same network."
        } else if lower.contains("tls")
            || lower.contains("certificate")
            || lower.contains("fingerprint")
            || lower.contains("handshake")
        {
            "Could not establish an encrypted connection with this device."
        } else if lower.contains("refused")
            || lower.contains("unreachable")
            || lower.contains("connect")
            || lower.contains("no route")
            || lower.contains("reset")
            || lower.contains("broken pipe")
        {
            "Could not reach device"
        } else if lower.contains("is empty") || lower.contains("no files queued") {
            "Nothing selected to send."
        } else if lower.contains("exceeds") || lower.contains("too large") {
            "Text snippet is too long to send."
        } else if lower.contains("cannot open")
            || lower.contains("cannot stat")
            || lower.contains("non-regular")
            || lower.contains("file read")
            || lower.contains("changed size")
        {
            "Could not read one of the selected files."
        } else {
            "Transfer failed"
        };
        self.tr(key).to_string()
    }

    /// Maps raw probe/register errors during Connect by IP into friendly localized text.
    pub fn friendly_connect_error(&self, raw: &str) -> String {
        let lower = raw.to_ascii_lowercase();
        let key = if lower.contains("timed out") || lower.contains("timeout") {
            "Connection timed out. Make sure both devices are on the same network."
        } else if lower.contains("tls")
            || lower.contains("certificate")
            || lower.contains("fingerprint")
            || lower.contains("handshake")
        {
            "Could not establish an encrypted connection with this device."
        } else {
            "Could not reach device"
        };
        self.tr(key).to_string()
    }
}

pub fn parse_catkeys(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (idx, line) in raw.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(4, '\t');
        let Some(key) = parts.next() else { continue };
        let _ctx = parts.next();
        let _comment = parts.next();
        let Some(val) = parts.next() else { continue };
        if !key.is_empty() && !val.is_empty() {
            map.insert(key.to_string(), sanitize_display_text(val));
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_embedded_locales_with_fallback() {
        let fr = Catalog::load(Some("fr_FR.UTF-8"));
        assert_eq!(fr.locale(), "fr");
        assert_ne!(fr.tr("Send"), "Send");
        assert_eq!(fr.tr("Quick Save"), "Réception auto");
        assert_eq!(fr.tr("UnknownKey"), "UnknownKey");
    }

    #[test]
    fn incoming_offer_subtitle_uses_single_pass_natural_grammar_across_all_locales() {
        for loc in ["en", "fr", "de", "es", "ja"] {
            let cat = Catalog::load(Some(loc));
            let text_sub = cat.format_incoming_offer_subtitle("MacBook", "192.168.1.5", true, 1, 20);
            let one_file =
                cat.format_incoming_offer_subtitle("MacBook", "192.168.1.5", false, 1, 2048);
            let multi_file =
                cat.format_incoming_offer_subtitle("MacBook", "192.168.1.5", false, 3, 4096);
            assert!(text_sub.contains("MacBook") && text_sub.contains("192.168.1.5"));
            assert!(one_file.contains("MacBook") && one_file.contains("2.0 KB"));
            assert!(multi_file.contains("3") && multi_file.contains("4.0 KB"));
            assert!(!text_sub.contains("{sender}") && !multi_file.contains("{count}"));
        }

        // German verb-final natural grammar
        let de = Catalog::load(Some("de"));
        assert_eq!(
            de.format_incoming_offer_subtitle("iPhone", "10.0.0.2", true, 1, 10),
            "iPhone (10.0.0.2) möchte Ihnen eine Textnachricht senden."
        );
        assert_eq!(
            de.format_incoming_offer_subtitle("iPhone", "10.0.0.2", false, 2, 2048),
            "iPhone (10.0.0.2) möchte Ihnen 2 Dateien (2.0 KB) senden."
        );

        // Japanese postposition natural grammar
        let ja = Catalog::load(Some("ja"));
        assert_eq!(
            ja.format_incoming_offer_subtitle("iPhone", "10.0.0.2", true, 1, 10),
            "iPhone（10.0.0.2）からテキストメッセージの送信リクエストがあります。"
        );
        assert_eq!(
            ja.format_incoming_offer_subtitle("iPhone", "10.0.0.2", false, 3, 2048),
            "iPhone（10.0.0.2）から3件のファイル（2.0 KB）の送信リクエストがあります。"
        );

        // Single-pass prevents placeholder re-expansion from untrusted sender alias
        let en = Catalog::load(Some("en"));
        let injected = en.format_incoming_offer_subtitle("{ip} {size}", "10.0.0.9", false, 2, 1024);
        assert_eq!(
            injected,
            "{ip} {size} (10.0.0.9) wants to send you 2 files (1.0 KB)."
        );

        // Empty alias falls back to localized "Device"
        let fr = Catalog::load(Some("fr"));
        let fallback = fr.format_incoming_offer_subtitle("   ", "10.0.0.9", true, 1, 5);
        assert!(fallback.starts_with("Appareil (10.0.0.9)"));
    }

    #[test]
    fn friendly_protocol_error_maps_raw_errors_without_leaking_internals() {
        let en = Catalog::load(Some("en"));
        let fr = Catalog::load(Some("fr"));
        assert_eq!(
            en.friendly_protocol_error("prepare-upload HTTP 429"),
            "Too many PIN attempts. Please wait a moment and try again."
        );
        assert_eq!(
            en.friendly_protocol_error("TLS handshake failed: invalid certificate"),
            "Could not establish an encrypted connection with this device."
        );
        assert_eq!(
            en.friendly_protocol_error("invalid text prepare response: EOF at line 1"),
            "Transfer failed"
        );
        assert_eq!(
            fr.friendly_protocol_error("connection timed out"),
            "Délai de connexion dépassé. Vérifiez que les deux appareils sont sur le même réseau."
        );
    }
}
