// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_drop_core::model::{read_private_file_capped, sanitize_display_text};
use renku_kit::os_util::safe_locale_code;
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
        let locale = detect_locale(locale_override);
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
}

fn detect_locale(override_code: Option<&str>) -> String {
    if let Some(raw) = override_code {
        let clean = safe_locale_code(raw);
        if !clean.is_empty() {
            return clean;
        }
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(raw) = std::env::var(var) {
            let clean = safe_locale_code(&raw);
            if !clean.is_empty() {
                return clean;
            }
        }
    }
    "en".to_string()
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
        assert_eq!(fr.tr("UnknownKey"), "UnknownKey");
    }
}
