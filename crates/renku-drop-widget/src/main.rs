// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_drop_core::model::{
    DropSettings, ReceiveMode, default_settings_dir, detect_system_locale,
    is_regular_file_nofollow, sanitize_display_text,
};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

const EN_CATKEYS: &str = include_str!("../../../data/catalogs/en.catkeys");
const FR_CATKEYS: &str = include_str!("../../../data/catalogs/fr.catkeys");
const DE_CATKEYS: &str = include_str!("../../../data/catalogs/de.catkeys");
const ES_CATKEYS: &str = include_str!("../../../data/catalogs/es.catkeys");
const JA_CATKEYS: &str = include_str!("../../../data/catalogs/ja.catkeys");

fn lookup_catkey(raw: &str, target_key: &str) -> Option<String> {
    for (idx, line) in raw.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(4, '\t');
        let Some(key) = parts.next() else { continue };
        if key != target_key {
            continue;
        }
        let _ctx = parts.next();
        let _comment = parts.next();
        if let Some(val) = parts.next()
            && !val.is_empty()
        {
            return Some(sanitize_display_text(val));
        }
    }
    None
}

fn localized_tr(key: &str, locale: &str) -> String {
    let embedded = match locale {
        "fr" => Some(FR_CATKEYS),
        "de" => Some(DE_CATKEYS),
        "es" => Some(ES_CATKEYS),
        "ja" => Some(JA_CATKEYS),
        _ => None,
    };
    embedded
        .and_then(|raw| lookup_catkey(raw, key))
        .or_else(|| lookup_catkey(EN_CATKEYS, key))
        .unwrap_or_else(|| key.to_string())
}

fn localized_mode_subtitle(mode: ReceiveMode, locale: &str) -> String {
    localized_tr(mode.label_key(), locale)
}

fn render_widget_json(settings: &DropSettings, locale: &str) -> String {
    let active = settings.receive_mode.is_accepting();
    let title = localized_tr("Drop", locale);
    let subtitle = localized_mode_subtitle(settings.receive_mode, locale);
    let obj = serde_json::json!({
        "id": "renku-drop",
        "kind": "toggle",
        "title": title,
        "subtitle": subtitle,
        "icon": "wifi",
        "active": active,
        "accent": "#2f7cf6",
        "order": 25
    });
    obj.to_string()
}

fn ensure_drop_running_if_present() {
    if std::env::var_os("RENKU_DROP_NO_LAUNCH").is_some() {
        return;
    }
    let app = Path::new("/boot/system/apps/Drop");
    if !is_regular_file_nofollow(app) {
        return;
    }
    // Always spawn headless `--background` without relying on a racy `ps` check:
    // if Drop (GUI or background) already owns port 53317, the new `--background`
    // process exits quietly; if a previous instance is shutting down after rapid
    // QuickSave -> Off -> AskFirst toggling, it retries cleanly and takes over.
    let _ = Command::new(app)
        .arg("--background")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn handle_invocation_with_locale(
    settings_dir: &Path,
    args: &[String],
    locale: &str,
) -> Result<String, String> {
    let mut settings = DropSettings::load_from_dir(settings_dir);
    let mut is_toggle = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--action" && args.get(i + 1).is_some_and(|a| a == "toggle" || a == "trigger")
        {
            is_toggle = true;
            i += 2;
            continue;
        }
        i += 1;
    }

    if is_toggle {
        settings.receive_mode = settings.receive_mode.next_cycle();
        settings.save_to_dir(settings_dir)?;
        if settings.receive_mode.is_accepting() {
            ensure_drop_running_if_present();
        }
    }

    Ok(render_widget_json(&settings, locale))
}

fn handle_invocation(settings_dir: &Path, args: &[String]) -> Result<String, String> {
    let locale = detect_system_locale(None);
    handle_invocation_with_locale(settings_dir, args, &locale)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let settings_dir = args
        .windows(2)
        .find(|w| w[0] == "--settings-dir")
        .map(|w| PathBuf::from(&w[1]))
        .filter(|p| p.is_absolute() && !p.components().any(|c| matches!(c, Component::ParentDir)))
        .unwrap_or_else(default_settings_dir);

    match handle_invocation(&settings_dir, &args) {
        Ok(json) => println!("{json}"),
        Err(e) => {
            eprintln!("renku-drop-widget error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use renku_drop_core::model::random_hex;

    #[test]
    fn widget_renders_and_cycles_receive_modes_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "renku_drop_widget_test_{}",
            random_hex(6).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Default is AskFirst (active: true)
        let r0 = handle_invocation_with_locale(&dir, &["--render".into()], "en").unwrap();
        let v0: serde_json::Value = serde_json::from_str(&r0).unwrap();
        assert_eq!(v0["id"], "renku-drop");
        assert_eq!(v0["kind"], "toggle");
        assert_eq!(v0["subtitle"], "Ask First");
        assert_eq!(v0["active"], true);

        // Localized French subtitle renders cleanly from shared .catkeys
        let fr0 = handle_invocation_with_locale(&dir, &["--render".into()], "fr").unwrap();
        let vfr: serde_json::Value = serde_json::from_str(&fr0).unwrap();
        assert_eq!(vfr["subtitle"], "Demander");

        // Toggle 1: AskFirst -> QuickSave
        let r1 = handle_invocation_with_locale(&dir, &["--action".into(), "toggle".into()], "en")
            .unwrap();
        let v1: serde_json::Value = serde_json::from_str(&r1).unwrap();
        assert_eq!(v1["subtitle"], "Quick Save");
        assert_eq!(v1["active"], true);

        let fr1 = handle_invocation_with_locale(&dir, &["--render".into()], "fr").unwrap();
        let vfr1: serde_json::Value = serde_json::from_str(&fr1).unwrap();
        assert_eq!(vfr1["subtitle"], "Réception auto");

        // Toggle 2: QuickSave -> Off
        let r2 = handle_invocation_with_locale(&dir, &["--action".into(), "toggle".into()], "en")
            .unwrap();
        let v2: serde_json::Value = serde_json::from_str(&r2).unwrap();
        assert_eq!(v2["subtitle"], "Off");
        assert_eq!(v2["active"], false);

        // Toggle 3: Off -> AskFirst
        let r3 = handle_invocation_with_locale(&dir, &["--action".into(), "toggle".into()], "en")
            .unwrap();
        let v3: serde_json::Value = serde_json::from_str(&r3).unwrap();
        assert_eq!(v3["subtitle"], "Ask First");
        assert_eq!(v3["active"], true);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
