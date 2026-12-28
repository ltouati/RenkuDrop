// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_drop_core::model::{
    DropSettings, ReceiveMode, default_settings_dir, detect_system_locale,
    is_regular_file_nofollow,
};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

fn localized_mode_subtitle(mode: ReceiveMode, locale: &str) -> &'static str {
    match (locale, mode) {
        ("fr", ReceiveMode::AskFirst) => "Demander",
        ("fr", ReceiveMode::QuickSave) => "Enreg. rapide",
        ("fr", ReceiveMode::Off) => "Désactivé",
        ("de", ReceiveMode::AskFirst) => "Nachfragen",
        ("de", ReceiveMode::QuickSave) => "Schnell speichern",
        ("de", ReceiveMode::Off) => "Aus",
        ("es", ReceiveMode::AskFirst) => "Preguntar",
        ("es", ReceiveMode::QuickSave) => "Guardado rápido",
        ("es", ReceiveMode::Off) => "Desactivado",
        ("ja", ReceiveMode::AskFirst) => "毎回確認",
        ("ja", ReceiveMode::QuickSave) => "自動保存",
        ("ja", ReceiveMode::Off) => "オフ",
        (_, ReceiveMode::AskFirst) => "Ask First",
        (_, ReceiveMode::QuickSave) => "Quick Save",
        (_, ReceiveMode::Off) => "Off",
    }
}

fn render_widget_json(settings: &DropSettings, locale: &str) -> String {
    let active = settings.receive_mode.is_accepting();
    let subtitle = localized_mode_subtitle(settings.receive_mode, locale);
    let obj = serde_json::json!({
        "id": "renku-drop",
        "kind": "toggle",
        "title": "Drop",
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
    let ps_bin = Path::new("/bin/ps");
    if is_regular_file_nofollow(ps_bin)
        && let Ok(out) = Command::new(ps_bin)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(cmd) = line.split_whitespace().next()
                && (cmd == "/boot/system/apps/Drop" || cmd.ends_with("/renku-drop"))
            {
                return;
            }
        }
    }
    let _ = Command::new(app)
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

        // Localized French subtitle renders cleanly
        let fr0 = handle_invocation_with_locale(&dir, &["--render".into()], "fr").unwrap();
        let vfr: serde_json::Value = serde_json::from_str(&fr0).unwrap();
        assert_eq!(vfr["subtitle"], "Demander");

        // Toggle 1: AskFirst -> QuickSave
        let r1 = handle_invocation_with_locale(&dir, &["--action".into(), "toggle".into()], "en")
            .unwrap();
        let v1: serde_json::Value = serde_json::from_str(&r1).unwrap();
        assert_eq!(v1["subtitle"], "Quick Save");
        assert_eq!(v1["active"], true);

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
