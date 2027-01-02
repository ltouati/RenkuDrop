// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_drop_core::model::{DropSettings, ReceiveMode, random_hex};
use std::process::Command;

#[test]
fn cli_rejects_invalid_and_zero_port_arguments() {
    let bin = env!("CARGO_BIN_EXE_renku-drop");
    let dir = std::env::temp_dir().join(format!(
        "renku_drop_cli_port_{}_{}",
        std::process::id(),
        random_hex(6).unwrap()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    DropSettings {
        receive_mode: ReceiveMode::Off,
        ..DropSettings::default()
    }
    .save_to_dir(&dir)
    .unwrap();
    let dir_s = dir.to_string_lossy().to_string();

    // Non-numeric --port must fail non-zero and must NOT fall through into initial_files.
    let out_abc = Command::new(bin)
        .args(["--settings-dir", &dir_s, "--background", "--port", "abc"])
        .output()
        .expect("failed to run renku-drop --port abc");
    assert!(
        !out_abc.status.success(),
        "--port abc must exit non-zero, got {:?}",
        out_abc.status
    );
    let err_abc = String::from_utf8_lossy(&out_abc.stderr);
    assert!(
        err_abc.to_lowercase().contains("port"),
        "expected stderr to mention port, got: {err_abc}"
    );

    // Port 0 must be rejected on CLI.
    let out_zero = Command::new(bin)
        .args(["--settings-dir", &dir_s, "--background", "--port", "0"])
        .output()
        .expect("failed to run renku-drop --port 0");
    assert!(
        !out_zero.status.success(),
        "--port 0 must exit non-zero, got {:?}",
        out_zero.status
    );

    // Out-of-range port (>65535) must fail non-zero.
    let out_big = Command::new(bin)
        .args(["--settings-dir", &dir_s, "--background", "--port", "70000"])
        .output()
        .expect("failed to run renku-drop --port 70000");
    assert!(
        !out_big.status.success(),
        "--port 70000 must exit non-zero, got {:?}",
        out_big.status
    );

    // Missing value after --port must fail non-zero.
    let out_missing = Command::new(bin)
        .args(["--settings-dir", &dir_s, "--background", "--port"])
        .output()
        .expect("failed to run renku-drop --port");
    assert!(
        !out_missing.status.success(),
        "bare --port must exit non-zero, got {:?}",
        out_missing.status
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_rejects_unknown_flags_with_usage_error() {
    let bin = env!("CARGO_BIN_EXE_renku-drop");
    let out = Command::new(bin)
        .args(["--unknown-option"])
        .output()
        .expect("failed to run renku-drop --unknown-option");
    assert!(
        !out.status.success(),
        "unknown flag must exit non-zero, got {:?}",
        out.status
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--unknown-option") && err.contains("--help"),
        "expected usage error mentioning flag and --help, got: {err}"
    );
}
