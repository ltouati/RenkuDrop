#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test suite for RenkuDrop with per-case ✓/✗ reporting.

set -euo pipefail

MOCK_URL="${RENKU_MOCK_LOCALSEND_URL:?RENKU_MOCK_LOCALSEND_URL not set}"
MOCK_PORT="${RENKU_MOCK_LOCALSEND_PORT:?RENKU_MOCK_LOCALSEND_PORT not set}"
MOCK_FP="${RENKU_MOCK_LOCALSEND_FP:?RENKU_MOCK_LOCALSEND_FP not set}"
MOCK_ADDR="10.0.2.2:${MOCK_PORT}"
E2E_CFG="/tmp/e2e_drop_cfg"
E2E_DL="/tmp/e2e_drop_dl"

case_binaries_and_widget_cycle() {
  test -x /boot/system/apps/Drop
  test -x /boot/system/add-ons/RenkuShell/ControlCenter/renku-drop-widget
  /boot/system/apps/Drop --help
  curl -kfsS "$MOCK_URL/api/localsend/v2/info" | grep -q "Mock iPhone"

  WIDGET_CFG="/tmp/e2e_drop_widget_cfg"
  rm -rf "$WIDGET_CFG" && mkdir -p "$WIDGET_CFG"
  WIDGET_BIN="/boot/system/add-ons/RenkuShell/ControlCenter/renku-drop-widget"
  RENKU_DROP_NO_LAUNCH=1 "$WIDGET_BIN" --settings-dir "$WIDGET_CFG" --render | grep -q '"id"'
  RENKU_DROP_NO_LAUNCH=1 "$WIDGET_BIN" --settings-dir "$WIDGET_CFG" --action toggle >/dev/null
  grep -q '"quick_save"' "$WIDGET_CFG/settings.json"
  RENKU_DROP_NO_LAUNCH=1 "$WIDGET_BIN" --settings-dir "$WIDGET_CFG" --action toggle >/dev/null
  grep -q '"off"' "$WIDGET_CFG/settings.json"
  RENKU_DROP_NO_LAUNCH=1 "$WIDGET_BIN" --settings-dir "$WIDGET_CFG" --action toggle >/dev/null
  grep -q '"ask_first"' "$WIDGET_CFG/settings.json"
}

case_bg_start_and_file_collision_traversal() {
  rm -rf "$E2E_CFG" "$E2E_DL" && mkdir -p "$E2E_CFG" "$E2E_DL"
  cat > "$E2E_CFG/settings.json" <<EOF
{"alias":"RenkuCI","receive_mode":"quick_save","pin":null,"download_dir":"$E2E_DL","port":53317}
EOF
  /boot/system/apps/Drop --background --settings-dir "$E2E_CFG" --download-dir "$E2E_DL" --port 53317 \
    < /dev/null > /tmp/drop_bg.log 2>&1 &
  echo "$!" > /tmp/drop_bg.pid
  for _ in $(seq 1 30); do
    curl -kfsS --max-time 2 "https://127.0.0.1:53317/api/localsend/v2/info" 2>/dev/null | grep -q "RenkuCI" && break
    sleep 0.5
  done
  curl -kfsS "https://127.0.0.1:53317/api/localsend/v2/info" | grep -q "RenkuCI"

  # Single file + collision rename
  curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"send_file","fileName":"ci_payload.txt","content":"Hello RenkuOS QEMU E2E!"}' \
    "$MOCK_URL/_mock/push-to-guest" | grep -q '"ok": true'
  grep -qx "Hello RenkuOS QEMU E2E!" "$E2E_DL/ci_payload.txt"

  curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"send_file","fileName":"ci_payload.txt","content":"Second version no clobber"}' \
    "$MOCK_URL/_mock/push-to-guest" | grep -q '"ok": true'
  grep -qx "Hello RenkuOS QEMU E2E!" "$E2E_DL/ci_payload.txt"
  grep -qx "Second version no clobber" "$E2E_DL/ci_payload (1).txt"

  # Path traversal sanitization
  curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"send_file","fileName":"../../etc/evil_escape.txt","content":"sanitized"}' \
    "$MOCK_URL/_mock/push-to-guest" | grep -q '"ok": true'
  test -f "$E2E_DL/evil_escape.txt"
  test ! -f /tmp/evil_escape.txt
}

case_bg_text_snippet_and_cancel() {
  TXT_RES="$(curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"send_text","text":"Snippet from Mock iPhone"}' \
    "$MOCK_URL/_mock/push-to-guest")"
  echo "$TXT_RES" | grep -q '"status": 204'
  sleep 0.5
  grep -q "Snippet from Mock iPhone" "$E2E_CFG/history.json"

  CANCEL_RES="$(curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"prepare_and_cancel","fileName":"cancelled.txt"}' \
    "$MOCK_URL/_mock/push-to-guest")"
  echo "$CANCEL_RES" | grep -q '"ok": true'
  test ! -f "$E2E_DL/cancelled.txt"
}

case_bg_live_pin_lockout_and_off_exit() {
  BG_PID="$(cat /tmp/drop_bg.pid)"
  cat > "$E2E_CFG/settings.json" <<EOF
{"alias":"RenkuCI","receive_mode":"quick_save","pin":"4242","download_dir":"$E2E_DL","port":53317}
EOF
  sleep 2
  curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"send_file","pin":"4242","fileName":"pin_ok.txt","content":"authorized"}' \
    "$MOCK_URL/_mock/push-to-guest" | grep -q '"ok": true'
  test -f "$E2E_DL/pin_ok.txt"

  for _ in 1 2 3 4; do
    curl -kfsS -X POST -H "Content-Type: application/json" \
      -d '{"host":"127.0.0.1","port":15331,"action":"send_file","pin":"0000","fileName":"nope.txt","content":"x"}' \
      "$MOCK_URL/_mock/push-to-guest" | grep -q '"status": 401'
  done
  LOCK_RES="$(curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"send_file","pin":"0000","fileName":"nope.txt","content":"x"}' \
    "$MOCK_URL/_mock/push-to-guest")"
  if ! echo "$LOCK_RES" | grep -q '"status": 429'; then
    curl -kfsS -X POST -H "Content-Type: application/json" \
      -d '{"host":"127.0.0.1","port":15331,"action":"send_file","pin":"0000","fileName":"nope.txt","content":"x"}' \
      "$MOCK_URL/_mock/push-to-guest" | grep -q '"status": 429'
  fi

  cat > "$E2E_CFG/settings.json" <<EOF
{"alias":"RenkuCI","receive_mode":"off","pin":null,"download_dir":"$E2E_DL","port":53317}
EOF
  BG_EXITED=0
  for _ in $(seq 1 25); do
    if ! kill -0 "$BG_PID" 2>/dev/null; then
      BG_EXITED=1
      break
    fi
    sleep 0.3
  done
  test "$BG_EXITED" -eq 1
  rm -f /tmp/drop_bg.pid
}

case_guest_to_host_probe_files_folder_text() {
  PROBE_OUT="$(/boot/system/apps/Drop --probe "$MOCK_ADDR")"
  echo "$PROBE_OUT" | grep -q "Mock iPhone"
  echo "$PROBE_OUT" | grep -qi "$MOCK_FP"

  SEND_DIR="/tmp/e2e_drop_send"
  rm -rf "$SEND_DIR" && mkdir -p "$SEND_DIR/sub"
  printf 'alpha-content\n' > "$SEND_DIR/alpha.txt"
  printf 'nested-beta-content\n' > "$SEND_DIR/sub/beta.txt"
  ALPHA_SHA="$(sha256sum "$SEND_DIR/alpha.txt" | awk '{print $1}')"
  BETA_SHA="$(sha256sum "$SEND_DIR/sub/beta.txt" | awk '{print $1}')"

  /boot/system/apps/Drop --send-file "$MOCK_ADDR" "$SEND_DIR/alpha.txt" "$SEND_DIR/sub"
  /boot/system/apps/Drop --send-text "$MOCK_ADDR" "Hello from RenkuOS Drop CLI E2E"

  REP="$(curl -kfsS "$MOCK_URL/_mock/report")"
  echo "$REP" | grep -q "$ALPHA_SHA"
  echo "$REP" | grep -q "$BETA_SHA"
  echo "$REP" | grep -q "Hello from RenkuOS Drop CLI E2E"
}

case_guest_to_host_pin_and_decline() {
  SEND_DIR="/tmp/e2e_drop_send"
  curl -kfsS -X POST -H "Content-Type: application/json" -d '{"pin":"7373","decline":false}' "$MOCK_URL/_mock/config" >/dev/null
  RC=0
  /boot/system/apps/Drop --send-file "$MOCK_ADDR" "$SEND_DIR/alpha.txt" 2>/tmp/drop_pin_err.log || RC=$?
  test "$RC" -eq 3
  /boot/system/apps/Drop --send-file "$MOCK_ADDR" --pin 7373 "$SEND_DIR/alpha.txt"

  curl -kfsS -X POST -H "Content-Type: application/json" -d '{"pin":null,"decline":true}' "$MOCK_URL/_mock/config" >/dev/null
  RC=0
  /boot/system/apps/Drop --send-file "$MOCK_ADDR" "$SEND_DIR/alpha.txt" 2>/tmp/drop_dec_err.log || RC=$?
  test "$RC" -eq 4
  curl -kfsS -X POST -H "Content-Type: application/json" -d '{"pin":null,"decline":false}' "$MOCK_URL/_mock/config" >/dev/null
}

case_gui_all_three_tabs_and_themes() {
  cat > "$E2E_CFG/settings.json" <<EOF
{"alias":"RenkuCI","receive_mode":"quick_save","pin":null,"download_dir":"$E2E_DL","port":53317}
EOF
  /boot/system/apps/Drop --settings-dir "$E2E_CFG" --download-dir "$E2E_DL" --port 53317 \
    --light --locale fr --tab send "$E2E_DL/ci_payload.txt" < /dev/null > /tmp/drop_gui_send.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Drop" 15
  sleep 2.5
  curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"register"}' "$MOCK_URL/_mock/push-to-guest" >/dev/null || true
  sleep 1
  e2e_screenshot drop_send_light_fr
  kill -0 "$PID"
  e2e_kill_app "apps/Drop"
  wait "$PID" 2>/dev/null || true

  for spec in "drop_receive_dark_en:--dark --locale en --tab receive" "drop_history_dark_ja:--dark --locale ja --tab history"; do
    SHOT="${spec%%:*}"
    FLAGS="${spec#*:}"
    # shellcheck disable=SC2086
    /boot/system/apps/Drop --settings-dir "$E2E_CFG" --download-dir "$E2E_DL" --port 53317 $FLAGS \
      < /dev/null > "/tmp/${SHOT}.log" 2>&1 &
    PID=$!
    e2e_wait_proc "apps/Drop" 15
    sleep 2
    e2e_screenshot "$SHOT"
    kill -0 "$PID"
    e2e_kill_app "apps/Drop"
    wait "$PID" 2>/dev/null || true
  done
}

e2e_run "Binaries, host mock check & Control Center widget 3-state cycle" case_binaries_and_widget_cycle
e2e_run "Background receiver: HTTPS+mTLS file receive, collision rename & traversal guard" case_bg_start_and_file_collision_traversal
e2e_run "Background receiver: text snippet 204, history.json & cancel token revocation" case_bg_text_snippet_and_cancel
e2e_run "Background receiver: live PIN reload, 401/429 lockout & receive_mode=off exit" case_bg_live_pin_lockout_and_off_exit
e2e_run "Guest->Host --probe, multi-file + folder upload SHA-256 & --send-text" case_guest_to_host_probe_files_folder_text
e2e_run "Guest->Host PIN enforcement (401/200) and decline rejection (403)" case_guest_to_host_pin_and_decline
e2e_run "GUI across Send (Light FR), Receive (Dark EN) & History (Dark JA)" case_gui_all_three_tabs_and_themes
