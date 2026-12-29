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

case_cli_invalid_port_rejected() {
  RC=0
  /boot/system/apps/Drop --port abc 2>/tmp/drop_bad_port.log || RC=$?
  test "$RC" -ne 0
  grep -qi "port" /tmp/drop_bad_port.log

  RC=0
  /boot/system/apps/Drop --port 0 2>/tmp/drop_zero_port.log || RC=$?
  test "$RC" -ne 0
  grep -qi "port" /tmp/drop_zero_port.log
}

case_widget_autospawn_and_gui_takeover_handback() {
  DEFAULT_CFG="/boot/home/config/settings/RenkuDrop"
  WIDGET_BIN="/boot/system/add-ons/RenkuShell/ControlCenter/renku-drop-widget"
  DROP_SIG="application/x-vnd.RenkuOS-Drop"

  e2e_kill_app "apps/Drop" 2>/dev/null || true
  sleep 0.5
  mkdir -p "$DEFAULT_CFG" "$E2E_DL"
  rm -f "$DEFAULT_CFG/gui-takeover"
  cat > "$DEFAULT_CFG/settings.json" <<EOF
{"alias":"RenkuWidgetE2E","receive_mode":"off","pin":null,"download_dir":"$E2E_DL","port":53317}
EOF

  # 1. Real widget toggle WITHOUT RENKU_DROP_NO_LAUNCH=1 auto-spawns Drop --background
  OUT="$("$WIDGET_BIN" --action toggle)"
  echo "[drop-e2e] widget toggle out: $OUT"
  echo "$OUT" | grep -q '"active":true'
  grep -q '"ask_first"' "$DEFAULT_CFG/settings.json"

  BG_UP=0
  for _ in $(seq 1 30); do
    if curl -kfsS --max-time 2 "https://127.0.0.1:53317/api/localsend/v2/info" 2>/dev/null | grep -q "RenkuWidgetE2E"; then
      BG_UP=1
      break
    fi
    sleep 0.5
  done
  echo "[drop-e2e] BG_UP=$BG_UP"
  test "$BG_UP" -eq 1
  ps | grep -Eq "[D]rop --background"

  # 2. Live GUI takeover from running --background (default settings dir -> allow_bg_handoff=true)
  /boot/system/apps/Drop --light --tab receive < /dev/null > /tmp/drop_gui_takeover.log 2>&1 &
  GUI_PID=$!
  e2e_wait_proc "apps/Drop" 15

  BG_YIELDED=0
  for _ in $(seq 1 30); do
    if [ -f "$DEFAULT_CFG/gui-takeover" ] && ! ps | grep -Eq "[D]rop --background"; then
      BG_YIELDED=1
      break
    fi
    sleep 0.3
  done
  echo "[drop-e2e] BG_YIELDED=$BG_YIELDED"
  if [ "$BG_YIELDED" -ne 1 ]; then
    ls -la "$DEFAULT_CFG" 2>&1 || true
    ps | grep -i "[D]rop" 2>&1 || true
    cat /tmp/drop_gui_takeover.log 2>&1 || true
  fi
  test "$BG_YIELDED" -eq 1
  kill -0 "$GUI_PID"
  GUI_UP=0
  for _ in $(seq 1 30); do
    if curl -kfsS --max-time 2 "https://127.0.0.1:53317/api/localsend/v2/info" 2>/dev/null | grep -q "RenkuWidgetE2E"; then
      GUI_UP=1
      break
    fi
    sleep 0.5
  done
  echo "[drop-e2e] GUI_UP=$GUI_UP"
  test "$GUI_UP" -eq 1

  # 3. Clean handback to Drop --background on graceful GUI exit
  hey "$DROP_SIG" quit >/dev/null 2>&1 || true
  GUI_EXITED=0
  for _ in $(seq 1 30); do
    if ! kill -0 "$GUI_PID" 2>/dev/null; then
      GUI_EXITED=1
      break
    fi
    sleep 0.3
  done
  echo "[drop-e2e] GUI_EXITED=$GUI_EXITED"
  test "$GUI_EXITED" -eq 1
  wait "$GUI_PID" 2>/dev/null || true

  HANDBACK_OK=0
  for _ in $(seq 1 30); do
    if ps | grep -Eq "[D]rop --background" && curl -kfsS --max-time 2 "https://127.0.0.1:53317/api/localsend/v2/info" 2>/dev/null | grep -q "RenkuWidgetE2E"; then
      HANDBACK_OK=1
      break
    fi
    sleep 0.5
  done
  echo "[drop-e2e] HANDBACK_OK=$HANDBACK_OK"
  test "$HANDBACK_OK" -eq 1

  # Clean up: flip receive_mode to off and verify background receiver exits cleanly
  cat > "$DEFAULT_CFG/settings.json" <<EOF
{"alias":"RenkuWidgetE2E","receive_mode":"off","pin":null,"download_dir":"$E2E_DL","port":53317}
EOF
  for _ in $(seq 1 25); do
    if ! ps | grep -Eq "[D]rop --background"; then
      break
    fi
    sleep 0.3
  done
  e2e_kill_app "apps/Drop" 2>/dev/null || true
}

e2e_run "Binaries, host mock check & Control Center widget 3-state cycle" case_binaries_and_widget_cycle
e2e_run "CLI rejects invalid/zero --port arguments with non-zero exit" case_cli_invalid_port_rejected
e2e_run "Background receiver: HTTPS+mTLS file receive, collision rename & traversal guard" case_bg_start_and_file_collision_traversal
e2e_run "Background receiver: text snippet 204, history.json & cancel token revocation" case_bg_text_snippet_and_cancel
e2e_run "Background receiver: live PIN reload, 401/429 lockout & receive_mode=off exit" case_bg_live_pin_lockout_and_off_exit
e2e_run "Guest->Host --probe, multi-file + folder upload SHA-256 & --send-text" case_guest_to_host_probe_files_folder_text
e2e_run "Guest->Host PIN enforcement (401/200) and decline rejection (403)" case_guest_to_host_pin_and_decline
e2e_run "GUI across Send (Light FR), Receive (Dark EN) & History (Dark JA)" case_gui_all_three_tabs_and_themes
e2e_run "Widget auto-spawns Drop --background, live GUI takeover & clean handback" case_widget_autospawn_and_gui_takeover_handback
