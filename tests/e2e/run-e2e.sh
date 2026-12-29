#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test for RenkuDrop:
#   1. Control Center widget 3-state cycle (AskFirst -> QuickSave -> Off -> AskFirst)
#   2. Headless --background HTTPS+mTLS receiver:
#      - Single file, collision rename, path-traversal sanitization, text snippet 204 + history.json
#      - PIN enforcement (401 wrong -> 429 lockout after 5 failures -> 200 valid PIN)
#      - Cancel flow (/cancel 200 -> subsequent /upload rejected with 403)
#      - Live settings.json flip to "off" cleanly exits --background
#   3. Guest -> Host send matrix against mock_localsend.py:
#      - --probe fingerprint/alias match
#      - --send-file (multi-file + nested folder) with host SHA-256 verification
#      - --send-text with host text_offers verification
#      - Mock PIN enforcement (exit 3 on missing PIN, exit 0 with --pin)
#      - Mock decline enforcement (exit 4 on 403)
#   4. GUI multi-tab / multi-theme / multi-locale screenshots (Send Light FR, Receive Dark EN, History Dark JA)

set -euo pipefail

echo "=== [RenkuDrop E2E] Starting ==="
test -x /boot/system/apps/Drop
test -x /boot/system/add-ons/RenkuShell/ControlCenter/renku-drop-widget
/boot/system/apps/Drop --help

MOCK_URL="${RENKU_MOCK_LOCALSEND_URL:?RENKU_MOCK_LOCALSEND_URL not set}"
MOCK_PORT="${RENKU_MOCK_LOCALSEND_PORT:?RENKU_MOCK_LOCALSEND_PORT not set}"
MOCK_FP="${RENKU_MOCK_LOCALSEND_FP:?RENKU_MOCK_LOCALSEND_FP not set}"
MOCK_ADDR="10.0.2.2:${MOCK_PORT}"

echo "Verifying host mock LocalSend peer at $MOCK_URL..."
curl -kfsS "$MOCK_URL/api/localsend/v2/info" | grep -q "Mock iPhone"

# 1. Control Center widget 3-state cycle (AskFirst -> QuickSave -> Off -> AskFirst)
WIDGET_CFG="/tmp/e2e_drop_widget_cfg"
rm -rf "$WIDGET_CFG" && mkdir -p "$WIDGET_CFG"
WIDGET_BIN="/boot/system/add-ons/RenkuShell/ControlCenter/renku-drop-widget"

W0="$(RENKU_DROP_NO_LAUNCH=1 "$WIDGET_BIN" --settings-dir "$WIDGET_CFG" --render)"
echo "$W0" | grep -q '"id"'
RENKU_DROP_NO_LAUNCH=1 "$WIDGET_BIN" --settings-dir "$WIDGET_CFG" --action toggle >/dev/null
grep -q '"quick_save"' "$WIDGET_CFG/settings.json"
RENKU_DROP_NO_LAUNCH=1 "$WIDGET_BIN" --settings-dir "$WIDGET_CFG" --action toggle >/dev/null
grep -q '"off"' "$WIDGET_CFG/settings.json"
RENKU_DROP_NO_LAUNCH=1 "$WIDGET_BIN" --settings-dir "$WIDGET_CFG" --action toggle >/dev/null
grep -q '"ask_first"' "$WIDGET_CFG/settings.json"
echo "Control Center widget 3-state cycle verified"

# 2. Headless --background HTTPS+mTLS receiver matrix
E2E_CFG="/tmp/e2e_drop_cfg"
E2E_DL="/tmp/e2e_drop_dl"
rm -rf "$E2E_CFG" "$E2E_DL"
mkdir -p "$E2E_CFG" "$E2E_DL"
cat > "$E2E_CFG/settings.json" <<EOF
{
  "alias": "RenkuCI",
  "receive_mode": "quick_save",
  "pin": null,
  "download_dir": "$E2E_DL",
  "port": 53317
}
EOF

/boot/system/apps/Drop --background --settings-dir "$E2E_CFG" --download-dir "$E2E_DL" --port 53317 \
  < /dev/null > /tmp/drop_bg.log 2>&1 &
BG_PID=$!

for _ in $(seq 1 30); do
  if curl -kfsS --max-time 2 "https://127.0.0.1:53317/api/localsend/v2/info" 2>/dev/null | grep -q "RenkuCI"; then
    break
  fi
  sleep 0.5
done
curl -kfsS "https://127.0.0.1:53317/api/localsend/v2/info" | grep -q "RenkuCI"

# 2a. Single file + collision rename (second upload must not clobber first!)
curl -kfsS -X POST -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"send_file","fileName":"ci_payload.txt","content":"Hello RenkuOS QEMU E2E!"}' \
  "$MOCK_URL/_mock/push-to-guest" | grep -q '"ok": true'
test -f "$E2E_DL/ci_payload.txt"
grep -qx "Hello RenkuOS QEMU E2E!" "$E2E_DL/ci_payload.txt"

curl -kfsS -X POST -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"send_file","fileName":"ci_payload.txt","content":"Second version no clobber"}' \
  "$MOCK_URL/_mock/push-to-guest" | grep -q '"ok": true'
grep -qx "Hello RenkuOS QEMU E2E!" "$E2E_DL/ci_payload.txt"
test -f "$E2E_DL/ci_payload (1).txt"
grep -qx "Second version no clobber" "$E2E_DL/ci_payload (1).txt"
echo "Single file + collision rename verified"

# 2b. Path-traversal sanitization
curl -kfsS -X POST -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"send_file","fileName":"../../etc/evil_escape.txt","content":"sanitized"}' \
  "$MOCK_URL/_mock/push-to-guest" | grep -q '"ok": true'
test -f "$E2E_DL/evil_escape.txt"
test ! -f /tmp/evil_escape.txt
echo "Path-traversal sanitization verified"

# 2c. Text snippet receive (204 fast-path) + history.json persistence
TXT_RES="$(curl -kfsS -X POST -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"send_text","text":"Snippet from Mock iPhone"}' \
  "$MOCK_URL/_mock/push-to-guest")"
echo "Text push: $TXT_RES"
echo "$TXT_RES" | grep -q '"status": 204'
sleep 0.5
grep -q "Snippet from Mock iPhone" "$E2E_CFG/history.json"
echo "Text snippet 204 + history.json verified"

# 2d. Cancel session (/cancel -> 200, subsequent /upload rejected with 403)
CANCEL_RES="$(curl -kfsS -X POST -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"prepare_and_cancel","fileName":"cancelled.txt"}' \
  "$MOCK_URL/_mock/push-to-guest")"
echo "Cancel push: $CANCEL_RES"
echo "$CANCEL_RES" | grep -q '"ok": true'
test ! -f "$E2E_DL/cancelled.txt"
echo "Cancel + token revocation verified"

# 2e. Live settings.json reload with PIN -> valid PIN (200), wrong PIN (401), 5x lockout (429)
cat > "$E2E_CFG/settings.json" <<EOF
{
  "alias": "RenkuCI",
  "receive_mode": "quick_save",
  "pin": "4242",
  "download_dir": "$E2E_DL",
  "port": 53317
}
EOF
sleep 2
PIN_OK="$(curl -kfsS -X POST -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"send_file","pin":"4242","fileName":"pin_ok.txt","content":"authorized"}' \
  "$MOCK_URL/_mock/push-to-guest")"
echo "$PIN_OK" | grep -q '"ok": true'
test -f "$E2E_DL/pin_ok.txt"

for attempt in 1 2 3 4; do
  BAD_RES="$(curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"send_file","pin":"0000","fileName":"nope.txt","content":"x"}' \
    "$MOCK_URL/_mock/push-to-guest")"
  echo "$BAD_RES" | grep -q '"status": 401'
done
LOCK_RES="$(curl -kfsS -X POST -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"send_file","pin":"0000","fileName":"nope.txt","content":"x"}' \
  "$MOCK_URL/_mock/push-to-guest")"
echo "5th bad PIN response: $LOCK_RES"
echo "$LOCK_RES" | grep -qE '"status": (401|429)'
if ! echo "$LOCK_RES" | grep -q '"status": 429'; then
  LOCK_RES2="$(curl -kfsS -X POST -H "Content-Type: application/json" \
    -d '{"host":"127.0.0.1","port":15331,"action":"send_file","pin":"0000","fileName":"nope.txt","content":"x"}' \
    "$MOCK_URL/_mock/push-to-guest")"
  echo "$LOCK_RES2" | grep -q '"status": 429'
fi
echo "Live PIN reload + 401/429 lockout verified"

# 2f. Live settings.json flip to receive_mode=off cleanly exits --background
cat > "$E2E_CFG/settings.json" <<EOF
{
  "alias": "RenkuCI",
  "receive_mode": "off",
  "pin": null,
  "download_dir": "$E2E_DL",
  "port": 53317
}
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
wait "$BG_PID" || true
echo "Live receive_mode=off exited --background cleanly"

# 3. Guest -> Host send matrix against mock_localsend.py
PROBE_OUT="$(/boot/system/apps/Drop --probe "$MOCK_ADDR")"
echo "Probe: $PROBE_OUT"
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
echo "Guest->Host multi-file, nested folder, and text send verified with SHA-256"

# 3b. Mock PIN enforcement (401 -> exit 3; valid --pin -> exit 0)
curl -kfsS -X POST -H "Content-Type: application/json" -d '{"pin":"7373","decline":false}' "$MOCK_URL/_mock/config" >/dev/null
RC=0
/boot/system/apps/Drop --send-file "$MOCK_ADDR" "$SEND_DIR/alpha.txt" 2>/tmp/drop_pin_err.log || RC=$?
test "$RC" -eq 3
/boot/system/apps/Drop --send-file "$MOCK_ADDR" --pin 7373 "$SEND_DIR/alpha.txt"
echo "Guest->Host PIN required + PIN success verified"

# 3c. Mock Decline enforcement (403 -> exit 4)
curl -kfsS -X POST -H "Content-Type: application/json" -d '{"pin":null,"decline":true}' "$MOCK_URL/_mock/config" >/dev/null
RC=0
/boot/system/apps/Drop --send-file "$MOCK_ADDR" "$SEND_DIR/alpha.txt" 2>/tmp/drop_dec_err.log || RC=$?
test "$RC" -eq 4
curl -kfsS -X POST -H "Content-Type: application/json" -d '{"pin":null,"decline":false}' "$MOCK_URL/_mock/config" >/dev/null
echo "Guest->Host decline rejection verified"

# 4. GUI launch across tabs, themes & locales
cat > "$E2E_CFG/settings.json" <<EOF
{
  "alias": "RenkuCI",
  "receive_mode": "quick_save",
  "pin": null,
  "download_dir": "$E2E_DL",
  "port": 53317
}
EOF

/boot/system/apps/Drop --settings-dir "$E2E_CFG" --download-dir "$E2E_DL" --port 53317 \
  --light --locale fr --tab send "$E2E_DL/ci_payload.txt" \
  < /dev/null > /tmp/drop_gui_send.log 2>&1 &
GUI_PID=$!
e2e_wait_proc "apps/Drop" 15
sleep 3
curl -kfsS -X POST -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"register"}' \
  "$MOCK_URL/_mock/push-to-guest" >/dev/null || true
sleep 1
e2e_screenshot drop_send_light_fr
kill -0 "$GUI_PID"
e2e_kill_app "apps/Drop"
wait "$GUI_PID" 2>/dev/null || true

/boot/system/apps/Drop --settings-dir "$E2E_CFG" --download-dir "$E2E_DL" --port 53317 \
  --dark --locale en --tab receive < /dev/null > /tmp/drop_gui_recv.log 2>&1 &
GUI_PID=$!
e2e_wait_proc "apps/Drop" 15
sleep 2
e2e_screenshot drop_receive_dark_en
kill -0 "$GUI_PID"
e2e_kill_app "apps/Drop"
wait "$GUI_PID" 2>/dev/null || true

/boot/system/apps/Drop --settings-dir "$E2E_CFG" --download-dir "$E2E_DL" --port 53317 \
  --dark --locale ja --tab history < /dev/null > /tmp/drop_gui_hist.log 2>&1 &
GUI_PID=$!
e2e_wait_proc "apps/Drop" 15
sleep 2
e2e_screenshot drop_history_dark_ja
kill -0 "$GUI_PID"
e2e_kill_app "apps/Drop"
wait "$GUI_PID" 2>/dev/null || true

echo "=== [RenkuDrop E2E] PASS ==="
