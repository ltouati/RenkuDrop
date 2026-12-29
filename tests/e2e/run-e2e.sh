#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Live QEMU E2E suite for RenkuDrop:
#   1. Verifies Drop + Control Center widget package installation & JSON protocol.
#   2. Runs headless `Drop --background` in Quick Save mode and drives a real
#      HTTPS+mTLS file transfer from the host LocalSend v2 mock into the guest.
#   3. Launches the GUI `Drop` window (taking over port 53317 from --background),
#      registers the host mock peer into the live UI, and captures a screenshot.

set -euo pipefail

echo "=== [RenkuDrop E2E] Starting ==="
test -x /boot/system/apps/Drop
test -x /boot/system/add-ons/RenkuShell/ControlCenter/renku-drop-widget
test -n "${RENKU_MOCK_LOCALSEND_URL:-}"

# 1. Verify host LocalSend v2 HTTPS mock is reachable from QEMU guest (10.0.2.2)
MOCK_INFO="$(curl -sk --max-time 5 "${RENKU_MOCK_LOCALSEND_URL}/api/localsend/v2/info")"
echo "Mock peer info: ${MOCK_INFO}"
echo "${MOCK_INFO}" | grep -q '"Mock iPhone"'

# 2. Verify Control Center widget JSON contract
WIDGET_OUT="$(/boot/system/add-ons/RenkuShell/ControlCenter/renku-drop-widget --render 2>/dev/null || /boot/system/add-ons/RenkuShell/ControlCenter/renku-drop-widget status)"
echo "Widget output: ${WIDGET_OUT}"
echo "${WIDGET_OUT}" | grep -q '"id"'

# 3. Verify headless --background receiver accepts a real HTTPS+mTLS file upload from host mock
E2E_CFG="/tmp/drop_e2e_cfg"
E2E_DL="/tmp/drop_e2e_downloads"
rm -rf "$E2E_CFG" "$E2E_DL"
mkdir -p "$E2E_CFG" "$E2E_DL"
cat > "$E2E_CFG/settings.json" <<JSON
{
  "alias": "RenkuCI",
  "receive_mode": "quick_save",
  "port": 53317,
  "download_dir": "${E2E_DL}"
}
JSON

/boot/system/apps/Drop --background --settings-dir "$E2E_CFG" --download-dir "$E2E_DL" --port 53317 </dev/null >/tmp/drop_bg.log 2>&1 &
BG_PID=$!
sleep 2

# Verify guest Drop HTTPS server is listening on 53317
GUEST_INFO="$(curl -sk --max-time 5 "https://127.0.0.1:53317/api/localsend/v2/info")"
echo "Guest Drop info: ${GUEST_INFO}"
echo "${GUEST_INFO}" | grep -q '"RenkuCI"'

# Ask host mock to push a real file over HTTPS+mTLS via QEMU hostfwd (15331 -> 53317)
PUSH_RES="$(curl -sk --max-time 10 -X POST "${RENKU_MOCK_LOCALSEND_URL}/_mock/push-to-guest" \
  -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"send_file","fileName":"ci_payload.txt","content":"RenkuOS Drop QEMU E2E Verified!"}')"
echo "Host->Guest file push result: ${PUSH_RES}"
echo "${PUSH_RES}" | grep -q '"ok": true'

# Verify exact received file bytes inside Haiku guest
sleep 1
test -f "${E2E_DL}/ci_payload.txt"
RECEIVED="$(cat "${E2E_DL}/ci_payload.txt")"
echo "Received file content: ${RECEIVED}"
test "${RECEIVED}" = "RenkuOS Drop QEMU E2E Verified!"

# 4. Launch Drop GUI with a sample queued file (verifying clean takeover & rendering)
SAMPLE_FILE="/tmp/drop_e2e_sample.txt"
printf 'Sample queued file for RenkuDrop GUI E2E\n' > "$SAMPLE_FILE"
/boot/system/apps/Drop --light --locale fr --settings-dir "$E2E_CFG" --download-dir "$E2E_DL" --port 53317 "$SAMPLE_FILE" </dev/null >/tmp/drop_gui.log 2>&1 &
sleep 3

# Register mock peer into live GUI Drop via host mock
REG_RES="$(curl -sk --max-time 10 -X POST "${RENKU_MOCK_LOCALSEND_URL}/_mock/push-to-guest" \
  -H "Content-Type: application/json" \
  -d '{"host":"127.0.0.1","port":15331,"action":"register"}')"
echo "Peer register into GUI: ${REG_RES}"
echo "${REG_RES}" | grep -q '"ok": true'
sleep 1

e2e_wait_proc "/boot/system/apps/Drop" 10
e2e_screenshot drop_gui
e2e_kill_app "/boot/system/apps/Drop"
kill -9 "$BG_PID" 2>/dev/null || true

echo "=== [RenkuDrop E2E] PASS ==="
