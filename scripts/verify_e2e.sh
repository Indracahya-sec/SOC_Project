#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# SOC-Server End-to-End Verification Script
# Tests the complete Inspect -> Detect -> Deceive -> Mitigate -> Audit pipeline:
#   1. Live TCP connection to 10.10.10.1:2222 -> honeypot.json -> Wazuh alerts.json
#      -> Engine immutable whitelist audit (10.10.10.1 protected).
#   2. Simulated attacker event (10.10.10.99) -> Wazuh level-12 alert -> Engine
#      nftables dynamic block (inet soc_filter blocked_ips) -> audit log -> cleanup.

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Run this script with sudo so it can inspect alerts.json and nftables:" >&2
  echo "        sudo bash $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENV_PYTHON="${REPO_DIR}/.venv/bin/python"
if [[ ! -x "${VENV_PYTHON}" ]]; then
  VENV_PYTHON="/usr/bin/python3"
fi

HONEYPOT_LOG="/var/log/soc-honeypot/honeypot.json"
WAZUH_ALERTS="/var/ossec/logs/alerts/alerts.json"
AUDIT_LOG="${REPO_DIR}/logs/active_defense_audit.jsonl"
TEST_ATTACKER_IP="10.10.10.99"
PROBE_TOKEN="E2EProbe_$(date -u '+%Y%m%d%H%M%S')_$$"
ATTACK_TOKEN="E2EAttack_$(date -u '+%Y%m%d%H%M%S')_$$"

cleanup_test_ip() {
  nft delete element inet soc_filter blocked_ips "{ ${TEST_ATTACKER_IP} }" 2>/dev/null || true
}
trap cleanup_test_ip EXIT

echo "============================================================"
echo " SOC-Server End-to-End Active Defense Pipeline Verification"
echo "============================================================"

echo "[1/5] Verifying exclusive honeypot socket binding on 10.10.10.1..."
if [[ ! -f /etc/systemd/system/soc-honeypot.service ]] || ! systemctl is-active --quiet soc-honeypot.service; then
  echo "[FAIL] soc-honeypot.service belum terpasang/aktif." >&2
  echo "       Jalankan deployment terlebih dahulu:" >&2
  echo "       sudo bash ${SCRIPT_DIR}/deploy_configs.sh" >&2
  exit 1
fi
for port in 2121 2222 2323 8080; do
  if ! ss -tln | grep -qE "10\.10\.10\.1:${port}\b"; then
    echo "[FAIL] Missing honeypot listener on 10.10.10.1:${port}" >&2
    exit 1
  fi
  if ss -tln | grep -qE "(0\.0\.0\.0|\*|192\.168\.56\.10|10\.0\.2\.15):${port}\b"; then
    echo "[FAIL] Security violation: port ${port} is exposed outside 10.10.10.1!" >&2
    exit 1
  fi
done
echo "  [PASS] Ports 2121, 2222, 2323, 8080 are bound exclusively to 10.10.10.1."

echo "[2/5] Simulating live TCP probe to 10.10.10.1:2222 (token=${PROBE_TOKEN})..."
BANNER="$("${VENV_PYTHON}" - "${PROBE_TOKEN}" <<'PYEOF'
import socket
import sys

token = sys.argv[1]
with socket.create_connection(("10.10.10.1", 2222), timeout=5.0) as sock:
    banner = sock.recv(256).decode("utf-8", errors="replace").strip()
    sock.sendall(f"SSH-2.0-{token}\r\n".encode("utf-8"))
print(banner)
PYEOF
)"
echo "  [PASS] Received SSH decoy banner: ${BANNER}"

FOUND_HONEYPOT=0
for _ in {1..20}; do
  if grep -q "${PROBE_TOKEN}" "${HONEYPOT_LOG}" 2>/dev/null; then
    FOUND_HONEYPOT=1
    break
  fi
  sleep 0.5
done
if [[ "${FOUND_HONEYPOT}" -ne 1 ]]; then
  echo "[FAIL] Probe token ${PROBE_TOKEN} not found in ${HONEYPOT_LOG}" >&2
  exit 1
fi
echo "  [PASS] Telemetry logged in ${HONEYPOT_LOG}:"
grep "${PROBE_TOKEN}" "${HONEYPOT_LOG}" | tail -n 1 | sed 's/^/    /'

echo "[3/5] Waiting for Wazuh correlation alert in ${WAZUH_ALERTS}..."
FOUND_WAZUH_PROBE=0
for _ in {1..30}; do
  if grep -q "${PROBE_TOKEN}" "${WAZUH_ALERTS}" 2>/dev/null; then
    FOUND_WAZUH_PROBE=1
    break
  fi
  sleep 0.5
done
if [[ "${FOUND_WAZUH_PROBE}" -ne 1 ]]; then
  echo "[FAIL] Wazuh alert for ${PROBE_TOKEN} did not appear in ${WAZUH_ALERTS}" >&2
  exit 1
fi
echo "  [PASS] Wazuh high-confidence alert generated (10.10.10.1 self-probe)."

echo "[4/5] Simulating attacker honeypot interaction from ${TEST_ATTACKER_IP} (token=${ATTACK_TOKEN})..."
cleanup_test_ip
AUDIT_LINES_BEFORE="$(wc -l < "${AUDIT_LOG}" 2>/dev/null || echo "0")"

sudo -u indra tee -a "${HONEYPOT_LOG}" >/dev/null <<EOF
{"timestamp":"$(date -u '+%Y-%m-%dT%H:%M:%SZ')","sensor":"soc-honeypot","service":"ssh","src_ip":"${TEST_ATTACKER_IP}","src_port":54321,"dst_port":2222,"payload_preview":"SSH-2.0-${ATTACK_TOKEN}"}
EOF

BLOCKED_OK=0
for _ in {1..30}; do
  if nft list set inet soc_filter blocked_ips 2>/dev/null | grep -q "${TEST_ATTACKER_IP}"; then
    BLOCKED_OK=1
    break
  fi
  sleep 0.5
done

if [[ "${BLOCKED_OK}" -ne 1 ]]; then
  echo "[FAIL] ${TEST_ATTACKER_IP} was not injected into inet soc_filter blocked_ips within 15s!" >&2
  exit 1
fi

echo "  [PASS] ${TEST_ATTACKER_IP} automatically added to nftables blocked_ips:"
nft list set inet soc_filter blocked_ips | sed 's/^/    /'

sleep 0.5
AUDIT_MATCH="$(tail -n +"$((AUDIT_LINES_BEFORE + 1))" "${AUDIT_LOG}" | grep "${TEST_ATTACKER_IP}" | tail -n 1 || true)"
if [[ -z "${AUDIT_MATCH}" ]]; then
  echo "[FAIL] Expected audit record for ${TEST_ATTACKER_IP} in ${AUDIT_LOG}" >&2
  exit 1
fi
echo "  [PASS] Forensic audit record written to ${AUDIT_LOG}:"
echo "    ${AUDIT_MATCH}"

echo "[5/5] Cleaning up test IP ${TEST_ATTACKER_IP} and running healthcheck..."
cleanup_test_ip
if nft list set inet soc_filter blocked_ips | grep -q "${TEST_ATTACKER_IP}"; then
  echo "[FAIL] Failed to remove ${TEST_ATTACKER_IP} from blocked_ips!" >&2
  exit 1
fi
echo "  [PASS] Cleaned up ${TEST_ATTACKER_IP} from inet soc_filter blocked_ips."

bash "${SCRIPT_DIR}/healthcheck.sh"
echo "[OK] All End-to-End SOC-Server Active Defense checks PASSED."
