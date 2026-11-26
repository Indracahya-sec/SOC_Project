#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# SOC-Server atomic configuration deployment script.
# Synchronizes sysctl & nftables persistence, validates Suricata IPS rules,
# Python modules, and Wazuh rules syntax before restarting services.

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] This script must be run as root (e.g. sudo bash $0)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENV_PYTHON="${REPO_DIR}/.venv/bin/python"
if [[ ! -x "${VENV_PYTHON}" ]]; then
  VENV_PYTHON="/usr/bin/python3"
fi

SOC_USER="indra"
SOC_GROUP="indra"

SYSCTL_CONF_SRC="${REPO_DIR}/config/sysctl/99-soc-forwarding.conf"
SYSCTL_CONF_DST="/etc/sysctl.d/99-soc-forwarding.conf"

NFT_CONF_SRC="${REPO_DIR}/config/nftables/soc-firewall.nft"
NFT_CONF_DST="/etc/nftables.conf"

LOGROTATE_SRC="${REPO_DIR}/config/logrotate/soc-server"
LOGROTATE_DST="/etc/logrotate.d/soc-server"

HONEYPOT_LOG_DIR="/var/log/soc-honeypot"
HONEYPOT_LOG_FILE="${HONEYPOT_LOG_DIR}/honeypot.json"
HONEYPOT_SCRIPT="${REPO_DIR}/honeypot/listener.py"
HONEYPOT_CONFIG="${REPO_DIR}/honeypot/config/honeypot.json"
HONEYPOT_UNIT_SRC="${REPO_DIR}/config/systemd/soc-honeypot.service"
HONEYPOT_UNIT_DST="/etc/systemd/system/soc-honeypot.service"

ENGINE_LOG_DIR="${REPO_DIR}/logs"
ENGINE_REPORTS_DIR="${ENGINE_LOG_DIR}/reports"
ENGINE_AUDIT_FILE="${ENGINE_LOG_DIR}/active_defense_audit.jsonl"
ENGINE_UNIT_SRC="${REPO_DIR}/config/systemd/soc-engine.service"
ENGINE_UNIT_DST="/etc/systemd/system/soc-engine.service"

REPORT_SERVICE_SRC="${REPO_DIR}/config/systemd/soc-report.service"
REPORT_SERVICE_DST="/etc/systemd/system/soc-report.service"
REPORT_TIMER_SRC="${REPO_DIR}/config/systemd/soc-report.timer"
REPORT_TIMER_DST="/etc/systemd/system/soc-report.timer"

SURICATA_RULES_SRC="${REPO_DIR}/suricata/rules/local.rules"
SURICATA_RULES_DST="/var/lib/suricata/rules/local.rules"
SURICATA_YAML="/etc/suricata/suricata.yaml"

WAZUH_RULES_SRC="${REPO_DIR}/wazuh/rules/local_rules.xml"
WAZUH_RULES_DST="/var/ossec/etc/rules/local_rules.xml"
WAZUH_DECODER_SRC="${REPO_DIR}/wazuh/decoders/local_decoder.xml"
WAZUH_DECODER_DST="/var/ossec/etc/decoders/local_decoder.xml"
WAZUH_CONF="/var/ossec/etc/ossec.conf"
WAZUH_ANALYSISD="/var/ossec/bin/wazuh-analysisd"
WAZUH_ALERTS_DIR="/var/ossec/logs/alerts"
WAZUH_ALERTS_FILE="${WAZUH_ALERTS_DIR}/alerts.json"

BACKUP_DIR="$(mktemp -d /tmp/soc-deploy-backup.XXXXXX)"
cleanup() {
  rm -rf "${BACKUP_DIR}"
}
trap cleanup EXIT

echo "[1/10] Preparing log directories and permissions..."
install -d -o "${SOC_USER}" -g "${SOC_GROUP}" -m 0755 "${HONEYPOT_LOG_DIR}"
if [[ ! -f "${HONEYPOT_LOG_FILE}" ]]; then
  install -o "${SOC_USER}" -g "${SOC_GROUP}" -m 0644 /dev/null "${HONEYPOT_LOG_FILE}"
else
  chown "${SOC_USER}:${SOC_GROUP}" "${HONEYPOT_LOG_FILE}"
  chmod 0644 "${HONEYPOT_LOG_FILE}"
fi

install -d -o "${SOC_USER}" -g "${SOC_GROUP}" -m 0755 "${ENGINE_LOG_DIR}"
install -d -o "${SOC_USER}" -g "${SOC_GROUP}" -m 0755 "${ENGINE_REPORTS_DIR}"
if [[ ! -f "${ENGINE_AUDIT_FILE}" ]]; then
  install -o "${SOC_USER}" -g "${SOC_GROUP}" -m 0644 /dev/null "${ENGINE_AUDIT_FILE}"
else
  chown "${SOC_USER}:${SOC_GROUP}" "${ENGINE_AUDIT_FILE}"
  chmod 0644 "${ENGINE_AUDIT_FILE}"
fi

WAZUH_OWNER="root"
WAZUH_GROUP="wazuh"
if ! getent group "${WAZUH_GROUP}" >/dev/null 2>&1; then
  WAZUH_GROUP="ossec"
fi
if id -u wazuh >/dev/null 2>&1; then
  WAZUH_OWNER="wazuh"
fi

if getent group "${WAZUH_GROUP}" >/dev/null 2>&1; then
  usermod -aG "${WAZUH_GROUP}" "${SOC_USER}"
  chmod g+rx /var/ossec /var/ossec/logs "${WAZUH_ALERTS_DIR}" 2>/dev/null || true
  if [[ -f "${WAZUH_ALERTS_FILE}" ]]; then
    chmod g+r "${WAZUH_ALERTS_FILE}" 2>/dev/null || true
  fi
fi

if [[ -s "${LOGROTATE_SRC}" ]]; then
  echo "[INFO] Installing and validating logrotate policy (${LOGROTATE_DST})..."
  install -o root -g root -m 0644 "${LOGROTATE_SRC}" "${LOGROTATE_DST}"
  if ! logrotate -d "${LOGROTATE_DST}" >/dev/null 2>&1; then
    echo "[ERROR] logrotate syntax check failed for ${LOGROTATE_DST}!" >&2
    logrotate -d "${LOGROTATE_DST}" || true
    exit 1
  fi
fi

echo "[2/10] Deploying and applying persistent sysctl settings (${SYSCTL_CONF_DST})..."
if [[ -s "${SYSCTL_CONF_SRC}" ]]; then
  install -o root -g root -m 0644 "${SYSCTL_CONF_SRC}" "${SYSCTL_CONF_DST}"
  sysctl -p "${SYSCTL_CONF_DST}" >/dev/null
  if [[ "$(sysctl -n net.ipv4.ip_forward)" != "1" ]]; then
    echo "[ERROR] net.ipv4.ip_forward is not enabled after applying ${SYSCTL_CONF_DST}!" >&2
    exit 1
  fi
fi

echo "[3/10] Validating and persisting nftables ruleset (${NFT_CONF_DST})..."
if [[ -s "${NFT_CONF_SRC}" ]]; then
  nft -c -f "${NFT_CONF_SRC}"
  NFT_NEEDS_RELOAD=0
  if [[ ! -f "${NFT_CONF_DST}" ]] || ! cmp -s "${NFT_CONF_SRC}" "${NFT_CONF_DST}"; then
    if [[ -f "${NFT_CONF_DST}" ]]; then
      cp -a "${NFT_CONF_DST}" "${BACKUP_DIR}/nftables.conf.bak"
    fi
    install -o root -g root -m 0755 "${NFT_CONF_SRC}" "${NFT_CONF_DST}"
    NFT_NEEDS_RELOAD=1
  fi
  if ! nft list set inet soc_filter blocked_ips >/dev/null 2>&1; then
    NFT_NEEDS_RELOAD=1
  fi
  systemctl enable nftables.service >/dev/null
  if [[ "${NFT_NEEDS_RELOAD}" -eq 1 ]]; then
    echo "[INFO] Applying updated nftables ruleset from ${NFT_CONF_DST}..."
    if ! systemctl restart nftables.service; then
      if [[ -f "${BACKUP_DIR}/nftables.conf.bak" ]]; then
        cp -a "${BACKUP_DIR}/nftables.conf.bak" "${NFT_CONF_DST}"
      fi
      exit 1
    fi
  else
    echo "[INFO] nftables ruleset already in sync; preserving active blocked_ips entries."
  fi
fi

echo "[4/10] Deploying and validating Suricata custom rules (${SURICATA_RULES_DST})..."
if [[ ! -s "${SURICATA_RULES_SRC}" ]]; then
  echo "[ERROR] Source Suricata rules file is missing or empty: ${SURICATA_RULES_SRC}" >&2
  exit 1
fi
if [[ -f "${SURICATA_RULES_DST}" ]]; then
  cp -a "${SURICATA_RULES_DST}" "${BACKUP_DIR}/local.rules.bak"
fi
install -o root -g root -m 0644 "${SURICATA_RULES_SRC}" "${SURICATA_RULES_DST}"
SURICATA_TEST_LOG_DIR="${BACKUP_DIR}/suricata-test-logs"
mkdir -p "${SURICATA_TEST_LOG_DIR}"
if ! suricata -T -c "${SURICATA_YAML}" -l "${SURICATA_TEST_LOG_DIR}"; then
  echo "[ERROR] Suricata configuration test (suricata -T) failed! Rolling back local.rules..." >&2
  if [[ -f "${BACKUP_DIR}/local.rules.bak" ]]; then
    cp -a "${BACKUP_DIR}/local.rules.bak" "${SURICATA_RULES_DST}"
  fi
  exit 1
fi
echo "[INFO] Suricata syntax validation passed. Restarting suricata..."
systemctl restart suricata
systemctl is-active --quiet suricata

echo "[5/10] Validating Honeypot, Active Defense Engine, and socctl CLI..."
"${VENV_PYTHON}" -m py_compile \
  "${HONEYPOT_SCRIPT}" \
  "${REPO_DIR}/engine/__init__.py" \
  "${REPO_DIR}/engine/config.py" \
  "${REPO_DIR}/engine/escalation.py" \
  "${REPO_DIR}/engine/watcher.py" \
  "${REPO_DIR}/engine/blocker.py" \
  "${REPO_DIR}/engine/notifier.py" \
  "${REPO_DIR}/engine/main.py" \
  "${REPO_DIR}/scripts/socctl.py" \
  "${REPO_DIR}/scripts/soc_report.py"
"${VENV_PYTHON}" "${HONEYPOT_SCRIPT}" --config "${HONEYPOT_CONFIG}" --check-config
"${VENV_PYTHON}" -m engine.main --check-config
"${VENV_PYTHON}" -m unittest discover -s "${REPO_DIR}/tests" -t "${REPO_DIR}" -p "test_*.py"
chown "${SOC_USER}:${SOC_GROUP}" "${ENGINE_AUDIT_FILE}"

cat > /usr/local/bin/socctl <<EOF
#!/usr/bin/env bash
exec "${VENV_PYTHON}" -B "${REPO_DIR}/scripts/socctl.py" "\$@"
EOF
chmod 0755 /usr/local/bin/socctl

echo "[6/10] Deploying Wazuh custom rules to ${WAZUH_RULES_DST}..."
if [[ ! -s "${WAZUH_RULES_SRC}" ]]; then
  echo "[ERROR] Source Wazuh rules file is missing or empty: ${WAZUH_RULES_SRC}" >&2
  exit 1
fi

if [[ -f "${WAZUH_RULES_DST}" ]]; then
  cp -a "${WAZUH_RULES_DST}" "${BACKUP_DIR}/local_rules.xml.bak"
fi
if [[ -f "${WAZUH_CONF}" ]]; then
  cp -a "${WAZUH_CONF}" "${BACKUP_DIR}/ossec.conf.bak"
else
  echo "[ERROR] Wazuh configuration file not found: ${WAZUH_CONF}" >&2
  exit 1
fi

install -o "${WAZUH_OWNER}" -g "${WAZUH_GROUP}" -m 0660 "${WAZUH_RULES_SRC}" "${WAZUH_RULES_DST}"

if [[ -s "${WAZUH_DECODER_SRC}" ]]; then
  if [[ -f "${WAZUH_DECODER_DST}" ]]; then
    cp -a "${WAZUH_DECODER_DST}" "${BACKUP_DIR}/local_decoder.xml.bak"
  fi
  install -o "${WAZUH_OWNER}" -g "${WAZUH_GROUP}" -m 0660 "${WAZUH_DECODER_SRC}" "${WAZUH_DECODER_DST}"
fi

echo "[7/10] Ensuring Honeypot and Active Defense JSONL logs are registered in ${WAZUH_CONF}..."
"${VENV_PYTHON}" - "${WAZUH_CONF}" "${HONEYPOT_LOG_FILE}" "${ENGINE_AUDIT_FILE}" <<'PYEOF'
from pathlib import Path
import sys

conf_path = Path(sys.argv[1])
entries = [
    ("SOC Deception Layer (Honeypot) JSON Telemetry", sys.argv[2]),
    ("SOC Active Defense Closed-Loop Audit Telemetry", sys.argv[3]),
]
content = conf_path.read_text(encoding="utf-8")

closing_tag = "</ossec_config>"
snippets: list[str] = []
for comment, log_path in entries:
    if f"<location>{log_path}</location>" in content:
        print(f"[INFO] Wazuh localfile entry for {log_path} already exists; skipping.")
        continue
    snippets.append(
        "\n"
        f"  <!-- {comment} -->\n"
        "  <localfile>\n"
        "    <log_format>json</log_format>\n"
        f"    <location>{log_path}</location>\n"
        "  </localfile>\n"
    )
    print(f"[INFO] Registered {log_path} in {conf_path}.")

if snippets:
    idx = content.rfind(closing_tag)
    if idx == -1:
        print(f"[ERROR] Could not find {closing_tag} in {conf_path}", file=sys.stderr)
        sys.exit(1)
    updated = content[:idx] + "".join(snippets) + content[idx:]
    conf_path.write_text(updated, encoding="utf-8")
PYEOF

echo "[8/10] Validating Wazuh configuration syntax (${WAZUH_ANALYSISD} -t)..."
if ! "${WAZUH_ANALYSISD}" -t; then
  echo "[ERROR] Wazuh syntax validation failed! Rolling back changes..." >&2
  if [[ -f "${BACKUP_DIR}/local_rules.xml.bak" ]]; then
    cp -a "${BACKUP_DIR}/local_rules.xml.bak" "${WAZUH_RULES_DST}"
  fi
  if [[ -f "${BACKUP_DIR}/ossec.conf.bak" ]]; then
    cp -a "${BACKUP_DIR}/ossec.conf.bak" "${WAZUH_CONF}"
  fi
  if [[ -f "${BACKUP_DIR}/local_decoder.xml.bak" ]]; then
    cp -a "${BACKUP_DIR}/local_decoder.xml.bak" "${WAZUH_DECODER_DST}"
  fi
  exit 1
fi

echo "[INFO] Wazuh syntax validation passed. Restarting wazuh-manager..."
systemctl restart wazuh-manager
systemctl is-active --quiet wazuh-manager
if [[ -f "${WAZUH_ALERTS_FILE}" ]]; then
  chmod g+r "${WAZUH_ALERTS_FILE}" 2>/dev/null || true
fi

echo "[9/10] Installing and enabling soc-honeypot.service..."
install -o root -g root -m 0644 "${HONEYPOT_UNIT_SRC}" "${HONEYPOT_UNIT_DST}"
systemctl daemon-reload
systemctl enable soc-honeypot.service
systemctl restart soc-honeypot.service
systemctl is-active --quiet soc-honeypot.service

echo "[10/10] Installing and enabling soc-engine.service & soc-report.timer..."
install -o root -g root -m 0644 "${ENGINE_UNIT_SRC}" "${ENGINE_UNIT_DST}"
install -o root -g root -m 0644 "${REPORT_SERVICE_SRC}" "${REPORT_SERVICE_DST}"
install -o root -g root -m 0644 "${REPORT_TIMER_SRC}" "${REPORT_TIMER_DST}"
systemctl daemon-reload
systemctl enable soc-engine.service
systemctl restart soc-engine.service
systemctl is-active --quiet soc-engine.service
systemctl enable --now soc-report.timer
systemctl is-active --quiet soc-report.timer

echo "[OK] Deployment complete: sysctl, nftables, suricata, wazuh-manager, soc-honeypot, soc-engine, and soc-report.timer are active."
