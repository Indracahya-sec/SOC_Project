#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# SOC-Server Comprehensive Healthcheck & Telemetry Diagnostic Script
# Checks SOC systemd services, kernel sysctl/nftables persistence, Wazuh Indexer
# JVM heap guardrail, honeypot sockets, and nftables dynamic blocked_ips set.

run_privileged() {
  if [[ "${EUID}" -eq 0 ]]; then
    "$@"
  else
    sudo "$@"
  fi
}

echo "============================================================"
echo " SOC-Server Platform Healthcheck ($(date -u '+%Y-%m-%dT%H:%M:%SZ'))"
echo "============================================================"

echo ""
echo "[1/5] Systemd Service Status:"
SERVICES=(
  "nftables"
  "suricata"
  "wazuh-manager"
  "wazuh-indexer"
  "wazuh-dashboard"
  "soc-honeypot.service"
  "soc-engine.service"
)

OVERALL_OK=0
for svc in "${SERVICES[@]}"; do
  enabled_state="$(systemctl is-enabled "${svc}" 2>/dev/null || echo "unknown")"
  if systemctl is-active --quiet "${svc}" 2>/dev/null; then
    printf "  [ACTIVE]   %-24s (enabled: %s)\n" "${svc}" "${enabled_state}"
  else
    state="$(systemctl is-active "${svc}" 2>/dev/null || true)"
    printf "  [INACTIVE] %-24s (state: %s, enabled: %s)\n" "${svc}" "${state:-unknown}" "${enabled_state}"
    if [[ "${svc}" == "nftables" || "${svc}" == "suricata" || "${svc}" == "wazuh-manager" || "${svc}" == "soc-honeypot.service" || "${svc}" == "soc-engine.service" ]]; then
      OVERALL_OK=1
    fi
  fi
done

echo ""
echo "[2/5] Kernel Forwarding & Persistence Guardrails:"
IP_FWD="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "0")"
SYN_COOKIES="$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo "0")"
printf "  net.ipv4.ip_forward     = %s (expected: 1)\n" "${IP_FWD}"
printf "  net.ipv4.tcp_syncookies = %s (expected: 1)\n" "${SYN_COOKIES}"
if [[ "${IP_FWD}" != "1" ]]; then
  OVERALL_OK=1
fi

echo ""
echo "[3/5] Wazuh Indexer JVM Heap Guardrail (/etc/wazuh-indexer/jvm.options):"
JVM_OPTS="/etc/wazuh-indexer/jvm.options"
if run_privileged test -f "${JVM_OPTS}" 2>/dev/null; then
  run_privileged grep -E '^-Xm[sx]' "${JVM_OPTS}" | sed 's/^/  Configured: /' || true
else
  echo "  [WARN] ${JVM_OPTS} not accessible or not installed."
fi
JVM_RUNTIME="$(ps -ef | grep '[o]rg.opensearch.bootstrap.OpenSearch' | grep -oE '\-Xm[sx][0-9]+[a-zA-Z]+' | tr '\n' ' ' || true)"
if [[ -n "${JVM_RUNTIME}" ]]; then
  echo "  Runtime JVM Flags: ${JVM_RUNTIME}"
else
  echo "  Runtime JVM Flags: (wazuh-indexer process not detected)"
fi

echo ""
echo "[4/5] Deception Layer Sockets (10.10.10.1:2121,2222,2323,8080):"
ss -tln | grep -E '10\.10\.10\.1:(2121|2222|2323|8080)\b' | sed 's/^/  /' || {
  echo "  [WARN] No honeypot listeners detected on 10.10.10.1"
  OVERALL_OK=1
}

echo ""
echo "[5/5] Active Defense nftables Set (inet soc_filter blocked_ips):"
if run_privileged nft list set inet soc_filter blocked_ips 2>/dev/null | sed 's/^/  /'; then
  :
else
  echo "  [WARN] Could not query nftables set 'inet soc_filter blocked_ips'."
  OVERALL_OK=1
fi

echo ""
echo "============================================================"
exit "${OVERALL_OK}"
