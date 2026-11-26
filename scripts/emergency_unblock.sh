#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# SOC-Server Emergency Unblock Utility
# Flushes all dynamically banned IPv4 addresses from inet soc_filter blocked_ips.

echo "[INFO] Flushing nftables dynamic block set (inet soc_filter blocked_ips)..."
sudo nft flush set inet soc_filter blocked_ips
logger -t soc-emergency "action=emergency_unblock actor=${SUDO_USER:-${USER:-root}} target=inet.soc_filter.blocked_ips" 2>/dev/null || true

echo "[OK] Dynamic block set flushed. Current set state:"
sudo nft list set inet soc_filter blocked_ips

