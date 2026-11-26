"""Centralized configuration for the SOC-Server Active Defense Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
from typing import Final
from urllib.parse import urlparse

DURATION_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[1-9][0-9]*[smhd]$")
DEFAULT_IMMUTABLE_WHITELIST: Final[tuple[ipaddress.IPv4Network, ...]] = (
    ipaddress.IPv4Network("127.0.0.1/32"),
    ipaddress.IPv4Network("192.168.56.0/24"),
    ipaddress.IPv4Network("10.10.10.1/32"),
)
DEFAULT_PROTECTED_INFRA: Final[tuple[ipaddress.IPv4Network, ...]] = (
    ipaddress.IPv4Network("10.0.2.2/32"),
    ipaddress.IPv4Network("10.0.2.3/32"),
    ipaddress.IPv4Network("1.1.1.1/32"),
    ipaddress.IPv4Network("8.8.8.8/32"),
    ipaddress.IPv4Network("9.9.9.9/32"),
)


def validate_nft_duration(duration: str) -> str:
    """Validate an nftables timeout token (e.g. '30m', '1h', '24h')."""
    cleaned = duration.strip()
    if not DURATION_PATTERN.match(cleaned):
        raise ValueError(f"Invalid nftables timeout {duration!r}; expected <int><s|m|h|d>.")
    return cleaned


@dataclass(frozen=True, slots=True)
class EngineConfig:
    """Immutable runtime configuration for the Active Defense Engine."""

    wazuh_alerts_path: Path = Path("/var/ossec/logs/alerts/alerts.json")
    audit_log_path: Path = Path("/home/indra/SOC-Server/logs/active_defense_audit.jsonl")
    min_rule_level: int = 10
    ban_timeout: str = "1h"
    adaptive_ban_enabled: bool = True
    spoof_guard_enabled: bool = True
    escalation_tiers: tuple[str, ...] = ("1h", "6h", "24h")
    recidivism_window_seconds: float = 86400.0
    table_family: str = "inet"
    table_name: str = "soc_filter"
    set_name: str = "blocked_ips"
    poll_interval_seconds: float = 0.5
    immutable_whitelist: tuple[ipaddress.IPv4Network, ...] = field(
        default_factory=lambda: DEFAULT_IMMUTABLE_WHITELIST
    )
    protected_infrastructure: tuple[ipaddress.IPv4Network, ...] = field(
        default_factory=lambda: DEFAULT_PROTECTED_INFRA
    )
    webhook_url: str | None = field(
        default_factory=lambda: os.environ.get("SOC_WEBHOOK_URL", "").strip() or None
    )
    webhook_timeout_seconds: float = 3.0
    webhook_notify_actions: tuple[str, ...] = ("blocked", "manual_ban")

    def __post_init__(self) -> None:
        if self.min_rule_level < 1:
            raise ValueError("min_rule_level must be >= 1")
        validate_nft_duration(self.ban_timeout)
        if not self.escalation_tiers:
            raise ValueError("escalation_tiers must contain at least one duration")
        for tier in self.escalation_tiers:
            validate_nft_duration(tier)
        if min(self.recidivism_window_seconds, self.poll_interval_seconds, self.webhook_timeout_seconds) <= 0:
            raise ValueError("Timeouts and intervals must be > 0")
        if not all(s.strip() for s in (self.table_family, self.table_name, self.set_name)):
            raise ValueError("nftables table_family, table_name, and set_name must be non-empty")
        if self.webhook_url is not None:
            parsed = urlparse(self.webhook_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError(f"webhook_url must be a valid http(s) URL, got: {self.webhook_url!r}")

    def match_whitelist(self, ip_addr: ipaddress.IPv4Address) -> ipaddress.IPv4Network | None:
        return next((net for net in self.immutable_whitelist if ip_addr in net), None)

    def match_protected_infra(self, ip_addr: ipaddress.IPv4Address) -> ipaddress.IPv4Network | None:
        return next((net for net in self.protected_infrastructure if ip_addr in net), None)
