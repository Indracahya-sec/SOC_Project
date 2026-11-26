"""Forensic SHA-256 hash-chained audit logger, webhook dispatcher, and Wazuh parser."""

from __future__ import annotations

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import logging
from pathlib import Path
import threading
from typing import Any, Final
import urllib.error
import urllib.request

from engine.blocker import BlockResult
from engine.config import EngineConfig

logger = logging.getLogger("soc_engine.notifier")
AUDIT_SENSOR_NAME: Final[str] = "soc-active-defense"
GENESIS_HASH: Final[str] = "0" * 64
STATELESS_SCAN_RULES: Final[frozenset[str]] = frozenset({"100111"})
_RFC1918_NETS: Final[tuple[ipaddress.IPv4Network, ...]] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


@dataclass(frozen=True, slots=True)
class AlertContext:
    src_ip: str
    rule_id: str
    rule_level: int
    rule_description: str
    alert_id: str
    location: str
    proto: str = ""


@dataclass(frozen=True, slots=True)
class AuditRecord:
    timestamp: str
    sensor: str
    action: str
    src_ip: str
    offense_count: int
    rule_id: str
    rule_level: int
    rule_description: str
    alert_id: str
    location: str
    ban_timeout: str
    nft_target: str
    reason: str
    command: tuple[str, ...]
    prev_hash: str = GENESIS_HASH
    entry_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        base = {
            "timestamp": self.timestamp,
            "sensor": self.sensor,
            "action": self.action,
            "decision": self.action,
            "src_ip": self.src_ip,
            "offense_count": self.offense_count,
            "rule_id": self.rule_id,
            "rule_level": self.rule_level,
            "rule_description": self.rule_description,
            "alert_id": self.alert_id,
            "location": self.location,
            "ban_timeout": self.ban_timeout,
            "nft_target": self.nft_target,
            "reason": self.reason,
            "command": list(self.command),
            "prev_hash": self.prev_hash,
        }
        base["entry_hash"] = self.entry_hash or compute_entry_hash(base)
        return base


def compute_entry_hash(record_without_hash: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest chaining prev_hash with all record fields."""
    payload = {k: v for k, v in record_without_hash.items() if k != "entry_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_audit_chain(audit_path: Path) -> tuple[bool, int, int, str]:
    """Verify SHA-256 hash chain integrity across active_defense_audit.jsonl.

    Returns (is_valid, verified_chained_count, legacy_unchained_count, message).
    """
    if not audit_path.is_file():
        return True, 0, 0, "Audit log does not exist yet (0 records)."

    expected_prev = GENESIS_HASH
    chain_started = False
    chained = 0
    legacy = 0

    try:
        lines = audit_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return False, 0, 0, f"Cannot read audit log: {exc}"

    for line_no, raw in enumerate(lines, start=1):
        if not (stripped := raw.strip()):
            continue
        try:
            rec = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return False, chained, legacy, f"Line {line_no}: corrupted JSON ({exc})"
        if not isinstance(rec, dict):
            return False, chained, legacy, f"Line {line_no}: record is not a JSON object"

        entry_hash = rec.get("entry_hash")
        if not entry_hash:
            if chain_started:
                return False, chained, legacy, f"Line {line_no}: unhashed record injected after hash chain started"
            legacy += 1
            continue

        chain_started = True
        prev_hash = rec.get("prev_hash", "")
        if prev_hash != expected_prev:
            return False, chained, legacy, f"Line {line_no}: broken chain link (expected prev_hash={expected_prev[:12]}..., got { str(prev_hash)[:12]}...)"

        computed = compute_entry_hash(rec)
        if computed != entry_hash:
            return False, chained, legacy, f"Line {line_no}: content tampered (hash mismatch)"

        expected_prev = str(entry_hash)
        chained += 1

    return True, chained, legacy, f"Integrity OK ({chained} hash-chained records, {legacy} pre-chain legacy records)."


def is_unverified_stateless_external(ctx: AlertContext) -> bool:
    """Detect single-packet stateless alerts from non-RFC1918 external IPs prone to spoofing."""
    if ctx.rule_id not in STATELESS_SCAN_RULES and ctx.proto.upper() not in ("UDP", "ICMP"):
        return False
    try:
        ip = ipaddress.IPv4Address(ctx.src_ip)
    except ValueError:
        return False
    return not any(ip in net for net in _RFC1918_NETS)


def is_self_generated_audit_alert(alert: Mapping[str, Any], audit_log_path: Path | None = None) -> bool:
    loc = str(alert.get("location", ""))
    if loc.endswith("active_defense_audit.jsonl") or (audit_log_path is not None and loc == str(audit_log_path)):
        return True
    data, rule = alert.get("data"), alert.get("rule")
    if isinstance(data, Mapping) and data.get("sensor") == AUDIT_SENSOR_NAME:
        return True
    return isinstance(rule, Mapping) and isinstance(rule.get("groups"), list) and "soc_active_defense" in rule["groups"]


def extract_source_ip(alert: Mapping[str, Any]) -> str | None:
    data = alert.get("data")
    for source in (data if isinstance(data, Mapping) else {}, alert):
        for key in ("srcip", "src_ip"):
            val = source.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def extract_alert_context(alert: Mapping[str, Any]) -> AlertContext | None:
    if is_self_generated_audit_alert(alert):
        return None
    rule = alert.get("rule")
    if not isinstance(rule, Mapping):
        return None
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        return None
    if (src_ip := extract_source_ip(alert)) is None:
        return None
    data = alert.get("data")
    proto = str(data.get("proto", "")) if isinstance(data, Mapping) else ""
    return AlertContext(
        src_ip=src_ip,
        rule_id=str(rule.get("id", "unknown")),
        rule_level=level,
        rule_description=str(rule.get("description", "")),
        alert_id=str(alert.get("id", "")),
        location=str(alert.get("location", "")),
        proto=proto,
    )


def build_webhook_payload(record: AuditRecord) -> dict[str, Any]:
    summary = (
        f"[SOC-Server Active Defense] action={record.action.upper()} src_ip={record.src_ip} "
        f"offense=#{record.offense_count} rule={record.rule_id} (L{record.rule_level}) "
        f"timeout={record.ban_timeout} — {record.rule_description}"
    )
    return {"text": summary, "content": summary, "event": record.to_dict()}


class AuditNotifier:
    """Persists SHA-256 hash-chained JSONL records and dispatches optional webhooks."""

    def __init__(self, config: EngineConfig, async_webhook: bool = True) -> None:
        self._config = config
        self._audit_path = config.audit_log_path
        self._lock = threading.Lock()
        self._nft_target = f"{config.table_family} {config.table_name} {config.set_name}"
        self._executor = (
            ThreadPoolExecutor(max_workers=2, thread_name_prefix="soc-webhook")
            if config.webhook_url and async_webhook
            else None
        )

    def close(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=True, cancel_futures=False)
            self._executor = None

    def ensure_writable(self) -> None:
        self._audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self._audit_path.open("a", encoding="utf-8"):
            pass

    def _read_last_hash(self) -> str:
        if not self._audit_path.is_file():
            return GENESIS_HASH
        try:
            for raw in reversed(self._audit_path.read_text(encoding="utf-8").splitlines()):
                if line := raw.strip():
                    obj = json.loads(line)
                    if isinstance(obj, dict) and isinstance(obj.get("entry_hash"), str) and obj["entry_hash"]:
                        return obj["entry_hash"]
                    break
        except (OSError, json.JSONDecodeError):
            pass
        return GENESIS_HASH

    def _send_webhook_sync(self, record: AuditRecord) -> bool:
        if not self._config.webhook_url:
            return False
        req = urllib.request.Request(
            url=self._config.webhook_url,
            data=json.dumps(build_webhook_payload(record), ensure_ascii=True).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "SOC-Server-ActiveDefense/1.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._config.webhook_timeout_seconds) as resp:
                return 200 <= int(getattr(resp, "status", 200)) < 300
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            logger.warning("Webhook delivery to %s failed: %s", self._config.webhook_url, exc)
            return False

    def record(self, context: AlertContext, result: BlockResult, offense_count: int = 0) -> AuditRecord:
        with self._lock:
            self._audit_path.parent.mkdir(parents=True, exist_ok=True)
            prev_hash = self._read_last_hash()
            draft = AuditRecord(
                timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                sensor=AUDIT_SENSOR_NAME,
                action=result.decision,
                src_ip=result.src_ip,
                offense_count=offense_count,
                rule_id=context.rule_id,
                rule_level=context.rule_level,
                rule_description=context.rule_description,
                alert_id=context.alert_id,
                location=context.location,
                ban_timeout=result.ban_timeout or self._config.ban_timeout,
                nft_target=self._nft_target,
                reason=result.reason,
                command=result.command,
                prev_hash=prev_hash,
            )
            payload = draft.to_dict()
            entry = replace(draft, entry_hash=payload["entry_hash"])
            with self._audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, ensure_ascii=True, separators=(",", ":")) + "\n")
                fh.flush()

        if self._config.webhook_url and entry.action in self._config.webhook_notify_actions:
            if self._executor is not None:
                self._executor.submit(self._send_webhook_sync, entry)
            else:
                self._send_webhook_sync(entry)
        return entry
