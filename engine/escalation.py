"""Adaptive repeat-offender scoring and ban duration escalation tracker."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import time

from engine.config import EngineConfig

logger = logging.getLogger("soc_engine.escalation")


class OffenseTracker:
    """Tracks per-IP block history within a sliding window to escalate ban timeouts."""

    def __init__(self, config: EngineConfig, max_tracked_ips: int = 4096, clock: Callable[[], float] = time.time) -> None:
        self._config = config
        self._window = config.recidivism_window_seconds
        self._max_ips = max_tracked_ips
        self._clock = clock
        self._offenses: dict[str, deque[float]] = {}

    @staticmethod
    def _parse_epoch(ts_raw: str) -> float | None:
        norm = ts_raw.strip()
        if norm.endswith("Z"):
            norm = norm[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(norm)
            return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            return None

    def load_from_audit_log(self, audit_path: Path | None = None) -> int:
        target = audit_path or self._config.audit_log_path
        if not target.is_file():
            return 0
        now = self._clock()
        cutoff = now - self._window
        restored = 0
        try:
            with target.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(rec, dict) and rec.get("action") in ("blocked", "manual_ban"):
                        ip, ts = rec.get("src_ip"), rec.get("timestamp")
                        if isinstance(ip, str) and isinstance(ts, str):
                            epoch = self._parse_epoch(ts)
                            if epoch is not None and epoch > cutoff:
                                self._append(ip, epoch, now)
                                restored += 1
        except OSError as exc:
            logger.warning("Could not hydrate offense history from %s: %s", target, exc)
        return restored

    def _prune(self, src_ip: str, now: float) -> deque[float]:
        dq = self._offenses.get(src_ip)
        if not dq:
            return deque()
        cutoff = now - self._window
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if not dq:
            self._offenses.pop(src_ip, None)
            return deque()
        return dq

    def _append(self, src_ip: str, ts: float, now: float) -> None:
        if src_ip not in self._offenses and len(self._offenses) >= self._max_ips:
            cutoff = now - self._window
            for ip in [k for k, v in self._offenses.items() if not v or v[-1] <= cutoff]:
                self._offenses.pop(ip, None)
            while len(self._offenses) >= self._max_ips:
                self._offenses.pop(next(iter(self._offenses)), None)
        self._offenses.setdefault(src_ip, deque()).append(ts)

    def prior_offense_count(self, src_ip: str) -> int:
        return len(self._prune(src_ip, self._clock()))

    def compute_timeout_for_next_offense(self, src_ip: str, rule_level: int = 10) -> tuple[str, int]:
        prior = self.prior_offense_count(src_ip)
        if not self._config.adaptive_ban_enabled:
            return self._config.ban_timeout, prior + 1
        tiers = self._config.escalation_tiers
        idx = min(prior, len(tiers) - 1)
        if rule_level >= 14 and len(tiers) > 1:
            idx = max(idx, 1)
        return tiers[idx], prior + 1

    def record_offense(self, src_ip: str) -> int:
        now = self._clock()
        self._prune(src_ip, now)
        self._append(src_ip, now, now)
        return len(self._offenses[src_ip])
