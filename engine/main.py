#!/usr/bin/env python3
"""Main entrypoint for the SOC-Server Active Defense Engine daemon."""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import logging
from pathlib import Path
import signal
import sys
import threading
from types import FrameType
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.blocker import BlockResult, NftablesBlocker
from engine.config import EngineConfig
from engine.escalation import OffenseTracker
from engine.notifier import (
    AuditNotifier,
    AuditRecord,
    extract_alert_context,
    is_self_generated_audit_alert,
    is_unverified_stateless_external,
)
from engine.watcher import AlertWatcher

logger = logging.getLogger("soc_engine")


class ActiveDefenseDaemon:
    """Coordinates Wazuh alert watching, adaptive nftables mitigation, and audit logging."""

    def __init__(self, config: EngineConfig, start_at_end: bool = True, hydrate_history: bool = True) -> None:
        self._config = config
        self._watcher = AlertWatcher(config.wazuh_alerts_path, config.poll_interval_seconds, start_at_end)
        self._blocker = NftablesBlocker(config)
        self._notifier = AuditNotifier(config)
        self._escalation = OffenseTracker(config)
        if hydrate_history:
            self._escalation.load_from_audit_log()
        self._stop_event = threading.Event()

    def request_shutdown(self) -> None:
        self._stop_event.set()

    def process_alert(self, alert: Mapping[str, Any]) -> AuditRecord | None:
        if is_self_generated_audit_alert(alert, self._config.audit_log_path):
            return None
        ctx = extract_alert_context(alert)
        if ctx is None or ctx.rule_level < self._config.min_rule_level:
            return None

        if self._config.spoof_guard_enabled and is_unverified_stateless_external(ctx):
            guarded = BlockResult(
                "spoof_guarded",
                ctx.src_ip,
                "Skipped auto-ban on unverified single-packet stateless alert from external IP (anti-spoofing guard)",
                self._config.ban_timeout,
            )
            return self._notifier.record(ctx, guarded, offense_count=0)

        timeout, _ = self._escalation.compute_timeout_for_next_offense(ctx.src_ip, ctx.rule_level)
        res = self._blocker.block_ip(ctx.src_ip, timeout_override=timeout)
        if res.decision == "blocked":
            offense_cnt = self._escalation.record_offense(res.src_ip)
        elif res.decision == "already_blocked":
            offense_cnt = max(1, self._escalation.prior_offense_count(res.src_ip))
        else:
            offense_cnt = 0
        return self._notifier.record(ctx, res, offense_count=offense_cnt)

    def run(self) -> None:
        self._notifier.ensure_writable()
        logger.info("Starting SOC Active Defense Engine (alerts=%s, audit=%s)", self._config.wazuh_alerts_path, self._config.audit_log_path)
        try:
            for alert in self._watcher.tail(self._stop_event):
                try:
                    self.process_alert(alert)
                except Exception as exc:
                    logger.exception("Unexpected error processing alert: %s", exc)
        finally:
            self._notifier.close()


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="SOC-Server Active Defense Engine daemon.")
    p.add_argument("--alerts-path", type=Path, default=None)
    p.add_argument("--audit-path", type=Path, default=None)
    p.add_argument("--min-level", type=int, default=None)
    p.add_argument("--ban-timeout", type=str, default=None)
    p.add_argument("--disable-adaptive-ban", action="store_true")
    p.add_argument("--from-beginning", action="store_true")
    p.add_argument("--check-config", action="store_true")
    p.add_argument("--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    return p.parse_args(argv)


def build_config_from_args(args: argparse.Namespace) -> EngineConfig:
    overrides: dict[str, Any] = {
        k: v
        for k, v in (
            ("wazuh_alerts_path", args.alerts_path),
            ("audit_log_path", args.audit_path),
            ("min_rule_level", args.min_level),
            ("ban_timeout", args.ban_timeout),
        )
        if v is not None
    }
    if args.disable_adaptive_ban:
        overrides["adaptive_ban_enabled"] = False
    return EngineConfig(**overrides)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level), format="%(asctime)s %(levelname)s [%(name)s] %(message)s")
    try:
        config = build_config_from_args(args)
    except Exception as exc:
        logger.error("Invalid engine configuration: %s", exc)
        return 2

    if args.check_config:
        notifier = AuditNotifier(config)
        notifier.ensure_writable()
        notifier.close()
        logger.info(
            "Engine configuration valid: alerts=%s audit=%s min_level=%d tiers=%s whitelist=%s",
            config.wazuh_alerts_path, config.audit_log_path, config.min_rule_level,
            config.escalation_tiers if config.adaptive_ban_enabled else (config.ban_timeout,),
            [str(n) for n in config.immutable_whitelist],
        )
        return 0

    daemon = ActiveDefenseDaemon(config, start_at_end=not args.from_beginning)

    def _on_signal(signum: int, _frame: FrameType | None) -> None:
        logger.info("Received signal %s; shutting down...", signal.Signals(signum).name)
        daemon.request_shutdown()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    try:
        daemon.run()
    except OSError as exc:
        logger.error("Active Defense Engine I/O failure: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
