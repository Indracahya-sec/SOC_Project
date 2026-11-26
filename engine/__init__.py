"""SOC-Server Active Defense Engine package.

Provides real-time Wazuh alert tailing, strict IPv4 & immutable whitelist
validation, adaptive repeat-offender ban escalation via nftables, and
closed-loop forensic JSONL audit logging.
"""

from __future__ import annotations

from engine.blocker import BlockDecision, BlockResult, NftablesBlocker
from engine.config import EngineConfig, validate_nft_duration
from engine.escalation import OffenseTracker
from engine.notifier import AuditNotifier, AuditRecord
from engine.watcher import AlertWatcher

__all__ = [
    "AlertWatcher",
    "AuditNotifier",
    "AuditRecord",
    "BlockDecision",
    "BlockResult",
    "EngineConfig",
    "NftablesBlocker",
    "OffenseTracker",
    "validate_nft_duration",
]
