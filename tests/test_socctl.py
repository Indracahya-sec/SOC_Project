"""Unit tests for adaptive repeat-offender escalation, closed-loop guard, and socctl CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from engine.config import EngineConfig
from engine.escalation import OffenseTracker
from engine.main import ActiveDefenseDaemon
from engine.notifier import is_self_generated_audit_alert
from scripts import socctl


class TestAdaptiveEscalationAndClosedLoopGuard(unittest.TestCase):
    """Verify repeat-offender timeout tiers, restart hydration, and loop immunity."""

    def test_offense_tracker_escalates_tiers_and_expires_window(self) -> None:
        fake_now = [1000.0]
        cfg = EngineConfig(
            webhook_url=None,
            escalation_tiers=("1h", "6h", "24h"),
            recidivism_window_seconds=3600.0,
        )
        tracker = OffenseTracker(cfg, clock=lambda: fake_now[0])

        # 1st offense -> 1h
        self.assertEqual(tracker.compute_timeout_for_next_offense("10.10.10.99", 12), ("1h", 1))
        self.assertEqual(tracker.record_offense("10.10.10.99"), 1)

        # 2nd offense -> 6h
        fake_now[0] = 1200.0
        self.assertEqual(tracker.compute_timeout_for_next_offense("10.10.10.99", 12), ("6h", 2))
        self.assertEqual(tracker.record_offense("10.10.10.99"), 2)

        # 3rd offense -> 24h (caps at highest tier)
        fake_now[0] = 1500.0
        self.assertEqual(tracker.compute_timeout_for_next_offense("10.10.10.99", 12), ("24h", 3))
        self.assertEqual(tracker.record_offense("10.10.10.99"), 3)

        # After recidivism window expires -> resets back to 1h
        fake_now[0] = 6000.0
        self.assertEqual(tracker.compute_timeout_for_next_offense("10.10.10.99", 12), ("1h", 1))

    def test_hydration_from_audit_log_and_daemon_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_path = Path(tmpdir) / "active_defense_audit.jsonl"
            alerts_path = Path(tmpdir) / "alerts.json"
            alerts_path.write_text("", encoding="utf-8")

            cfg = EngineConfig(
                wazuh_alerts_path=alerts_path,
                audit_log_path=audit_path,
                webhook_url=None,
                escalation_tiers=("1h", "6h", "24h"),
            )
            daemon1 = ActiveDefenseDaemon(cfg, start_at_end=False, hydrate_history=False)
            with patch("subprocess.run") as mock_nft:
                mock_nft.return_value = subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="", stderr=""
                )
                r1 = daemon1.process_alert(
                    {
                        "id": "1",
                        "location": "/var/log/soc-honeypot/honeypot.json",
                        "rule": {"id": "100102", "level": 12, "description": "SSH decoy"},
                        "data": {"src_ip": "10.10.10.88"},
                    }
                )
            daemon1._notifier.close()
            assert r1 is not None
            self.assertEqual(r1.ban_timeout, "1h")
            self.assertEqual(r1.offense_count, 1)

            # Restart a fresh daemon that hydrates prior history from audit.jsonl
            daemon2 = ActiveDefenseDaemon(cfg, start_at_end=False, hydrate_history=True)
            with patch("subprocess.run") as mock_nft:
                mock_nft.return_value = subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="", stderr=""
                )
                r2 = daemon2.process_alert(
                    {
                        "id": "2",
                        "location": "/var/log/soc-honeypot/honeypot.json",
                        "rule": {"id": "100102", "level": 12, "description": "Repeat SSH decoy"},
                        "data": {"src_ip": "10.10.10.88"},
                    }
                )
            daemon2._notifier.close()
            assert r2 is not None
            self.assertEqual(r2.ban_timeout, "6h")
            self.assertEqual(r2.offense_count, 2)

    def test_closed_loop_self_alert_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_path = Path(tmpdir) / "active_defense_audit.jsonl"
            alerts_path = Path(tmpdir) / "alerts.json"
            alerts_path.write_text("", encoding="utf-8")

            cfg = EngineConfig(
                wazuh_alerts_path=alerts_path,
                audit_log_path=audit_path,
                webhook_url=None,
            )
            daemon = ActiveDefenseDaemon(cfg, start_at_end=False, hydrate_history=False)
            try:
                closed_loop_alert = {
                    "id": "999",
                    "location": str(audit_path),
                    "rule": {
                        "id": "100142",
                        "level": 12,  # Even if elevated to >= 10, must be ignored!
                        "groups": ["soc_active_defense", "active_response"],
                        "description": "Repeat offender escalated",
                    },
                    "data": {
                        "sensor": "soc-active-defense",
                        "action": "blocked",
                        "src_ip": "10.10.10.99",
                    },
                }
                self.assertTrue(is_self_generated_audit_alert(closed_loop_alert, audit_path))
                self.assertIsNone(daemon.process_alert(closed_loop_alert))
                self.assertFalse(audit_path.exists())
            finally:
                daemon._notifier.close()


class TestSocctlCli(unittest.TestCase):
    """Verify socctl nft JSON parsing, manual ban/unban guardrails, audit, and stats."""

    def test_parse_nft_blocked_elements(self) -> None:
        sample_nft_json = json.dumps(
            {
                "nftables": [
                    {"metainfo": {"version": "1.1.3"}},
                    {
                        "set": {
                            "family": "inet",
                            "name": "blocked_ips",
                            "table": "soc_filter",
                            "elem": [
                                {"elem": {"val": "10.10.10.99", "timeout": 3600, "expires": 3540}},
                                {"elem": {"val": "10.10.10.50", "timeout": 21600, "expires": 21000}},
                            ],
                        }
                    },
                ]
            }
        )
        parsed = socctl.parse_nft_blocked_elements(sample_nft_json)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["ip"], "10.10.10.99")
        self.assertEqual(parsed[1]["timeout"], "21600s")

    def test_socctl_ban_whitelist_protection_and_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_path = Path(tmpdir) / "audit.jsonl"
            hp_path = Path(tmpdir) / "honeypot.json"
            hp_path.write_text(
                json.dumps(
                    {
                        "timestamp": "2026-11-24T01:00:00Z",
                        "sensor": "soc-honeypot",
                        "service": "ssh",
                        "src_ip": "10.10.10.99",
                        "src_port": 55111,
                        "dst_port": 2222,
                        "payload_preview": "SSH-2.0-Test",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            # Whitelisted management IP must be refused by socctl ban
            rc_wl = socctl.main(
                [
                    "--audit-path",
                    str(audit_path),
                    "ban",
                    "192.168.56.10",
                    "--timeout",
                    "2h",
                ]
            )
            self.assertEqual(rc_wl, 1)

            # Valid attacker IP succeeds with mocked subprocess
            with patch("subprocess.run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="", stderr=""
                )
                rc_ban = socctl.main(
                    [
                        "--audit-path",
                        str(audit_path),
                        "ban",
                        "10.10.10.99",
                        "--timeout",
                        "4h",
                        "--reason",
                        "IR containment",
                    ]
                )
                rc_unban = socctl.main(
                    [
                        "--audit-path",
                        str(audit_path),
                        "unban",
                        "10.10.10.99",
                    ]
                )
            self.assertEqual(rc_ban, 0)
            self.assertEqual(rc_unban, 0)

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_stats = socctl.main(
                    [
                        "--audit-path",
                        str(audit_path),
                        "--honeypot-log",
                        str(hp_path),
                        "stats",
                    ]
                )
                rc_audit = socctl.main(
                    [
                        "--audit-path",
                        str(audit_path),
                        "audit",
                        "--limit",
                        "5",
                    ]
                )
            self.assertEqual(rc_stats, 0)
            self.assertEqual(rc_audit, 0)
            output = buf.getvalue()
            self.assertIn("ssh:2222", output)
            self.assertIn("manual_ban", output)
            self.assertIn("SOCCTL-BAN", output)

            buf_list = io.StringIO()
            with patch("sys.stdout", buf_list):
                rc_list = socctl.main(
                    [
                        "--audit-path",
                        str(audit_path),
                        "audit",
                        "--list",
                        "--limit",
                        "2",
                    ]
                )
            self.assertEqual(rc_list, 0)
            list_out = buf_list.getvalue()
            self.assertIn("Source IP", list_out)
            self.assertIn("Trigger Rule", list_out)
            self.assertIn("Firewall Cmd", list_out)
            self.assertIn("SHA256 Chain", list_out)

            # Verify valid SHA-256 hash chain passes verify-chain
            self.assertEqual(socctl.main(["--audit-path", str(audit_path), "verify-chain"]), 0)

            # Tamper with 1 character in the first audit record -> must detect tampering!
            lines = audit_path.read_text(encoding="utf-8").splitlines()
            tampered_rec = json.loads(lines[0])
            tampered_rec["ban_timeout"] = "999h"
            lines[0] = json.dumps(tampered_rec, separators=(",", ":"))
            audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertEqual(socctl.main(["--audit-path", str(audit_path), "verify-chain"]), 1)

    def test_protected_infra_and_stateless_spoof_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_path = Path(tmpdir) / "audit.jsonl"
            alerts_path = Path(tmpdir) / "alerts.json"
            alerts_path.write_text("", encoding="utf-8")
            cfg = EngineConfig(wazuh_alerts_path=alerts_path, audit_log_path=audit_path, webhook_url=None)
            daemon = ActiveDefenseDaemon(cfg, start_at_end=False, hydrate_history=False)
            try:
                # 1. Critical DNS/NAT upstream (8.8.8.8 / 10.0.2.2) protected even on high-level alert
                r_dns = daemon.process_alert({
                    "id": "s1",
                    "rule": {"id": "100112", "level": 12, "description": "Spoofed DNS"},
                    "data": {"src_ip": "8.8.8.8", "proto": "TCP"},
                })
                assert r_dns is not None
                self.assertEqual(r_dns.action, "whitelisted")

                # 2. Single-packet stateless scan (Rule 100111) from external global IP -> spoof_guarded!
                r_spoof = daemon.process_alert({
                    "id": "s2",
                    "rule": {"id": "100111", "level": 10, "description": "Xmas scan"},
                    "data": {"src_ip": "198.51.100.42", "proto": "TCP"},
                })
                assert r_spoof is not None
                self.assertEqual(r_spoof.action, "spoof_guarded")
            finally:
                daemon._notifier.close()


if __name__ == "__main__":
    unittest.main()

