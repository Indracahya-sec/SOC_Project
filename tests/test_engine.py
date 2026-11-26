"""Unit tests for the SOC-Server Active Defense Engine (engine/)."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import urllib.error

from engine.blocker import NftablesBlocker
from engine.config import EngineConfig
from engine.main import ActiveDefenseDaemon
from engine.notifier import AuditNotifier, extract_source_ip
from engine.watcher import AlertWatcher


class TestEngineConfigAndBlocker(unittest.TestCase):
    """Validate EngineConfig defaults, IPv4 guardrails, and zero-shell nft execution."""

    def test_default_engine_config(self) -> None:
        cfg = EngineConfig(webhook_url=None)
        self.assertEqual(cfg.wazuh_alerts_path, Path("/var/ossec/logs/alerts/alerts.json"))
        self.assertEqual(
            cfg.audit_log_path,
            Path("/home/indra/SOC-Server/logs/active_defense_audit.jsonl"),
        )
        self.assertEqual(cfg.min_rule_level, 10)
        self.assertEqual(cfg.ban_timeout, "1h")
        self.assertEqual((cfg.table_family, cfg.table_name, cfg.set_name), ("inet", "soc_filter", "blocked_ips"))
        self.assertEqual(
            cfg.immutable_whitelist,
            (
                ipaddress.IPv4Network("127.0.0.1/32"),
                ipaddress.IPv4Network("192.168.56.0/24"),
                ipaddress.IPv4Network("10.10.10.1/32"),
            ),
        )

    def test_invalid_webhook_url_rejected(self) -> None:
        with self.assertRaises(ValueError):
            EngineConfig(webhook_url="ftp://invalid-scheme.local/hook")

    def test_whitelist_and_reserved_ip_rejection(self) -> None:
        blocker = NftablesBlocker(EngineConfig(webhook_url=None))
        for whitelisted in ("127.0.0.1", "127.0.0.53", "192.168.56.1", "192.168.56.10", "10.10.10.1"):
            with self.subTest(ip=whitelisted):
                ip_obj, res = blocker.validate_candidate_ip(whitelisted)
                self.assertIsNone(ip_obj)
                assert res is not None
                self.assertEqual(res.decision, "whitelisted")

        for rejected in (
            "169.254.1.1",
            "224.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "10.10.10.99; rm -rf /",
            "",
        ):
            with self.subTest(ip=rejected):
                ip_obj, res = blocker.validate_candidate_ip(rejected)
                self.assertIsNone(ip_obj)
                assert res is not None
                self.assertEqual(res.decision, "rejected")

    def test_block_execution_and_duplicate_element_handling(self) -> None:
        blocker = NftablesBlocker(EngineConfig(webhook_url=None))
        expected_cmd = [
            "nft",
            "add",
            "element",
            "inet",
            "soc_filter",
            "blocked_ips",
            "{ 10.10.10.99 timeout 1h }",
        ]
        self.assertEqual(
            blocker.build_nft_command(ipaddress.IPv4Address("10.10.10.99")),
            expected_cmd,
        )

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(
                args=expected_cmd, returncode=0, stdout="", stderr=""
            )
            res_ok = blocker.block_ip("10.10.10.99")
            self.assertEqual(res_ok.decision, "blocked")
            self.assertEqual(list(res_ok.command), expected_cmd)

            mock_run.return_value = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=1,
                stdout="",
                stderr="Error: Could not process rule: File exists",
            )
            res_dup = blocker.block_ip("10.10.10.99")
            self.assertEqual(res_dup.decision, "already_blocked")


class TestWatcherNotifierAndDaemon(unittest.TestCase):
    """Verify rotation-resilient tailing, audit logging, and webhook dispatch."""

    def test_alert_watcher_handles_partial_lines_truncation_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path = Path(tmpdir) / "alerts.json"
            alerts_path.write_text(
                json.dumps({"id": "old", "rule": {"id": "100100", "level": 12}, "data": {"src_ip": "10.10.10.10"}})
                + "\n",
                encoding="utf-8",
            )

            watcher = AlertWatcher(alerts_path, poll_interval_seconds=0.05, start_at_end=True)
            self.assertEqual(watcher.poll_once(), [])

            # Write partial line without newline -> should buffer and wait
            partial = '{"id":"p1","rule":{"id":"100102","level":12},"data":{"src_ip":"10.10.10.99"}}'
            with alerts_path.open("a", encoding="utf-8") as fh:
                fh.write(partial[:30])
            self.assertEqual(watcher.poll_once(), [])

            with alerts_path.open("a", encoding="utf-8") as fh:
                fh.write(partial[30:] + "\n")
            batch1 = watcher.poll_once()
            self.assertEqual(len(batch1), 1)
            self.assertEqual(extract_source_ip(batch1[0]), "10.10.10.99")

            # Truncation in place (copytruncate)
            alerts_path.write_text(
                json.dumps({"id": "trunc", "rule": {"id": "5710", "level": 10}, "data": {"srcip": "10.10.10.88"}})
                + "\n",
                encoding="utf-8",
            )
            batch2 = watcher.poll_once()
            self.assertEqual(len(batch2), 1)
            self.assertEqual(extract_source_ip(batch2[0]), "10.10.10.88")

            # Inode rotation (rename + recreate)
            os.replace(alerts_path, Path(tmpdir) / "alerts.json.1")
            alerts_path.write_text(
                "not-valid-json\n"
                + json.dumps({"id": "rot", "rule": {"id": "100107", "level": 12}, "data": {"src_ip": "10.10.10.77"}})
                + "\n",
                encoding="utf-8",
            )
            batch3 = watcher.poll_once()
            self.assertEqual(len(batch3), 1)
            self.assertEqual(extract_source_ip(batch3[0]), "10.10.10.77")
            watcher.close()

    def test_daemon_audit_and_optional_webhook(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path = Path(tmpdir) / "alerts.json"
            audit_path = Path(tmpdir) / "audit.jsonl"
            alerts_path.write_text("", encoding="utf-8")

            cfg = EngineConfig(
                wazuh_alerts_path=alerts_path,
                audit_log_path=audit_path,
                webhook_url="https://hooks.example.invalid/soc",
            )
            notifier = AuditNotifier(cfg, async_webhook=False)
            daemon = ActiveDefenseDaemon(cfg, start_at_end=False)
            daemon._notifier.close()
            daemon._notifier = notifier

            with patch("subprocess.run") as mock_nft, patch("urllib.request.urlopen") as mock_urlopen:
                mock_nft.return_value = subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="", stderr=""
                )
                mock_resp = MagicMock()
                mock_resp.status = 204
                mock_urlopen.return_value.__enter__.return_value = mock_resp

                rec_blocked = daemon.process_alert(
                    {
                        "id": "a1",
                        "location": "/var/log/soc-honeypot/honeypot.json",
                        "rule": {"id": "100107", "level": 12, "description": "SSH decoy probe"},
                        "data": {"src_ip": "10.10.10.99"},
                    }
                )
                rec_whitelisted = daemon.process_alert(
                    {
                        "id": "a2",
                        "location": "/var/log/soc-honeypot/honeypot.json",
                        "rule": {"id": "100107", "level": 12, "description": "Management IP"},
                        "data": {"srcip": "192.168.56.10"},
                    }
                )

                self.assertIsNotNone(rec_blocked)
                self.assertIsNotNone(rec_whitelisted)
                # Webhook only fires on 'blocked' by default, not 'whitelisted'
                self.assertEqual(mock_urlopen.call_count, 1)

                # Simulate webhook network outage -> must NOT raise or lose audit record
                mock_urlopen.side_effect = urllib.error.URLError("network unreachable")
                rec_offline = daemon.process_alert(
                    {
                        "id": "a3",
                        "location": "/var/log/suricata/eve.json",
                        "rule": {"id": "100150", "level": 12, "description": "Suricata burst"},
                        "data": {"src_ip": "10.10.10.55"},
                    }
                )
                self.assertIsNotNone(rec_offline)

            notifier.close()
            records = [
                json.loads(line)
                for line in audit_path.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(records), 3)
            self.assertEqual([r["action"] for r in records], ["blocked", "whitelisted", "blocked"])


if __name__ == "__main__":
    unittest.main()

