"""Unit tests for scripts/soc_report.py Markdown report generator."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from scripts import soc_report


class TestSocReportGenerator(unittest.TestCase):
    """Verify JSONL window filtering, MITRE XML mapping, and Markdown rendering."""

    def test_report_generation_and_archive_files(self) -> None:
        mitre_map = soc_report.load_rule_mitre_map(soc_report.DEFAULT_WAZUH_RULES)
        self.assertIn("100102", mitre_map)
        self.assertIn("T1021.004", mitre_map["100102"])

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            hp_log = tmp_path / "honeypot.json"
            audit_log = tmp_path / "audit.jsonl"
            archive_dir = tmp_path / "reports"

            now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            hp_log.write_text(
                json.dumps(
                    {
                        "timestamp": now_iso,
                        "sensor": "soc-honeypot",
                        "service": "ssh",
                        "src_ip": "10.10.10.99",
                        "src_port": 44222,
                        "dst_port": 2222,
                        "payload_preview": "SSH-2.0-ExploitProbe",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            audit_log.write_text(
                json.dumps(
                    {
                        "timestamp": now_iso,
                        "sensor": "soc-active-defense",
                        "action": "blocked",
                        "src_ip": "10.10.10.99",
                        "offense_count": 2,
                        "rule_id": "100102",
                        "rule_level": 12,
                        "ban_timeout": "6h",
                        "reason": "Escalated repeat offender",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            rc = soc_report.main(
                [
                    "--hours",
                    "24",
                    "--honeypot-log",
                    str(hp_log),
                    "--audit-log",
                    str(audit_log),
                    "--archive-dir",
                    str(archive_dir),
                ]
            )
            self.assertEqual(rc, 0)
            latest = archive_dir / "daily-latest.md"
            self.assertTrue(latest.is_file())
            content = latest.read_text(encoding="utf-8")
            self.assertIn("10.10.10.99", content)
            self.assertIn("T1021.004", content)
            self.assertIn("6h", content)
            self.assertIn("SSH-2.0-ExploitProbe", content)


if __name__ == "__main__":
    unittest.main()

