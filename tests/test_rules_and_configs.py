"""Static validation tests for Suricata IPS rules, Wazuh XML rules/decoders, and configs."""

from __future__ import annotations

from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
SURICATA_RULES_PATH = REPO_ROOT / "suricata" / "rules" / "local.rules"
WAZUH_RULES_PATH = REPO_ROOT / "wazuh" / "rules" / "local_rules.xml"
WAZUH_DECODERS_PATH = REPO_ROOT / "wazuh" / "decoders" / "local_decoder.xml"
CLASSIFICATION_CONFIG = Path("/var/lib/suricata/rules/classification.config")


class TestSuricataAndWazuhConfigs(unittest.TestCase):
    """Ensure all detection and correlation rules adhere to SOC-Server standards."""

    def test_suricata_local_rules_structure_and_unique_sids(self) -> None:
        self.assertTrue(SURICATA_RULES_PATH.is_file())
        known_classtypes: set[str] = set()
        if CLASSIFICATION_CONFIG.is_file():
            for line in CLASSIFICATION_CONFIG.read_text(encoding="utf-8").splitlines():
                if line.startswith("config classification:"):
                    name = line.split(":", 1)[1].split(",", 1)[0].strip()
                    known_classtypes.add(name)

        seen_sids: set[int] = set()
        rule_count = 0
        for raw_line in SURICATA_RULES_PATH.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            rule_count += 1
            self.assertRegex(line, r"^(alert|drop)\s+")
            self.assertIn('msg:"', line)

            sid_match = re.search(r"\bsid:(\d+);", line)
            rev_match = re.search(r"\brev:(\d+);", line)
            cls_match = re.search(r"\bclasstype:([a-z0-9-]+);", line)

            self.assertIsNotNone(sid_match, f"Missing sid in rule: {line}")
            self.assertIsNotNone(rev_match, f"Missing rev in rule: {line}")
            self.assertIsNotNone(cls_match, f"Missing classtype in rule: {line}")

            assert sid_match is not None and cls_match is not None
            sid = int(sid_match.group(1))
            self.assertGreaterEqual(sid, 9000001)
            self.assertNotIn(sid, seen_sids, f"Duplicate Suricata SID: {sid}")
            seen_sids.add(sid)

            if known_classtypes:
                self.assertIn(cls_match.group(1), known_classtypes)

        self.assertGreaterEqual(rule_count, 20)
        self.assertIn(9000001, seen_sids)
        self.assertIn(9000002, seen_sids)

    def test_wazuh_rules_and_decoders_xml_valid(self) -> None:
        self.assertTrue(WAZUH_RULES_PATH.is_file())
        self.assertTrue(WAZUH_DECODERS_PATH.is_file())

        decoders_xml = WAZUH_DECODERS_PATH.read_text(encoding="utf-8")
        dec_root = ET.fromstring(f"<root>{decoders_xml}</root>")
        decoders = dec_root.findall(".//decoder")
        self.assertGreaterEqual(len(decoders), 1)

        rules_xml = WAZUH_RULES_PATH.read_text(encoding="utf-8")
        rules_root = ET.fromstring(f"<root>{rules_xml}</root>")
        rules = rules_root.findall(".//rule")
        self.assertGreaterEqual(len(rules), 12)

        seen_ids: set[int] = set()
        has_suricata_freq_rule = False
        wazuh_reserved_static_fields = {
            "user",
            "srcuser",
            "dstuser",
            "srcip",
            "dstip",
            "srcport",
            "dstport",
            "protocol",
            "action",
            "id",
            "url",
            "data",
            "extra_data",
            "status",
            "system_name",
        }
        for rule in rules:
            rid = int(rule.attrib["id"])
            level = int(rule.attrib["level"])
            self.assertTrue(100100 <= rid <= 109999, f"Rule ID out of SOC range: {rid}")
            self.assertNotIn(rid, seen_ids, f"Duplicate Wazuh rule ID: {rid}")
            seen_ids.add(rid)

            for field_elem in rule.findall("./field"):
                fname = field_elem.attrib.get("name", "")
                self.assertNotIn(
                    fname,
                    wazuh_reserved_static_fields,
                    f"Rule {rid} uses reserved Wazuh static field '{fname}' in <field>",
                )

            if 100100 <= rid <= 100110:
                self.assertEqual(level, 12, f"Honeypot rule {rid} must be level 12")

            if rule.attrib.get("frequency") == "5" and rule.attrib.get("timeframe") == "30":
                self.assertEqual(level, 12)
                has_suricata_freq_rule = True

        self.assertTrue(has_suricata_freq_rule)


if __name__ == "__main__":
    unittest.main()

