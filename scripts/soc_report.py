#!/usr/bin/env python3
"""Executive & Technical SOC Threat Report Generator for SOC-Server."""

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from typing import Any, Final
import xml.etree.ElementTree as ET

REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
DEFAULT_HONEYPOT_LOG: Final[Path] = Path("/var/log/soc-honeypot/honeypot.json")
DEFAULT_AUDIT_LOG: Final[Path] = REPO_ROOT / "logs" / "active_defense_audit.jsonl"
DEFAULT_WAZUH_RULES: Final[Path] = REPO_ROOT / "wazuh" / "rules" / "local_rules.xml"


def parse_iso_utc(raw_ts: str) -> datetime | None:
    cleaned = raw_ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def load_jsonl_filtered(path: Path, cutoff: datetime | None) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    records: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                if not (line := raw.strip()):
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(item, dict):
                    continue
                if cutoff is not None and isinstance(item.get("timestamp"), str):
                    dt = parse_iso_utc(item["timestamp"])
                    if dt is not None and dt < cutoff:
                        continue
                records.append(item)
    except OSError:
        return []
    return records


def load_rule_mitre_map(rules_xml_path: Path) -> dict[str, tuple[str, ...]]:
    if not rules_xml_path.is_file():
        return {}
    try:
        root = ET.fromstring(f"<root>{rules_xml_path.read_text(encoding='utf-8')}</root>")
    except (OSError, ET.ParseError):
        return {}
    mapping: dict[str, tuple[str, ...]] = {}
    for rule in root.findall(".//rule"):
        if rid := rule.attrib.get("id"):
            ids = tuple(m.text.strip() for m in rule.findall("./mitre/id") if m.text and m.text.strip())
            if ids:
                mapping[rid] = ids
    return mapping


def _md_table(headers: Sequence[str], align: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join(align) + " |"]
    out.extend("| " + " | ".join(str(c) for c in row) + " |" for row in rows)
    return out


def generate_markdown_report(
    honeypot_events: Sequence[dict[str, Any]],
    audit_records: Sequence[dict[str, Any]],
    rule_mitre_map: dict[str, tuple[str, ...]],
    window_label: str,
    generated_at: datetime | None = None,
) -> str:
    now_utc = (generated_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    unique_ips = {str(e["src_ip"]) for e in honeypot_events if isinstance(e.get("src_ip"), str)}
    blocked = [r for r in audit_records if r.get("action") in ("blocked", "manual_ban")]
    escalated = [r for r in blocked if isinstance(r.get("offense_count"), int) and int(r["offense_count"]) >= 2]
    whitelisted = [r for r in audit_records if r.get("action") == "whitelisted"]
    manuals = [r for r in audit_records if str(r.get("action", "")).startswith("manual_")]

    hp_svc: Counter[str] = Counter()
    hp_ip: Counter[str] = Counter()
    samples: list[tuple[str, str, str]] = []
    for ev in honeypot_events:
        lbl = f"{ev.get('service', 'unknown')} (TCP/{ev.get('dst_port', '?')})"
        ip = str(ev.get("src_ip", "unknown"))
        hp_svc[lbl] += 1
        hp_ip[ip] += 1
        if (prev := str(ev.get("payload_preview", "")).strip()) and len(samples) < 5:
            samples.append((lbl, ip, prev[:80].replace("|", r"\|").replace("`", "'")))

    offender_cnt: Counter[str] = Counter()
    offender_tier: dict[str, str] = {}
    mitre_cnt: Counter[str] = Counter()
    for rec in audit_records:
        ip = str(rec.get("src_ip", "unknown"))
        if rec.get("action") in ("blocked", "manual_ban"):
            offender_cnt[ip] += 1
            offender_tier[ip] = str(rec.get("ban_timeout", "1h"))
        for tech in rule_mitre_map.get(str(rec.get("rule_id", "")), ()):
            mitre_cnt[tech] += 1

    lines: list[str] = [
        "# SOC-Server Executive & Forensic Threat Report",
        "",
        f"- **Generated At:** `{now_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}`",
        f"- **Reporting Window:** `{window_label}`",
        "- **Platform:** `SOC-Server (Suricata IPS + Deception Honeypot + Wazuh SIEM + Active Defense Engine)`",
        "",
        "## 1. Executive Summary KPIs",
        "",
        *_md_table(
            ("Metric", "Value"),
            (":---", "---:"),
            [
                ("Deception Honeypot Interactions", f"`{len(honeypot_events)}`"),
                ("Unique Probing Source IPs", f"`{len(unique_ips)}`"),
                ("Active Defense Block Executions (`nftables`)", f"`{len(blocked)}`"),
                ("Repeat-Offender Adaptive Escalations (`>= #2`)", f"`{len(escalated)}`"),
                ("Immutable Whitelist Protections Triggered", f"`{len(whitelisted)}`"),
                ("Manual Analyst CLI Actions (`socctl`)", f"`{len(manuals)}`"),
            ],
        ),
        "",
        "## 2. Deception Layer Telemetry (`10.10.10.1`)",
        "",
    ]

    if hp_svc:
        lines.extend(_md_table(("Decoy Service", "Hits"), (":---", "---:"), [(f"`{k}`", f"`{v}`") for k, v in hp_svc.most_common()]))
    else:
        lines.append("_No honeypot interactions recorded in this window._")

    if samples:
        lines.extend(["", "### Sample Captured Attacker Payloads", ""])
        lines.extend(_md_table(("Decoy Service", "Source IP", "Sanitized Payload Preview"), (":---", ":---", ":---"), [(f"`{s}`", f"`{i}`", f"`{p}`") for s, i, p in samples]))

    lines.extend(["", "## 3. Top Mitigated Offender IPs", ""])
    if offender_cnt:
        lines.extend(
            _md_table(
                ("Source IP", "Total Blocks", "Latest Ban Tier", "Honeypot Hits"),
                (":---", "---:", ":---", "---:"),
                [(f"`{ip}`", f"`{cnt}`", f"`{offender_tier.get(ip, '1h')}`", f"`{hp_ip.get(ip, 0)}`") for ip, cnt in offender_cnt.most_common(10)],
            )
        )
    else:
        lines.append("_No attacker IPs blocked in this window._")

    lines.extend(["", "## 4. MITRE ATT&CK Technique Distribution", ""])
    if mitre_cnt:
        lines.extend(_md_table(("MITRE Technique ID", "Correlated Audit Events"), (":---", "---:"), [(f"`{t}`", f"`{c}`") for t, c in mitre_cnt.most_common()]))
    else:
        lines.append("_No MITRE-mapped correlation triggers recorded in this window._")

    lines.extend(["", "## 5. Recent Forensic Mitigation Timeline (Last 15 Events)", ""])
    if tail := list(audit_records[-15:]):
        lines.extend(
            _md_table(
                ("Timestamp (UTC)", "Action", "Source IP", "Offense #", "Timeout", "Rule ID"),
                (":---", ":---", ":---", "---:", ":---", ":---"),
                [(f"`{r.get('timestamp', '-')}`", f"`{r.get('action', '-')}`", f"`{r.get('src_ip', '-')}`", f"`{r.get('offense_count', 0)}`", f"`{r.get('ban_timeout', '-')}`", f"`{r.get('rule_id', '-')}`") for r in tail],
            )
        )
    else:
        lines.append("_No forensic audit events recorded in this window._")

    lines.append("")
    return "\n".join(lines)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Generate SOC-Server Markdown threat report.")
    p.add_argument("--hours", type=float, default=24.0)
    p.add_argument("--all", action="store_true")
    p.add_argument("--honeypot-log", type=Path, default=DEFAULT_HONEYPOT_LOG)
    p.add_argument("--audit-log", type=Path, default=DEFAULT_AUDIT_LOG)
    p.add_argument("--wazuh-rules", type=Path, default=DEFAULT_WAZUH_RULES)
    p.add_argument("--output", type=Path, default=None)
    p.add_argument("--archive-dir", type=Path, default=None)
    return p.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    now_utc = datetime.now(timezone.utc)
    cutoff = None if args.all else now_utc - timedelta(hours=args.hours)
    label = "All recorded history" if cutoff is None else f"Last {args.hours:g} hours (since {cutoff.strftime('%Y-%m-%d %H:%M:%S UTC')})"

    md = generate_markdown_report(
        load_jsonl_filtered(args.honeypot_log, cutoff),
        load_jsonl_filtered(args.audit_log, cutoff),
        load_rule_mitre_map(args.wazuh_rules),
        label,
        now_utc,
    )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(md, encoding="utf-8")
    if args.archive_dir is not None:
        args.archive_dir.mkdir(parents=True, exist_ok=True)
        dated = args.archive_dir / f"soc-report-{now_utc.strftime('%Y-%m-%d')}.md"
        latest = args.archive_dir / "daily-latest.md"
        dated.write_text(md, encoding="utf-8")
        latest.write_text(md, encoding="utf-8")
        print(f"[OK] Wrote SOC daily report to {dated} and {latest}")
        return 0
    if args.output is None:
        print(md, end="")
    else:
        print(f"[OK] Wrote SOC report to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
