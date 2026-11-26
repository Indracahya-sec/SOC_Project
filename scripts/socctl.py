#!/usr/bin/env python3
"""Unified SOC Analyst Operations CLI (socctl) for SOC-Server."""

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Sequence
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any, Final

REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.blocker import NftablesBlocker
from engine.config import EngineConfig, validate_nft_duration
from engine.notifier import AlertContext, AuditNotifier, verify_audit_chain
from engine.watcher import AlertWatcher
from scripts import soc_report

DEFAULT_HONEYPOT_LOG: Final[Path] = Path("/var/log/soc-honeypot/honeypot.json")
SOC_SERVICES: Final[tuple[str, ...]] = (
    "nftables", "suricata", "wazuh-manager", "soc-honeypot.service", "soc-engine.service"
)
_ACTION_COLORS: Final[dict[str, str]] = {
    "BLOCKED": "\033[1;31m",
    "MANUAL_BAN": "\033[1;31m",
    "WHITELISTED": "\033[1;32m",
    "MANUAL_UNBAN": "\033[1;36m",
}


def _build_env() -> dict[str, str]:
    env = os.environ.copy()
    cur = env.get("PATH", "")
    if "/usr/sbin" not in cur.split(os.pathsep):
        env["PATH"] = f"/usr/sbin:/sbin:{cur}" if cur else "/usr/sbin:/sbin:/usr/bin:/bin"
    return env


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                if line := raw.strip():
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            out.append(obj)
                    except json.JSONDecodeError:
                        continue
    except OSError:
        return []
    return out


def parse_nft_blocked_elements(nft_json_output: str) -> list[dict[str, str]]:
    """Extract active blocked IP entries from `nft -j list set inet soc_filter blocked_ips`."""
    try:
        payload = json.loads(nft_json_output)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict) or not isinstance(payload.get("nftables"), list):
        return []

    results: list[dict[str, str]] = []
    for obj in payload["nftables"]:
        elems = obj.get("set", {}).get("elem") if isinstance(obj, dict) and isinstance(obj.get("set"), dict) else None
        if not isinstance(elems, list):
            continue
        for entry in elems:
            if isinstance(entry, str):
                results.append({"ip": entry, "timeout": "-", "expires": "-"})
            elif isinstance(entry, dict) and isinstance(entry.get("elem"), dict):
                d = entry["elem"]
                results.append({
                    "ip": str(d.get("val", "")),
                    "timeout": f"{d['timeout']}s" if d.get("timeout") is not None else "-",
                    "expires": f"{d['expires']}s" if d.get("expires") is not None else "-",
                })
    return results


def _query_blocked_ips(config: EngineConfig, use_sudo: bool) -> tuple[bool, list[dict[str, str]], str]:
    base = ["nft", "-j", "list", "set", config.table_family, config.table_name, config.set_name]
    cmd = ["sudo", *base] if use_sudo else base
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=5.0, env=_build_env())
    except (OSError, subprocess.SubprocessError) as exc:
        return False, [], str(exc)
    if proc.returncode != 0:
        return False, [], (proc.stderr or proc.stdout).strip()
    return True, parse_nft_blocked_elements(proc.stdout), ""


def _clean_ts(raw_ts: Any) -> str:
    text = str(raw_ts or "").strip()
    if "T" in text:
        d_part, t_part = text.split("T", 1)
        return f"{d_part} {t_part.rstrip('Z').split('+')[0][:8]} UTC"
    return text or "-"


def format_audit_card(rec: dict[str, Any], color: bool = True) -> str:
    act = str(rec.get("action", "unknown")).upper()
    cmd_list = rec.get("command")
    fw_line = " ".join(str(x) for x in cmd_list) if isinstance(cmd_list, list) and cmd_list else str(rec.get("reason", "-"))
    reset, bold, dim = ("\033[0m", "\033[1m", "\033[2m") if color else ("", "", "")
    accent = _ACTION_COLORS.get(act, "\033[1;33m") if color else ""
    status = (
        f"{accent}{act}{reset} (Offense #{rec.get('offense_count', 0)}  |  Ban Duration: {bold}{rec.get('ban_timeout', '-')}{reset})"
        if act in ("BLOCKED", "MANUAL_BAN", "ALREADY_BLOCKED")
        else f"{accent}{act}{reset} ({rec.get('reason', '-')})"
    )
    lines_out = [
        f"{dim}{'━' * 68}{reset}",
        f"{accent}[ACTIVE DEFENSE — {act}]{reset}  {dim}{_clean_ts(rec.get('timestamp'))}{reset}",
        f"  • {bold}Source IP   {reset}: {bold}{rec.get('src_ip', '-')}{reset}",
        f"  • {bold}Status      {reset}: {status}",
        f"  • {bold}Trigger Rule{reset}: Rule {rec.get('rule_id', '-')} (Severity Level {rec.get('rule_level', '-')})",
        f"  • {bold}Detection   {reset}: {rec.get('rule_description', '-')}",
        f"  • {bold}Sensor Log  {reset}: {rec.get('location', '-')}",
        f"  • {bold}Firewall Cmd{reset}: {fw_line}",
    ]
    if entry_hash := rec.get("entry_hash"):
        lines_out.append(f"  • {bold}SHA256 Chain{reset}: {str(rec.get('prev_hash', ''))[:12]}... -> {str(entry_hash)[:12]}...")
    return "\n".join(lines_out)


def format_honeypot_card(ev: dict[str, Any], color: bool = True) -> str:
    svc = str(ev.get("service", "unknown"))
    reset, bold, dim, accent = ("\033[0m", "\033[1m", "\033[2m", "\033[1;33m") if color else ("", "", "", "")
    return "\n".join([
        f"{dim}{'━' * 68}{reset}",
        f"{accent}[HONEYPOT DECOY HIT — {svc.upper()}]{reset}  {dim}{_clean_ts(ev.get('timestamp'))}{reset}",
        f"  • {bold}Source IP   {reset}: {bold}{ev.get('src_ip', '-')}{reset}:{ev.get('src_port', '?')}",
        f"  • {bold}Decoy Port  {reset}: 10.10.10.1:{ev.get('dst_port', '?')} ({svc})",
        f"  • {bold}Payload     {reset}: {ev.get('payload_preview') or '(empty TCP probe)'}",
    ])


def cmd_status(config: EngineConfig, honeypot_log: Path, use_sudo: bool) -> int:
    print("=" * 60 + "\n SOC-Server Operational Status (socctl)\n" + "=" * 60 + "\n\n[Services]")
    for svc in SOC_SERVICES:
        proc = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True, check=False, env=_build_env())
        st = proc.stdout.strip() or "unknown"
        print(f"  [{'ACTIVE  ' if st == 'active' else 'INACTIVE'}] {svc:<24} ({st})")

    fwd = Path("/proc/sys/net/ipv4/ip_forward")
    print(f"\n[Kernel]\n  net.ipv4.ip_forward = {fwd.read_text(encoding='utf-8').strip() if fwd.is_file() else 'unknown'}")
    print(f"\n[Telemetry Counters]\n  Honeypot Events ({honeypot_log}): {len(_read_jsonl(honeypot_log))}")
    print(f"  Audit Records   ({config.audit_log_path}): {len(_read_jsonl(config.audit_log_path))}")

    ok, elems, err = _query_blocked_ips(config, use_sudo)
    print(f"\n[Active nftables Bans ({config.table_family} {config.table_name} {config.set_name})]")
    print(f"  Currently Blocked IPs: {len(elems)}" if ok else f"  Query unavailable (re-run with sudo): {err}")
    return 0


def cmd_bans(config: EngineConfig, use_sudo: bool) -> int:
    ok, elems, err = _query_blocked_ips(config, use_sudo)
    if not ok:
        print(f"[ERROR] Failed to read nftables set: {err}", file=sys.stderr)
        return 1
    if not elems:
        print(f"No IPs currently blocked in {config.table_family} {config.table_name} {config.set_name}.")
        return 0
    print(f"{'IPv4 Address':<18} {'Configured Timeout':<20} {'Expires In':<14}\n" + "-" * 54)
    for item in elems:
        print(f"{item['ip']:<18} {item['timeout']:<20} {item['expires']:<14}")
    print(f"\nTotal active bans: {len(elems)}")
    return 0


def _record_manual_action(config: EngineConfig, rule_id: str, level: int, desc: str, result: Any, offense_cnt: int) -> None:
    notifier = AuditNotifier(config)
    try:
        ctx = AlertContext(result.src_ip, rule_id, level, desc, "manual", "socctl")
        notifier.record(ctx, result, offense_count=offense_cnt)
    finally:
        notifier.close()


def cmd_ban(config: EngineConfig, raw_ip: str, timeout: str, reason: str, use_sudo: bool) -> int:
    try:
        valid_tmo = validate_nft_duration(timeout)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    actor = os.environ.get("SUDO_USER") or os.environ.get("USER") or "analyst"
    full_reason = f"Manual ban by {actor}: {reason}"
    res = NftablesBlocker(config).block_ip(raw_ip, timeout_override=valid_tmo, use_sudo=use_sudo, manual_reason=full_reason)
    _record_manual_action(config, "SOCCTL-BAN", 12, full_reason, res, 1 if res.decision == "manual_ban" else 0)
    if res.decision in ("manual_ban", "already_blocked"):
        print(f"[OK] {res.decision}: {res.src_ip} (timeout={valid_tmo}) — {res.reason}")
        return 0
    print(f"[DENIED/{res.decision.upper()}] {res.src_ip}: {res.reason}", file=sys.stderr)
    return 1


def cmd_unban(config: EngineConfig, raw_ip: str, reason: str, use_sudo: bool) -> int:
    actor = os.environ.get("SUDO_USER") or os.environ.get("USER") or "analyst"
    full_reason = f"Manual unban by {actor}: {reason}"
    res = NftablesBlocker(config).unblock_ip(raw_ip, use_sudo=use_sudo, reason=full_reason)
    _record_manual_action(config, "SOCCTL-UNBAN", 8, full_reason, res, 0)
    if res.decision == "manual_unban":
        print(f"[OK] {res.src_ip}: {res.reason}")
        return 0
    print(f"[ERROR] {res.src_ip}: {res.reason}", file=sys.stderr)
    return 1


def cmd_audit(config: EngineConfig, limit: int, ip_filter: str | None, action_filter: str | None, list_format: bool = False) -> int:
    recs = [
        r for r in _read_jsonl(config.audit_log_path)
        if (not ip_filter or r.get("src_ip") == ip_filter) and (not action_filter or r.get("action") == action_filter)
    ][-max(1, limit):]
    if not recs:
        print("No matching audit records found.")
        return 0
    if list_format:
        use_color = sys.stdout.isatty()
        for r in recs:
            print(format_audit_card(r, color=use_color))
        return 0
    print(f"{'Timestamp (UTC)':<27} {'Action':<15} {'Source IP':<16} {'Off#':<5} {'Timeout':<8} {'Rule ID':<12}\n" + "-" * 88)
    for r in recs:
        print(
            f"{str(r.get('timestamp', ''))[:26]:<27} {str(r.get('action', ''))[:14]:<15} "
            f"{str(r.get('src_ip', ''))[:15]:<16} {str(r.get('offense_count', 0)):<5} "
            f"{str(r.get('ban_timeout', '-'))[:7]:<8} {str(r.get('rule_id', ''))[:11]:<12}"
        )
    return 0


def cmd_watch(config: EngineConfig, honeypot_log: Path, last_n: int, audit_only: bool, no_color: bool) -> int:
    use_color = (not no_color) and sys.stdout.isatty()
    hdr = "\033[1;36m" if use_color else ""
    rst = "\033[0m" if use_color else ""
    print(f"{hdr}=== SOC-Server Live Telemetry & Active Defense Monitor (Ctrl+C to exit) ==={rst}")
    if last_n > 0:
        if not audit_only:
            for ev in _read_jsonl(honeypot_log)[-last_n:]:
                print(format_honeypot_card(ev, color=use_color), flush=True)
        for rec in _read_jsonl(config.audit_log_path)[-last_n:]:
            print(format_audit_card(rec, color=use_color), flush=True)

    hp_w = None if audit_only else AlertWatcher(honeypot_log, poll_interval_seconds=0.3, start_at_end=True)
    aud_w = AlertWatcher(config.audit_log_path, poll_interval_seconds=0.3, start_at_end=True)
    if hp_w is not None:
        hp_w.poll_once()
    aud_w.poll_once()

    try:
        while True:
            emitted = False
            if hp_w is not None:
                for ev in hp_w.poll_once():
                    print(format_honeypot_card(ev, color=use_color), flush=True)
                    emitted = True
            for rec in aud_w.poll_once():
                print(format_audit_card(rec, color=use_color), flush=True)
                emitted = True
            if not emitted:
                time.sleep(0.35)
    except KeyboardInterrupt:
        print("\n[INFO] Stopped live monitor.")
    finally:
        if hp_w is not None:
            hp_w.close()
        aud_w.close()
    return 0


def _print_counter_section(title: str, counter: Counter[str], limit: int | None = None, suffix: str = "", prefix: str = "") -> None:
    print(f"\n{title}")
    items = counter.most_common(limit)
    if not items:
        print("  (none)")
        return
    for key, cnt in items:
        lbl = f"{prefix}{key}"
        print(f"  {lbl:<22} {cnt:>6}{suffix}")


def cmd_stats(config: EngineConfig, honeypot_log: Path, top_n: int) -> int:
    hp_recs = _read_jsonl(honeypot_log)
    aud_recs = _read_jsonl(config.audit_log_path)

    hp_svc = Counter(f"{e.get('service', 'unknown')}:{e.get('dst_port', '?')}" for e in hp_recs)
    hp_ip = Counter(e["src_ip"] for e in hp_recs if isinstance(e.get("src_ip"), str))
    decisions = Counter(str(r.get("action", "unknown")) for r in aud_recs)
    blocked = Counter(r["src_ip"] for r in aud_recs if r.get("action") in ("blocked", "manual_ban") and isinstance(r.get("src_ip"), str))
    rules = Counter(str(r.get("rule_id", "unknown")) for r in aud_recs)

    print("=" * 60 + "\n SOC-Server Threat & Active Defense Statistics\n" + "=" * 60)
    _print_counter_section(f"[1] Honeypot Decoy Hits (Total: {len(hp_recs)})", hp_svc, top_n)
    _print_counter_section("[2] Top Honeypot Probing Source IPs", hp_ip, top_n)
    _print_counter_section(f"[3] Active Defense Mitigation Decisions (Total: {len(aud_recs)})", decisions)
    _print_counter_section("[4] Top Mitigated Offender IPs", blocked, top_n, suffix=" block(s)")
    _print_counter_section("[5] Top Triggered Correlation Rules", rules, top_n, prefix="Rule ")
    return 0


def cmd_check() -> int:
    with tempfile.TemporaryDirectory(prefix="soc-suricata-test-") as suri_tmp:
        cmds = [
            ["bash", "-n", *(str(REPO_ROOT / "scripts" / s) for s in ("deploy_configs.sh", "healthcheck.sh", "emergency_unblock.sh", "verify_e2e.sh"))],
            [sys.executable, str(REPO_ROOT / "honeypot" / "listener.py"), "--config", str(REPO_ROOT / "honeypot" / "config" / "honeypot.json"), "--check-config"],
            [sys.executable, "-m", "engine.main", "--check-config"],
            ["suricata", "-T", "-c", "/etc/suricata/suricata.yaml", "-S", str(REPO_ROOT / "suricata" / "rules" / "local.rules"), "-l", suri_tmp],
            [sys.executable, "-m", "unittest", "discover", "-s", str(REPO_ROOT / "tests"), "-t", str(REPO_ROOT), "-p", "test_*.py", "-v"],
        ]
        for cmd in cmds:
            if (rc := subprocess.run(cmd, cwd=str(REPO_ROOT), env=_build_env(), check=False).returncode) != 0:
                return rc
    print("[OK] All SOC-Server pre-flight checks and unit tests PASSED.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="socctl", description="SOC-Server Unified Analyst Operations CLI.")
    p.add_argument("--audit-path", type=Path, default=None)
    p.add_argument("--honeypot-log", type=Path, default=DEFAULT_HONEYPOT_LOG)
    sub = p.add_subparsers(dest="subcommand", required=True)

    sub.add_parser("status", help="Show service status, telemetry counts, and active bans.")
    sub.add_parser("bans", help="List currently blocked IPv4 elements in nftables.")

    ban_p = sub.add_parser("ban", help="Manually block an IPv4 address (respects whitelist).")
    ban_p.add_argument("ip")
    ban_p.add_argument("--timeout", default="1h")
    ban_p.add_argument("--reason", default="Analyst incident response")

    unban_p = sub.add_parser("unban", help="Remove an IPv4 address from nftables blocked_ips.")
    unban_p.add_argument("ip")
    unban_p.add_argument("--reason", default="Analyst manual unban")

    aud_p = sub.add_parser("audit", help="Inspect recent Active Defense forensic audit records.")
    aud_p.add_argument("--limit", type=int, default=20)
    aud_p.add_argument("--ip", default=None)
    aud_p.add_argument("--action", default=None)
    aud_p.add_argument("-l", "--list", action="store_true")

    watch_p = sub.add_parser("watch", help="Live-stream Honeypot & Active Defense logs in clean list format.")
    watch_p.add_argument("--last", type=int, default=0)
    watch_p.add_argument("--audit-only", action="store_true")
    watch_p.add_argument("--no-color", action="store_true")

    stats_p = sub.add_parser("stats", help="Display aggregated SOC threat and mitigation stats.")
    stats_p.add_argument("--top", type=int, default=10)

    rep_p = sub.add_parser("report", help="Generate Markdown threat & forensic summary report.")
    rep_p.add_argument("--hours", type=float, default=24.0)
    rep_p.add_argument("--all", action="store_true")
    rep_p.add_argument("--archive", action="store_true")

    sub.add_parser("verify-chain", help="Verify SHA-256 tamper-evident forensic audit hash chain.")
    sub.add_parser("check", help="Run full syntax, Suricata -T, and unit test verification.")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg_kwargs: dict[str, Any] = {"webhook_url": None}
    if args.audit_path is not None:
        cfg_kwargs["audit_log_path"] = args.audit_path
    cfg = EngineConfig(**cfg_kwargs)
    sudo = os.geteuid() != 0

    match args.subcommand:
        case "status":
            return cmd_status(cfg, args.honeypot_log, sudo)
        case "bans":
            return cmd_bans(cfg, sudo)
        case "ban":
            return cmd_ban(cfg, args.ip, args.timeout, args.reason, sudo)
        case "unban":
            return cmd_unban(cfg, args.ip, args.reason, sudo)
        case "audit":
            return cmd_audit(cfg, args.limit, args.ip, args.action, args.list)
        case "watch":
            return cmd_watch(cfg, args.honeypot_log, args.last, args.audit_only, args.no_color)
        case "stats":
            return cmd_stats(cfg, args.honeypot_log, args.top)
        case "report":
            rep_args = ["--honeypot-log", str(args.honeypot_log), "--audit-log", str(cfg.audit_log_path), "--hours", str(args.hours)]
            if args.all:
                rep_args.append("--all")
            if args.archive:
                rep_args.extend(["--archive-dir", str(REPO_ROOT / "logs" / "reports")])
            return soc_report.main(rep_args)
        case "verify-chain":
            ok, chained, legacy, msg = verify_audit_chain(cfg.audit_log_path)
            tag = "[VALID]" if ok else "[TAMPER DETECTED]"
            stream = sys.stdout if ok else sys.stderr
            print(f"{tag} {cfg.audit_log_path}: {msg} (chained={chained}, legacy={legacy})", file=stream)
            return 0 if ok else 1
        case "check":
            return cmd_check()
    return 2


if __name__ == "__main__":
    sys.exit(main())
