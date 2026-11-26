"""Kernel-level IPv4 validation and dynamic nftables blocking executor."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import logging
import os
import subprocess
from typing import Final, Literal

from engine.config import EngineConfig, validate_nft_duration

logger = logging.getLogger("soc_engine.blocker")

BlockDecision = Literal[
    "blocked", "already_blocked", "whitelisted", "spoof_guarded", "rejected", "manual_ban", "manual_unban", "error"
]
NFT_TIMEOUT_SECONDS: Final[float] = 5.0
ALREADY_EXISTS_MARKERS: Final[tuple[str, ...]] = ("file exists", "already exists", "interval overlaps")
NOT_FOUND_MARKERS: Final[tuple[str, ...]] = ("no such file or directory", "element does not exist", "not in set")


@dataclass(frozen=True, slots=True)
class BlockResult:
    decision: BlockDecision
    src_ip: str
    reason: str
    ban_timeout: str = ""
    command: tuple[str, ...] = ()
    returncode: int | None = None


class NftablesBlocker:
    """Validates candidate IPv4 addresses and injects/removes offenders in nftables."""

    def __init__(self, config: EngineConfig) -> None:
        self._config = config

    @staticmethod
    def _build_env() -> dict[str, str]:
        env = os.environ.copy()
        cur = env.get("PATH", "")
        if "/usr/sbin" not in cur.split(os.pathsep):
            env["PATH"] = f"/usr/sbin:/sbin:{cur}" if cur else "/usr/sbin:/sbin:/usr/bin:/bin"
        return env

    def _run_nft(self, base_cmd: list[str], use_sudo: bool) -> tuple[list[str], subprocess.CompletedProcess[str] | None, str]:
        cmd = ["sudo", *base_cmd] if use_sudo else base_cmd
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=NFT_TIMEOUT_SECONDS, env=self._build_env())
            return cmd, proc, f"{proc.stderr} {proc.stdout}".strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return cmd, None, str(exc)

    def validate_candidate_ip(self, raw_ip: str) -> tuple[ipaddress.IPv4Address | None, BlockResult | None]:
        cleaned = raw_ip.strip()
        tmo = self._config.ban_timeout
        try:
            ip = ipaddress.IPv4Address(cleaned)
        except (ipaddress.AddressValueError, ValueError) as exc:
            return None, BlockResult("rejected", cleaned, f"Invalid IPv4 address format: {exc}", tmo)

        if wl := self._config.match_whitelist(ip):
            return None, BlockResult("whitelisted", str(ip), f"Protected by immutable whitelist ({wl})", tmo)
        if infra := self._config.match_protected_infra(ip):
            return None, BlockResult("whitelisted", str(ip), f"Protected critical upstream infrastructure ({infra})", tmo)
        if ip.is_loopback:
            return None, BlockResult("whitelisted", str(ip), "Protected loopback address (127.0.0.0/8)", tmo)
        if ip.is_multicast:
            return None, BlockResult("rejected", str(ip), "Rejected multicast address (224.0.0.0/4)", tmo)
        if ip.is_link_local:
            return None, BlockResult("rejected", str(ip), "Rejected link-local address (169.254.0.0/16)", tmo)
        if ip.is_unspecified or ip.is_reserved or str(ip) == "255.255.255.255":
            return None, BlockResult("rejected", str(ip), "Rejected unspecified, broadcast, or IETF reserved address", tmo)
        return ip, None

    def build_nft_command(self, ip_addr: ipaddress.IPv4Address, timeout_override: str | None = None) -> list[str]:
        tmo = validate_nft_duration(timeout_override) if timeout_override is not None else self._config.ban_timeout
        c = self._config
        return ["nft", "add", "element", c.table_family, c.table_name, c.set_name, f"{{ {ip_addr} timeout {tmo} }}"]

    def build_nft_delete_command(self, ip_addr: ipaddress.IPv4Address) -> list[str]:
        c = self._config
        return ["nft", "delete", "element", c.table_family, c.table_name, c.set_name, f"{{ {ip_addr} }}"]

    def block_ip(
        self,
        raw_ip: str,
        timeout_override: str | None = None,
        use_sudo: bool = False,
        manual_reason: str | None = None,
    ) -> BlockResult:
        tmo = validate_nft_duration(timeout_override) if timeout_override is not None else self._config.ban_timeout
        ip_addr, rejection = self.validate_candidate_ip(raw_ip)
        if rejection is not None or ip_addr is None:
            assert rejection is not None
            return rejection

        cmd, proc, output = self._run_nft(self.build_nft_command(ip_addr, tmo), use_sudo)
        if proc is None:
            logger.error("Failed to execute nft for IP %s: %s", ip_addr, output)
            return BlockResult("error", str(ip_addr), f"Subprocess execution error: {output}", tmo, tuple(cmd))

        c = self._config
        if proc.returncode == 0:
            decision: BlockDecision = "manual_ban" if manual_reason is not None else "blocked"
            reason = manual_reason or f"Added to nftables set {c.table_family} {c.table_name} {c.set_name} with timeout {tmo}"
            logger.warning("Blocked attacker IP=%s in %s %s %s (timeout=%s, mode=%s)", ip_addr, c.table_family, c.table_name, c.set_name, tmo, decision)
            return BlockResult(decision, str(ip_addr), reason, tmo, tuple(cmd), 0)

        if any(m in output.lower() for m in ALREADY_EXISTS_MARKERS):
            return BlockResult("already_blocked", str(ip_addr), "IP already exists in nftables blocked_ips set", tmo, tuple(cmd), proc.returncode)

        logger.error("nft command failed for IP=%s (rc=%d): %s", ip_addr, proc.returncode, output)
        return BlockResult("error", str(ip_addr), f"nft exited with code {proc.returncode}: {output}", tmo, tuple(cmd), proc.returncode)

    def unblock_ip(self, raw_ip: str, use_sudo: bool = False, reason: str = "Manual unban via socctl") -> BlockResult:
        cleaned = raw_ip.strip()
        try:
            ip_addr = ipaddress.IPv4Address(cleaned)
        except (ipaddress.AddressValueError, ValueError) as exc:
            return BlockResult("rejected", cleaned, f"Invalid IPv4 address format: {exc}")

        cmd, proc, output = self._run_nft(self.build_nft_delete_command(ip_addr), use_sudo)
        if proc is None:
            return BlockResult("error", str(ip_addr), f"Subprocess execution error: {output}", command=tuple(cmd))
        if proc.returncode == 0:
            return BlockResult("manual_unban", str(ip_addr), reason, command=tuple(cmd), returncode=0)
        if any(m in output.lower() for m in NOT_FOUND_MARKERS):
            return BlockResult("manual_unban", str(ip_addr), f"{reason} (IP was not currently present in set)", command=tuple(cmd), returncode=proc.returncode)
        return BlockResult("error", str(ip_addr), f"nft delete exited with code {proc.returncode}: {output}", command=tuple(cmd), returncode=proc.returncode)
