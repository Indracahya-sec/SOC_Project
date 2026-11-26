#!/usr/bin/env python3
"""Lightweight asyncio multi-port deception honeypot bound strictly to 10.10.10.1."""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from collections.abc import Callable, Coroutine, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import ipaddress
import json
import logging
from pathlib import Path
import signal
import socket
import sys
import time
from typing import Any, Final, Literal

ALLOWED_BIND_IP: Final[ipaddress.IPv4Address] = ipaddress.IPv4Address("10.10.10.1")
DEFAULT_CONFIG_PATH: Final[Path] = Path(__file__).resolve().parent / "config" / "honeypot.json"

ServiceMode = Literal["banner_first", "request_first"]
GuardDecision = Literal["allow", "concurrency_exceeded", "rate_limited"]

logger = logging.getLogger("soc_honeypot")
_CTRL_MAP: Final[dict[int, str]] = {0x0D: r"\r", 0x0A: r"\n", 0x09: r"\t"}


@dataclass(frozen=True, slots=True)
class ServiceConfig:
    name: str
    port: int
    mode: ServiceMode
    banner: str = ""
    post_response: str = ""


@dataclass(frozen=True, slots=True)
class HoneypotConfig:
    sensor: str
    bind_host: ipaddress.IPv4Address
    log_file: Path
    read_timeout_seconds: float
    write_timeout_seconds: float
    max_payload_bytes: int
    max_preview_chars: int
    max_concurrent_connections: int
    max_concurrent_per_ip: int
    rate_limit_window_seconds: float
    rate_limit_max_events_per_ip: int
    max_tracked_ips: int
    services: tuple[ServiceConfig, ...]


@dataclass(frozen=True, slots=True)
class HoneypotEvent:
    timestamp: str
    sensor: str
    service: str
    src_ip: str
    src_port: int
    dst_port: int
    payload_preview: str

    def to_dict(self) -> dict[str, str | int]:
        return asdict(self)


def sanitize_payload(raw_bytes: bytes, max_preview_chars: int) -> str:
    """Convert raw attacker bytes into a bounded, single-line ASCII preview."""
    if not raw_bytes:
        return ""
    preview = "".join(
        chr(b) if 0x20 <= b <= 0x7E else _CTRL_MAP.get(b, f"\\x{b:02x}")
        for b in raw_bytes
    )
    return preview[: max_preview_chars - 3] + "..." if len(preview) > max_preview_chars else preview


def _parse_service(entry: Any) -> ServiceConfig:
    if not isinstance(entry, dict):
        raise ValueError("Each service definition must be a JSON object.")
    name = entry.get("name")
    port = entry.get("port")
    mode = entry.get("mode", "banner_first")
    banner, post_resp = entry.get("banner", ""), entry.get("post_response", "")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Service 'name' must be a non-empty string.")
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ValueError(f"Service '{name}' has invalid TCP port: {port!r}")
    if mode not in ("banner_first", "request_first"):
        raise ValueError(f"Service '{name}' has unsupported mode: {mode!r}")
    if not isinstance(banner, str) or not isinstance(post_resp, str):
        raise ValueError(f"Service '{name}' banner and post_response must be strings.")
    return ServiceConfig(name.strip(), port, mode, banner, post_resp)


def load_config(config_path: Path) -> HoneypotConfig:
    """Load and strictly validate honeypot JSON configuration."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    raw: Any = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Top-level configuration must be a JSON object.")

    sensor = raw.get("sensor", "soc-honeypot")
    raw_host = raw.get("bind_host")
    raw_log = raw.get("log_file")
    if not isinstance(sensor, str) or not sensor.strip():
        raise ValueError("'sensor' must be a non-empty string.")
    if not isinstance(raw_host, str):
        raise ValueError("'bind_host' must be an IPv4 address string.")
    try:
        bind_host = ipaddress.IPv4Address(raw_host.strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid IPv4 'bind_host': {raw_host!r}") from exc
    if bind_host != ALLOWED_BIND_IP:
        raise ValueError(f"Honeypot MUST bind exclusively to {ALLOWED_BIND_IP} (enp0s9), got {bind_host}.")
    if not isinstance(raw_log, str) or not raw_log.strip():
        raise ValueError("'log_file' must be a non-empty path string.")

    read_to = float(raw.get("read_timeout_seconds", 3.0))
    write_to = float(raw.get("write_timeout_seconds", 3.0))
    max_bytes = int(raw.get("max_payload_bytes", 512))
    max_chars = int(raw.get("max_preview_chars", 256))
    max_conn = int(raw.get("max_concurrent_connections", 128))
    max_ip = int(raw.get("max_concurrent_per_ip", 8))
    rate_win = float(raw.get("rate_limit_window_seconds", 10.0))
    rate_max = int(raw.get("rate_limit_max_events_per_ip", 20))
    max_tracked = int(raw.get("max_tracked_ips", 4096))

    if min(read_to, write_to, max_bytes, max_conn, max_ip, rate_win, rate_max, max_tracked) <= 0 or max_chars < 4:
        raise ValueError("All connection/rate limits must be positive (max_preview_chars >= 4).")
    if max_ip > max_conn:
        raise ValueError("'max_concurrent_per_ip' cannot exceed 'max_concurrent_connections'.")

    raw_svcs = raw.get("services")
    if not isinstance(raw_svcs, list) or not raw_svcs:
        raise ValueError("'services' must be a non-empty list.")
    services = tuple(_parse_service(s) for s in raw_svcs)
    if len({s.port for s in services}) != len(services):
        raise ValueError("Duplicate service port configured.")

    return HoneypotConfig(
        sensor=sensor.strip(),
        bind_host=bind_host,
        log_file=Path(raw_log.strip()),
        read_timeout_seconds=read_to,
        write_timeout_seconds=write_to,
        max_payload_bytes=max_bytes,
        max_preview_chars=max_chars,
        max_concurrent_connections=max_conn,
        max_concurrent_per_ip=max_ip,
        rate_limit_window_seconds=rate_win,
        rate_limit_max_events_per_ip=rate_max,
        max_tracked_ips=max_tracked,
        services=services,
    )


class PerIpConnectionGuard:
    """Memory-bounded per-IP concurrency cap and sliding-window rate limiter."""

    def __init__(
        self,
        max_concurrent_per_ip: int,
        window_seconds: float,
        max_events_per_window: int,
        max_tracked_ips: int = 4096,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_concurrent = max_concurrent_per_ip
        self._window_seconds = window_seconds
        self._max_events = max_events_per_window
        self._max_tracked_ips = max_tracked_ips
        self._clock = clock
        self._active_counts: dict[str, int] = {}
        self._history: dict[str, deque[float]] = {}
        self._last_warn: dict[str, float] = {}

    def active_connections(self, src_ip: str) -> int:
        return self._active_counts.get(src_ip, 0)

    def _evict_stale(self, now: float) -> None:
        cutoff = now - self._window_seconds
        for ip in [
            ip for ip, dq in self._history.items()
            if ip not in self._active_counts and (not dq or dq[-1] <= cutoff)
        ]:
            self._history.pop(ip, None)
            self._last_warn.pop(ip, None)
        while len(self._history) >= self._max_tracked_ips:
            oldest = next(iter(self._history))
            if oldest in self._active_counts:
                break
            self._history.pop(oldest, None)
            self._last_warn.pop(oldest, None)

    def _warn_throttled(self, src_ip: str, now: float, reason: str) -> None:
        if now - self._last_warn.get(src_ip, -self._window_seconds) >= self._window_seconds:
            self._last_warn[src_ip] = now
            logger.warning("Throttling honeypot connection from src_ip=%s reason=%s (window=%.1fs)", src_ip, reason, self._window_seconds)

    def try_acquire(self, src_ip: str) -> GuardDecision:
        now = self._clock()
        active = self._active_counts.get(src_ip, 0)
        if active >= self._max_concurrent:
            self._warn_throttled(src_ip, now, "concurrency_exceeded")
            return "concurrency_exceeded"
        if src_ip not in self._history and len(self._history) >= self._max_tracked_ips:
            self._evict_stale(now)

        dq = self._history.setdefault(src_ip, deque())
        cutoff = now - self._window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= self._max_events:
            self._warn_throttled(src_ip, now, "rate_limited")
            return "rate_limited"

        dq.append(now)
        self._active_counts[src_ip] = active + 1
        return "allow"

    def release(self, src_ip: str) -> None:
        rem = self._active_counts.get(src_ip, 0) - 1
        if rem > 0:
            self._active_counts[src_ip] = rem
        else:
            self._active_counts.pop(src_ip, None)


class JsonLineEventLogger:
    """Inode-safe JSONL writer appending one telemetry event per line."""

    def __init__(self, log_file: Path) -> None:
        self._log_file = log_file
        self._lock = asyncio.Lock()

    def verify_writable(self) -> None:
        self._log_file.parent.mkdir(parents=True, exist_ok=True)
        with self._log_file.open("a", encoding="utf-8"):
            pass

    async def write_event(self, event: HoneypotEvent) -> None:
        line = json.dumps(event.to_dict(), ensure_ascii=True, separators=(",", ":")) + "\n"
        async with self._lock:
            await asyncio.to_thread(self._append_sync, line)

    def _append_sync(self, line: str) -> None:
        with self._log_file.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()


class HoneypotServer:
    """Manages asyncio decoy TCP servers bound strictly to 10.10.10.1."""

    def __init__(self, config: HoneypotConfig, event_logger: JsonLineEventLogger) -> None:
        self._config = config
        self._event_logger = event_logger
        self._semaphore = asyncio.Semaphore(config.max_concurrent_connections)
        self._ip_guard = PerIpConnectionGuard(
            config.max_concurrent_per_ip,
            config.rate_limit_window_seconds,
            config.rate_limit_max_events_per_ip,
            config.max_tracked_ips,
        )
        self._servers: list[asyncio.AbstractServer] = []
        self._stop_event = asyncio.Event()

    def request_shutdown(self) -> None:
        self._stop_event.set()

    async def start(self) -> None:
        bind_ip = str(self._config.bind_host)
        if ipaddress.IPv4Address(bind_ip) != ALLOWED_BIND_IP:
            raise RuntimeError(f"Refusing to bind non-internal address: {bind_ip}")
        self._event_logger.verify_writable()
        try:
            for svc in self._config.services:
                srv = await asyncio.start_server(
                    self._make_handler(svc),
                    host=bind_ip,
                    port=svc.port,
                    family=socket.AF_INET,
                    reuse_address=True,
                )
                self._servers.append(srv)
                logger.info("Listening decoy service=%s address=%s:%d mode=%s", svc.name, bind_ip, svc.port, svc.mode)
            await self._stop_event.wait()
        finally:
            await self.stop()

    async def stop(self) -> None:
        for srv in self._servers:
            srv.close()
        if self._servers:
            await asyncio.gather(*(s.wait_closed() for s in self._servers), return_exceptions=True)
            self._servers.clear()
        logger.info("Honeypot listeners stopped cleanly.")

    @staticmethod
    def _extract_peer(writer: asyncio.StreamWriter) -> tuple[str, int]:
        peer = writer.get_extra_info("peername")
        if isinstance(peer, tuple) and len(peer) >= 2:
            try:
                return str(ipaddress.ip_address(str(peer[0]))), int(peer[1])
            except ValueError:
                return "0.0.0.0", int(peer[1])
        return "0.0.0.0", 0

    @staticmethod
    async def _close_writer(writer: asyncio.StreamWriter) -> None:
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except (ConnectionError, OSError, TimeoutError):
            pass

    def _make_handler(
        self, service: ServiceConfig
    ) -> Callable[[asyncio.StreamReader, asyncio.StreamWriter], Coroutine[Any, Any, None]]:
        async def _cb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            src_ip, src_port = self._extract_peer(writer)
            if self._ip_guard.try_acquire(src_ip) != "allow":
                await self._close_writer(writer)
                return
            try:
                async with self._semaphore:
                    await self._handle_client(service, src_ip, src_port, reader, writer)
            finally:
                self._ip_guard.release(src_ip)

        return _cb

    async def _send(self, writer: asyncio.StreamWriter, text: str) -> None:
        if text:
            writer.write(text.encode("utf-8"))
            await asyncio.wait_for(writer.drain(), timeout=self._config.write_timeout_seconds)

    async def _recv(self, reader: asyncio.StreamReader) -> bytes:
        try:
            return await asyncio.wait_for(reader.read(self._config.max_payload_bytes), timeout=self._config.read_timeout_seconds)
        except TimeoutError:
            return b""

    async def _handle_client(
        self,
        service: ServiceConfig,
        src_ip: str,
        src_port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        raw_payload = b""
        try:
            if service.mode == "banner_first":
                await self._send(writer, service.banner)
                raw_payload = await self._recv(reader)
                if raw_payload:
                    await self._send(writer, service.post_response)
            else:
                raw_payload = await self._recv(reader)
                await self._send(writer, service.post_response)
        except (ConnectionError, OSError, TimeoutError):
            pass
        finally:
            ev = HoneypotEvent(
                timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                sensor=self._config.sensor,
                service=service.name,
                src_ip=src_ip,
                src_port=src_port,
                dst_port=service.port,
                payload_preview=sanitize_payload(raw_payload, self._config.max_preview_chars),
            )
            try:
                await self._event_logger.write_event(ev)
            except OSError as exc:
                logger.error("Failed to write honeypot event to %s: %s", self._config.log_file, exc)
            await self._close_writer(writer)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SOC-Server asyncio deception honeypot (10.10.10.1).")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--check-config", action="store_true")
    parser.add_argument("--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    return parser.parse_args(argv)


async def _run_server(config: HoneypotConfig) -> None:
    server = HoneypotServer(config, JsonLineEventLogger(config.log_file))
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, server.request_shutdown)
        except NotImplementedError:
            pass
    await server.start()


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level), format="%(asctime)s %(levelname)s [%(name)s] %(message)s")
    try:
        config = load_config(args.config)
    except Exception as exc:
        logger.error("Configuration validation failed: %s", exc)
        return 2

    if args.check_config:
        logger.info(
            "Configuration valid: sensor=%s bind_host=%s ports=%s per_ip_limit=%d rate=%d/%.1fs log_file=%s",
            config.sensor, config.bind_host, [s.port for s in config.services],
            config.max_concurrent_per_ip, config.rate_limit_max_events_per_ip,
            config.rate_limit_window_seconds, config.log_file,
        )
        return 0

    try:
        asyncio.run(_run_server(config))
    except OSError as exc:
        logger.error("Honeypot runtime I/O error: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
