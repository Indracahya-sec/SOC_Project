"""Unit tests for the SOC-Server Deception Layer (honeypot/listener.py)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock

from honeypot.listener import (
    DEFAULT_CONFIG_PATH,
    HoneypotEvent,
    HoneypotServer,
    JsonLineEventLogger,
    PerIpConnectionGuard,
    load_config,
    sanitize_payload,
)


class TestHoneypotConfigAndSanitizer(unittest.TestCase):
    """Validate strict bind guardrails, config schema, and payload sanitization."""

    def test_default_config_valid(self) -> None:
        cfg = load_config(DEFAULT_CONFIG_PATH)
        self.assertEqual(str(cfg.bind_host), "10.10.10.1")
        self.assertEqual(cfg.sensor, "soc-honeypot")
        self.assertEqual([s.port for s in cfg.services], [2121, 2222, 2323, 8080])
        self.assertEqual([s.name for s in cfg.services], ["ftp", "ssh", "telnet", "http-admin"])

    def test_non_internal_bind_host_rejected(self) -> None:
        base_data = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
        for forbidden_ip in ("0.0.0.0", "127.0.0.1", "192.168.56.10", "10.0.2.15", "invalid"):
            with self.subTest(bind_host=forbidden_ip):
                with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
                    mutated = dict(base_data)
                    mutated["bind_host"] = forbidden_ip
                    json.dump(mutated, tmp)
                    tmp.flush()
                    with self.assertRaises(ValueError):
                        load_config(Path(tmp.name))

    def test_duplicate_ports_rejected(self) -> None:
        base_data = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
        base_data["services"][1]["port"] = 2121
        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
            json.dump(base_data, tmp)
            tmp.flush()
            with self.assertRaises(ValueError):
                load_config(Path(tmp.name))

    def test_sanitize_payload_escapes_and_truncates(self) -> None:
        self.assertEqual(sanitize_payload(b"", 64), "")
        self.assertEqual(
            sanitize_payload(b"USER smiley:)\r\n\t\x00\xff", 64),
            r"USER smiley:)\r\n\t\x00\xff",
        )
        self.assertEqual(sanitize_payload(b"A" * 20, 10), "AAAAAAA...")


class TestPerIpConnectionGuard(unittest.TestCase):
    """Verify per-IP concurrency limit, sliding rate window, and memory bounds."""

    def test_concurrency_and_rate_limits(self) -> None:
        clock_now = [50.0]
        guard = PerIpConnectionGuard(
            max_concurrent_per_ip=2,
            window_seconds=10.0,
            max_events_per_window=4,
            max_tracked_ips=3,
            clock=lambda: clock_now[0],
        )

        self.assertEqual(guard.try_acquire("10.10.10.20"), "allow")
        self.assertEqual(guard.try_acquire("10.10.10.20"), "allow")
        self.assertEqual(guard.try_acquire("10.10.10.20"), "concurrency_exceeded")

        # Separate source IP remains unaffected
        self.assertEqual(guard.try_acquire("10.10.10.21"), "allow")
        guard.release("10.10.10.21")

        guard.release("10.10.10.20")
        guard.release("10.10.10.20")
        self.assertEqual(guard.active_connections("10.10.10.20"), 0)

        # Consume remaining 2 events in the 4-event window
        clock_now[0] = 54.0
        self.assertEqual(guard.try_acquire("10.10.10.20"), "allow")
        guard.release("10.10.10.20")
        self.assertEqual(guard.try_acquire("10.10.10.20"), "allow")
        guard.release("10.10.10.20")
        self.assertEqual(guard.try_acquire("10.10.10.20"), "rate_limited")

        # Advance beyond initial 10s window
        clock_now[0] = 60.5
        self.assertEqual(guard.try_acquire("10.10.10.20"), "allow")
        guard.release("10.10.10.20")

    def test_bounded_ip_tracking_eviction(self) -> None:
        clock_now = [10.0]
        guard = PerIpConnectionGuard(
            max_concurrent_per_ip=2,
            window_seconds=5.0,
            max_events_per_window=5,
            max_tracked_ips=4,
            clock=lambda: clock_now[0],
        )
        for i in range(15):
            ip = f"10.10.10.{100 + i}"
            self.assertEqual(guard.try_acquire(ip), "allow")
            guard.release(ip)
        self.assertLessEqual(len(guard._history), 4)


class TestHoneypotLoggingAndProtocol(unittest.TestCase):
    """Verify rotation-safe JSONL logging and client protocol interaction."""

    def test_jsonl_logger_rotation_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "honeypot.json"
            event_logger = JsonLineEventLogger(log_path)
            event_logger.verify_writable()

            ev1 = HoneypotEvent(
                timestamp="2026-11-24T00:00:00Z",
                sensor="soc-honeypot",
                service="ssh",
                src_ip="10.10.10.99",
                src_port=40001,
                dst_port=2222,
                payload_preview="SSH-2.0-Attacker",
            )
            asyncio.run(event_logger.write_event(ev1))

            # Simulate logrotate rename
            rotated_path = Path(tmpdir) / "honeypot.json.1"
            os.replace(log_path, rotated_path)

            ev2 = HoneypotEvent(
                timestamp="2026-11-24T00:00:05Z",
                sensor="soc-honeypot",
                service="http-admin",
                src_ip="10.10.10.99",
                src_port=40002,
                dst_port=8080,
                payload_preview=r"GET /admin HTTP/1.1\r\n",
            )
            asyncio.run(event_logger.write_event(ev2))

            self.assertTrue(rotated_path.is_file())
            self.assertTrue(log_path.is_file())
            record = json.loads(log_path.read_text(encoding="utf-8").strip())
            self.assertEqual(
                list(record.keys()),
                [
                    "timestamp",
                    "sensor",
                    "service",
                    "src_ip",
                    "src_port",
                    "dst_port",
                    "payload_preview",
                ],
            )
            self.assertEqual(record["service"], "http-admin")

    def test_banner_first_and_request_first_handlers(self) -> None:
        async def _exercise() -> list[dict[str, object]]:
            with tempfile.TemporaryDirectory() as tmpdir:
                log_path = Path(tmpdir) / "honeypot.json"
                base_cfg = load_config(DEFAULT_CONFIG_PATH)
                cfg = type(base_cfg)(
                    sensor=base_cfg.sensor,
                    bind_host=base_cfg.bind_host,
                    log_file=log_path,
                    read_timeout_seconds=0.2,
                    write_timeout_seconds=0.2,
                    max_payload_bytes=base_cfg.max_payload_bytes,
                    max_preview_chars=base_cfg.max_preview_chars,
                    max_concurrent_connections=base_cfg.max_concurrent_connections,
                    max_concurrent_per_ip=base_cfg.max_concurrent_per_ip,
                    rate_limit_window_seconds=base_cfg.rate_limit_window_seconds,
                    rate_limit_max_events_per_ip=base_cfg.rate_limit_max_events_per_ip,
                    max_tracked_ips=base_cfg.max_tracked_ips,
                    services=base_cfg.services,
                )
                jlog = JsonLineEventLogger(log_path)
                server = HoneypotServer(cfg, jlog)

                for svc, payload in (
                    (cfg.services[1], b"SSH-2.0-Client\r\n"),
                    (cfg.services[3], b"GET /admin HTTP/1.1\r\nHost: 10.10.10.1\r\n\r\n"),
                ):
                    reader = asyncio.StreamReader()
                    reader.feed_data(payload)
                    reader.feed_eof()

                    sent_chunks: list[bytes] = []
                    writer = MagicMock()
                    writer.get_extra_info.return_value = ("10.10.10.77", 51515)
                    writer.write.side_effect = sent_chunks.append

                    async def _noop_async() -> None:
                        return None

                    writer.drain.side_effect = _noop_async
                    writer.wait_closed.side_effect = _noop_async

                    handler = server._make_handler(svc)
                    await handler(reader, writer)
                    self.assertTrue(len(sent_chunks) >= 1)

                return [
                    json.loads(line)
                    for line in log_path.read_text(encoding="utf-8").splitlines()
                ]

        events = asyncio.run(_exercise())
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["service"], "ssh")
        self.assertEqual(events[1]["service"], "http-admin")


if __name__ == "__main__":
    unittest.main()

