"""Inode-safe, rotation-resilient incremental JSON line watcher for Wazuh alerts."""

from __future__ import annotations

from collections.abc import Iterator
import json
import logging
import os
from pathlib import Path
import threading
from typing import Any, TextIO

logger = logging.getLogger("soc_engine.watcher")


class AlertWatcher:
    """Incrementally tails a JSONL file while surviving log rotation and truncation."""

    def __init__(self, log_path: Path, poll_interval_seconds: float = 0.5, start_at_end: bool = True) -> None:
        self._log_path = log_path
        self._poll_interval_seconds = poll_interval_seconds
        self._start_at_end = start_at_end
        self._handle: TextIO | None = None
        self._inode: int | None = None
        self._offset = 0
        self._initial_open_done = False

    @property
    def log_path(self) -> Path:
        return self._log_path

    def close(self) -> None:
        if self._handle is not None:
            try:
                self._handle.close()
            except OSError:
                pass
            self._handle, self._inode, self._offset = None, None, 0

    def _open_if_needed(self) -> bool:
        try:
            st = os.stat(self._log_path)
        except FileNotFoundError:
            self.close()
            return False
        except OSError as exc:
            logger.error("Failed to stat %s: %s", self._log_path, exc)
            return False

        if self._handle is None:
            try:
                fh = self._log_path.open("r", encoding="utf-8", errors="replace")
                fst = os.fstat(fh.fileno())
            except OSError as exc:
                logger.error("Failed to open %s: %s", self._log_path, exc)
                return False
            self._handle, self._inode = fh, fst.st_ino
            fh.seek(0, os.SEEK_END if (not self._initial_open_done and self._start_at_end) else os.SEEK_SET)
            self._offset = fh.tell()
            self._initial_open_done = True
            return True

        if st.st_ino == self._inode and st.st_size < self._offset:
            self._handle.seek(0, os.SEEK_SET)
            self._offset = 0
        return True

    def _check_rotation_after_eof(self) -> bool:
        if self._handle is None:
            return False
        try:
            st = os.stat(self._log_path)
        except OSError:
            return False
        if self._inode is not None and st.st_ino != self._inode:
            self.close()
            return self._open_if_needed()
        if st.st_size < self._offset:
            self._handle.seek(0, os.SEEK_SET)
            self._offset = 0
            return True
        return False

    def _read_lines(self) -> list[str]:
        if self._handle is None:
            return []
        lines: list[str] = []
        while True:
            pos = self._handle.tell()
            line = self._handle.readline()
            if not line:
                break
            if not line.endswith("\n"):
                self._handle.seek(pos, os.SEEK_SET)
                self._offset = pos
                break
            self._offset = self._handle.tell()
            if stripped := line.strip():
                lines.append(stripped)
        return lines

    def poll_once(self) -> list[dict[str, Any]]:
        if not self._open_if_needed():
            return []
        raw_lines = self._read_lines()
        if self._check_rotation_after_eof():
            raw_lines.extend(self._read_lines())

        alerts: list[dict[str, Any]] = []
        for raw in raw_lines:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                logger.warning("Skipping malformed JSON line in %s: %s", self._log_path, exc)
                continue
            if isinstance(parsed, dict):
                alerts.append(parsed)
        return alerts

    def tail(self, stop_event: threading.Event) -> Iterator[dict[str, Any]]:
        try:
            while not stop_event.is_set():
                if alerts := self.poll_once():
                    for alert in alerts:
                        if stop_event.is_set():
                            break
                        yield alert
                else:
                    stop_event.wait(timeout=self._poll_interval_seconds)
        finally:
            self.close()
