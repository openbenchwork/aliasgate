"""Host process wrapper for pinned proxy binaries (loopback only)."""

from __future__ import annotations

import os
import signal
import subprocess
from pathlib import Path


class HostProcess:
    def __init__(
        self,
        cmd: list[str],
        *,
        cwd: Path,
        log_path: Path,
        env_extra: dict[str, str] | None = None,
    ) -> None:
        self.cmd = cmd
        self.cwd = cwd
        self.log_path = log_path
        self.env_extra = env_extra or {}
        self.process: subprocess.Popen[bytes] | None = None

    def start(self) -> "HostProcess":
        self.cwd.mkdir(parents=True, exist_ok=True)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env.update(self.env_extra)
        with self.log_path.open("wb") as log:
            self.process = subprocess.Popen(
                self.cmd,
                cwd=str(self.cwd),
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        return self

    def poll(self) -> int | None:
        return self.process.poll() if self.process is not None else None

    def logs(self, limit: int = 4000) -> str:
        if self.log_path.exists():
            return self.log_path.read_text(errors="replace")[-limit:]
        return ""

    def stop(self) -> None:
        if self.process is None:
            return
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
