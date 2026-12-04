"""Command runner used by the controller.

Every shell / docker / vtysh command the controller runs goes through a
``Runner``. Keeping it behind one small interface means:

* the live lab uses :class:`LocalRunner` (plain ``subprocess``);
* the unit tests use a fake runner and never touch Docker;
* every command can be traced, which is how the controller timestamps events.
"""
from __future__ import annotations

import shlex
import subprocess
import time
from dataclasses import dataclass, field


@dataclass
class CommandResult:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str
    started: float
    ended: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def out(self) -> str:
        return self.stdout.strip()


class LocalRunner:
    """Runs commands on the local host (Linux / WSL, where Docker lives)."""

    def __init__(self, echo: bool = False, default_timeout: float = 60.0) -> None:
        self.echo = echo
        self.default_timeout = default_timeout
        self.history: list[CommandResult] = []

    def run(self, args: list[str], timeout: float | None = None,
            check: bool = False, input_text: str | None = None) -> CommandResult:
        if self.echo:
            print("+", " ".join(shlex.quote(a) for a in args))
        started = time.time()
        try:
            proc = subprocess.run(
                args, capture_output=True, text=True,
                timeout=timeout or self.default_timeout, input=input_text,
            )
            res = CommandResult(args, proc.returncode, proc.stdout, proc.stderr, started, time.time())
        except subprocess.TimeoutExpired as exc:
            res = CommandResult(args, 124, exc.stdout or "", f"timeout after {exc.timeout}s",
                                started, time.time())
        except OSError as exc:
            res = CommandResult(args, 127, "", str(exc), started, time.time())
        self.history.append(res)
        if check and not res.ok:
            raise RuntimeError(f"command failed ({res.returncode}): {' '.join(args)}\n{res.stderr}")
        return res


class RecordingRunner(LocalRunner):
    """Local runner that also keeps a readable transcript (for exports)."""

    def __init__(self, **kw) -> None:
        super().__init__(**kw)
        self.transcript: list[str] = []

    def run(self, args, **kw):
        res = super().run(args, **kw)
        self.transcript.append(f"$ {' '.join(args)}\n{res.stdout}{res.stderr}")
        return res
