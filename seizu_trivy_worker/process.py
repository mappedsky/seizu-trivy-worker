"""Runs one command to its end, for an activity.

Nothing here is about Trivy. The command is an argument list, never a shell string,
and gets only the environment it is given.
"""

import asyncio
import contextlib
import logging
import os
import pathlib
import signal
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

logger = logging.getLogger(__name__)

_TERMINATE_GRACE_SECONDS = 10.0
# For reading the last output of a command that was stopped.
_DRAIN_GRACE_SECONDS = 1.0
# The longest that stopping a command takes, after its time is up.
STOP_SECONDS = _TERMINATE_GRACE_SECONDS + _DRAIN_GRACE_SECONDS
_OUTPUT_TAIL_MAX_BYTES = 16 * 1024
# Pathologically long unterminated output lines are flushed at this size.
_LOG_LINE_MAX_BYTES = 8 * 1024


@dataclass(frozen=True)
class ProcessResult:
    exit_code: int
    timed_out: bool
    duration_seconds: float
    # The end of its output: stdout and stderr together, or stderr alone if stdout went to a file.
    output_tail: str


class _TailBuffer:
    """Keeps the last ``limit`` bytes written to it."""

    def __init__(self, limit: int = _OUTPUT_TAIL_MAX_BYTES) -> None:
        self._limit = limit
        self._data = bytearray()

    def write(self, chunk: bytes) -> None:
        self._data.extend(chunk)
        if len(self._data) > self._limit:
            del self._data[: len(self._data) - self._limit]

    def text(self) -> str:
        return self._data.decode("utf-8", errors="replace")


def _log_line(label: str, raw: bytes) -> None:
    text = raw.decode("utf-8", errors="replace").rstrip()
    if text:
        logger.info("%s %s", label, text)


async def _drain(stream: asyncio.StreamReader, tail: _TailBuffer, label: str) -> None:
    """Keep the end of the output, and copy all of it to the log line by line."""
    pending = b""
    while chunk := await stream.read(4096):
        tail.write(chunk)
        *lines, pending = (pending + chunk).split(b"\n")
        for line in lines:
            _log_line(label, line)
        if len(pending) > _LOG_LINE_MAX_BYTES:
            _log_line(label, pending)
            pending = b""
    _log_line(label, pending)


def _signal_group(process: asyncio.subprocess.Process, sig: signal.Signals) -> None:
    # The command leads its own process group, so its pid is the group's id.
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, sig)


async def _terminate(process: asyncio.subprocess.Process) -> None:
    """Stop the command and everything it started.

    Its children too: one that outlived it would keep the output pipe open.
    """
    _signal_group(process, signal.SIGTERM)
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(process.wait(), timeout=_TERMINATE_GRACE_SECONDS)
    _signal_group(process, signal.SIGKILL)
    await process.wait()


async def run(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: str,
    timeout_seconds: float,
    label: str,
    stdout: pathlib.Path | None = None,
) -> ProcessResult:
    """Run ``argv`` until it ends and closes its output.

    Stops it after ``timeout_seconds``, or when canceled. With ``stdout``, what it prints there
    goes to that file, whole and not logged.
    """
    started = time.monotonic()
    with stdout.open("wb") if stdout else contextlib.nullcontext() as file:
        process = await asyncio.create_subprocess_exec(
            *argv,
            env=dict(env),
            cwd=cwd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=file or asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE if file else asyncio.subprocess.STDOUT,
            start_new_session=True,
        )
    output = process.stderr if stdout else process.stdout
    if output is None:
        raise RuntimeError("the subprocess has no output pipe")
    tail = _TailBuffer()
    drain_task = asyncio.create_task(_drain(output, tail, label))
    timed_out = False
    try:
        try:
            # Its output too: a child can hold that open after the command has ended.
            async with asyncio.timeout(timeout_seconds):
                await process.wait()
                await asyncio.shield(drain_task)
        except TimeoutError:
            timed_out = True
            await _terminate(process)
            # Not to its end: a child that left the process group may still hold it.
            await asyncio.wait({drain_task}, timeout=_DRAIN_GRACE_SECONDS)
    except asyncio.CancelledError:
        logger.warning("%s canceled, stopping it", label)
        await _terminate(process)
        raise
    finally:
        drain_task.cancel()
    return ProcessResult(
        exit_code=process.returncode or 0,
        timed_out=timed_out,
        duration_seconds=time.monotonic() - started,
        output_tail=tail.text(),
    )
