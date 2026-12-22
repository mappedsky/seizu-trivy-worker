"""Connects to Temporal and runs activities until told to stop.

Nothing here is about Trivy.
"""

import asyncio
import logging
import signal
from collections.abc import Callable, Sequence
from typing import Any

from temporalio.client import Client
from temporalio.service import RPCError
from temporalio.worker import Worker

logger = logging.getLogger(__name__)

CONNECT_INITIAL_DELAY_SECONDS = 1.0
CONNECT_MAX_DELAY_SECONDS = 10.0


def _install_shutdown_handlers(shutdown_event: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()

    def _request_shutdown(sig: signal.Signals) -> None:
        logger.info("Received %s; shutting down", sig.name)
        shutdown_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, _request_shutdown, sig)


async def _connect_once(address: str, namespace: str, shutdown_event: asyncio.Event) -> Client | None:
    """One attempt, given up for ``None`` when shutdown is requested."""
    connecting = asyncio.create_task(Client.connect(address, namespace=namespace))
    stopping = asyncio.create_task(shutdown_event.wait())
    try:
        await asyncio.wait({connecting, stopping}, return_when=asyncio.FIRST_COMPLETED)
        return connecting.result() if connecting.done() else None
    finally:
        connecting.cancel()
        stopping.cancel()
        await asyncio.gather(connecting, stopping, return_exceptions=True)


async def _connect(address: str, namespace: str, shutdown_event: asyncio.Event) -> Client | None:
    """Connect to Temporal, retrying with capped backoff until it answers.

    An unreachable server is waited for rather than fatal: this worker may start
    before the Temporal server, whatever started it. Returns ``None`` if shutdown is
    requested before a connection is made.
    """
    delay = CONNECT_INITIAL_DELAY_SECONDS
    while True:
        try:
            return await _connect_once(address, namespace, shutdown_event)
        except (RuntimeError, RPCError) as exc:
            logger.warning("Temporal at %s is not reachable yet; retrying in %.0fs: %s", address, delay, exc)
        try:
            await asyncio.wait_for(shutdown_event.wait(), timeout=delay)
            return None
        except TimeoutError:
            delay = min(delay * 2, CONNECT_MAX_DELAY_SECONDS)


async def serve(
    *,
    address: str,
    namespace: str,
    task_queue: str,
    activities: Sequence[Callable[..., Any]],
    max_concurrent_activities: int,
    started_message: str,
) -> None:
    """Run ``activities`` until SIGTERM or SIGINT. Activities still running are canceled."""
    shutdown_event = asyncio.Event()
    _install_shutdown_handlers(shutdown_event)
    client = await _connect(address, namespace, shutdown_event)
    if client is None:
        return
    worker = Worker(
        client,
        task_queue=task_queue,
        activities=activities,
        max_concurrent_activities=max_concurrent_activities,
    )
    async with worker:
        logger.info("%s address=%s namespace=%s task_queue=%s", started_message, address, namespace, task_queue)
        await shutdown_event.wait()
