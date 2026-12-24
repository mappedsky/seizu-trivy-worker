"""Waits a limited time for blocking calls that cannot be stopped.

Nothing here is about Trivy.
"""

import asyncio
import threading
from collections.abc import Callable
from concurrent.futures import Future


class BlockingCalls:
    """Runs blocking calls apart from everything else, a few at once.

    A call that outlasts its limit goes on by itself, and counts as outstanding until it
    ends. Each has a daemon thread of its own: in asyncio's shared executor it would hold
    up other work, and the end of the process.
    """

    def __init__(self, max_outstanding: int) -> None:
        self._free = threading.BoundedSemaphore(max_outstanding)

    async def run[**P, T](self, seconds: float | None, call: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
        """The result of ``call``. Raises ``TimeoutError`` after ``seconds``, or at once if too many are outstanding.

        Without ``seconds`` it waits until the call ends.
        """
        if not self._free.acquire(blocking=False):
            raise TimeoutError("earlier calls have not ended")
        future: Future[T] = Future()
        # So that giving up on it does not cancel it, and the thread can still finish.
        future.set_running_or_notify_cancel()

        def target() -> None:
            try:
                result = call(*args, **kwargs)
            except BaseException as exc:  # noqa: BLE001 (raised where it is awaited)
                self._free.release()
                future.set_exception(exc)
            else:
                self._free.release()
                future.set_result(result)

        try:
            threading.Thread(target=target, name="blocking-call", daemon=True).start()
        except RuntimeError:
            self._free.release()
            raise
        try:
            async with asyncio.timeout(seconds):
                return await asyncio.wrap_future(future)
        except TimeoutError as exc:
            # The call's own TimeoutError has a message of its own.
            raise exc if str(exc) else TimeoutError(f"no answer within {seconds:.0f}s") from None
