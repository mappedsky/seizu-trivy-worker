import subprocess
import sys
import threading
import time

import pytest

from seizu_trivy_worker.blocking import BlockingCalls


async def test_a_result_and_an_error_are_passed_on():
    calls = BlockingCalls(1)
    assert await calls.run(5, divmod, 7, 2) == (3, 1)
    with pytest.raises(ZeroDivisionError):
        await calls.run(5, divmod, 7, 0)


async def test_calls_that_do_not_end_are_limited_until_they_do():
    calls = BlockingCalls(2)
    end = threading.Event()
    for _ in range(2):
        with pytest.raises(TimeoutError, match="no answer within"):
            await calls.run(0.05, end.wait)
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="have not ended"):
        await calls.run(5, end.wait)
    assert time.monotonic() - started < 1
    end.set()
    for thread in threading.enumerate():
        if thread.name == "blocking-call":
            thread.join(5)
    assert await calls.run(5, int) == 0


def test_a_call_that_does_not_end_does_not_keep_the_process():
    code = """
import asyncio, time
from seizu_trivy_worker.blocking import BlockingCalls
async def main():
    try:
        await BlockingCalls(1).run(0.1, time.sleep, 60)
    except TimeoutError:
        print("gave up")
asyncio.run(main())
"""
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=20, check=True
    )
    assert done.stdout == "gave up\n"
