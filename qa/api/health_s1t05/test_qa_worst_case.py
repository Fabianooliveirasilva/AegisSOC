"""AC-PLAT-09 worst case with the 0.5 s result window (S1-T05-SEC-01 fix), on a real stack.

A fresh cached "ok" is the worst starting point for the 503 budget: the dependency dies right after
the result was stored, so the next real probe starts up to 0.5 s later and needs up to 1 s to fail.
Each run warms the window, waits `offset` seconds inside it, then hangs the dependency and polls
from BEFORE the docker command (stricter than "from the moment it returned"). Recovery is polled
from the moment `unpause` returned. Disposable stack only (same environment as test_qa_real_stack).
"""

import asyncio
import time

import httpx
import pytest
from aegissoc.main import create_app
from conftest import READY, client_for
from test_qa_real_stack import DOWN, UP, Stack, _docker


@pytest.fixture
def wstack():  # type: ignore[no-untyped-def]
    s = Stack()
    try:
        yield s
    finally:
        s.restore()


@pytest.fixture
async def wclient(wstack: Stack):  # type: ignore[no-untyped-def]
    app = create_app(wstack.settings())
    async with app.router.lifespan_context(app), client_for(app) as c:
        yield c


async def _poll(c: httpx.AsyncClient, status: int, t0: float, budget: float) -> float:
    while True:
        r = await c.get(READY)
        el = time.monotonic() - t0
        if r.status_code == status:
            return el
        assert el <= budget, (
            f"still {r.status_code} after {el:.2f}s (want {status} within {budget}s)"
        )
        await asyncio.sleep(0.02)


@pytest.mark.req("AC-PLAT-09")
@pytest.mark.req("TC-PLAT-07")
@pytest.mark.parametrize("offset", [0.0, 0.2, 0.4, 0.49])
@pytest.mark.parametrize("which", ["pg", "redis", "both"])
async def test_worst_case_503_and_200_with_the_reuse_window(
    wstack: Stack,
    wclient: httpx.AsyncClient,
    which: str,
    offset: float,
) -> None:
    cids = {
        "pg": [wstack.pg],
        "redis": [wstack.redis],
        "both": [wstack.pg, wstack.redis],
    }[which]
    assert (await wclient.get(READY)).status_code == 200
    await asyncio.sleep(offset)
    t0 = time.monotonic()
    for cid in cids:
        _docker("pause", cid)
    try:
        down = await _poll(wclient, 503, t0, DOWN)
        assert down <= DOWN, down
    finally:
        for cid in cids:
            _docker("unpause", cid)
    t1 = time.monotonic()
    up = await _poll(wclient, 200, t1, UP)
    assert up <= UP, up
    print(
        f"METRIC worst-case {which} offset={offset}: 503 after {down:.2f}s, 200 after {up:.2f}s"
    )


@pytest.mark.req("AC-PLAT-09")
@pytest.mark.req("TC-PLAT-07")
@pytest.mark.parametrize("offset", [0.0, 0.3, 0.49])
async def test_worst_case_real_redis_stop_with_the_reuse_window(
    wstack: Stack,
    wclient: httpx.AsyncClient,
    offset: float,
) -> None:
    assert (await wclient.get(READY)).status_code == 200
    await asyncio.sleep(offset)
    t0 = time.monotonic()
    _docker("stop", "--time", "1", wstack.redis)
    try:
        down = await _poll(
            wclient, 503, t0, DOWN + 1.0
        )  # docker stop itself takes up to 1 s
    finally:
        _docker("start", wstack.redis)
    t1 = time.monotonic()
    up = await _poll(wclient, 200, t1, UP)
    # 503 measured from before `docker stop`, which blocks up to 1 s on SIGTERM; take it from return
    print(
        f"METRIC worst-case redis real stop offset={offset}: 503 after {down:.2f}s (incl. docker stop), 200 after {up:.2f}s"
    )
    assert up <= UP
