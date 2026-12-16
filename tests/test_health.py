"""H1 regressions: measurement, EMA weights, ranking, concurrency, cancellation."""

import asyncio
import math

import pytest

from v2conf import health
from v2conf.health import (
    calculate,
    calculate_ema,
    check_health,
    process_results,
    rank_outbounds,
)

PREFIX = "inbound-http-test-"


# ---------------------------------------------------------------- calculate_ema


def test_ema_empty_and_all_nan_return_zero():
    assert calculate_ema([], 3, 2.0) == 0.0
    assert calculate_ema([float("nan")] * 4, 3, 2.0) == 0.0


def test_ema_weights_match_geometric_oldest_first():
    # weights s**i for i=0 (oldest) .. n-1 (newest), normalized
    nums = [1.0, 2.0, 4.0]
    smoothing = 2.0
    expected = (1 * 1.0 + 2 * 2.0 + 4 * 4.0) / (1 + 2 + 4)
    assert math.isclose(calculate_ema(nums, 3, smoothing), expected)


def test_ema_n_window_takes_last_n_non_nan():
    nums = [100.0, 1.0, 2.0, float("nan"), 3.0]
    result = calculate_ema(nums, 2, 1.0)
    assert math.isclose(result, 2.5)  # uniform average of last two non-NaN


def test_ema_no_overflow_for_large_smoothing():
    nums = [1.0] * 500
    result = calculate_ema(nums, 500, 10.0)
    assert math.isfinite(result)
    assert math.isclose(result, 1.0)


def test_ema_small_smoothing_path():
    nums = [1.0, 2.0]
    smoothing = 0.5
    expected = (1 * 1.0 + 2 * 0.5) / (1 + 0.5)
    assert math.isclose(calculate_ema(nums, 2, smoothing), expected)


# ---------------------------------------------------------------- calculate


def test_calculate_all_failures_returns_nan_mean():
    failures, mean = calculate([float("nan"), float("nan")])
    assert failures == 2
    assert math.isnan(mean)


def test_calculate_mixed_failures():
    failures, mean = calculate([float("nan"), 2.0, 4.0])
    assert failures == 1
    assert math.isclose(mean, 3.0)


# ---------------------------------------------------------------- check_health


async def test_check_health_warmup_discarded_and_delays_between_attempts(
    monkeypatch,
):
    sleeps: list[float] = []

    async def fake_sleep(delay):
        sleeps.append(delay)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class FakeContent:
        async def iter_chunked(self, size):
            yield b"x" * size

    class FakeResponse:
        status = 200
        ok = True
        content = FakeContent()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class FakeSession:
        def get(self, *args, **kwargs):
            return FakeResponse()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def close(self):
            return None

    monkeypatch.setattr(health.aiohttp, "ClientSession", lambda *a, **k: FakeSession())

    result = await check_health(
        "edge-one",
        "user",
        "pass",
        "http://127.0.0.1:1",
        "http://example.test",
        num_of_tries=2,
        timeout=5,
    )
    values = result["edge-one"]
    assert len(values) == 2  # warm-up attempt discarded
    # one sleep between each pair of attempts, none trailing after the last
    assert sleeps == [5, 5]


async def test_check_health_truncated_body_is_nan(monkeypatch):
    import aiohttp

    class FakeContent:
        async def iter_chunked(self, size):
            yield b"partial"
            raise aiohttp.ClientPayloadError("truncated")

    class FakeResponse:
        status = 200
        ok = True
        content = FakeContent()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class FakeSession:
        def get(self, *args, **kwargs):
            return FakeResponse()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    monkeypatch.setattr(health.aiohttp, "ClientSession", lambda *a, **k: FakeSession())

    async def no_sleep(delay):
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)

    result = await check_health(
        "edge-one",
        "u",
        "p",
        "http://127.0.0.1:1",
        "http://example.test",
        num_of_tries=1,
        timeout=5,
    )
    assert all(math.isnan(value) for value in result["edge-one"])


async def test_check_health_partial_content_206_is_nan(monkeypatch):
    class FakeContent:
        async def iter_chunked(self, size):
            yield b"x"

    class FakeResponse:
        status = 206
        ok = True  # 206 is "ok" by status class but not a complete download
        content = FakeContent()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class FakeSession:
        def get(self, *args, **kwargs):
            return FakeResponse()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    monkeypatch.setattr(health.aiohttp, "ClientSession", lambda *a, **k: FakeSession())

    async def no_sleep(delay):
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)

    result = await check_health(
        "edge-one",
        "u",
        "p",
        "http://127.0.0.1:1",
        "http://example.test",
        num_of_tries=1,
        timeout=5,
    )
    assert all(math.isnan(value) for value in result["edge-one"])


# ---------------------------------------------------------------- process_results


def _args(num_of_tries=2, ema=False, timeout_penalty=False):
    import argparse

    return argparse.Namespace(
        num_of_tries=num_of_tries,
        ema=ema,
        timeout_penalty=timeout_penalty,
        website="http://127.0.0.1:9",
        timeout=5,
    )


def _logger():
    import logging

    return logging.getLogger("v2conf-tests-health")


def test_process_results_ranks_all_failure_last_with_inf_comparison():
    results = {"dead": (2, float("nan")), "alive": (1, 5.0)}
    ranked = process_results(results, [results], _args(), _logger())
    assert ranked == ["alive", "dead"]


def test_process_results_handles_stale_history_without_keyerror():
    stale = {"removed-tag": (0, 1.0)}
    current = {"new-tag": (0, 2.0)}
    ranked = process_results(current, [stale, current], _args(), _logger())
    assert ranked == ["new-tag"]


def test_process_results_empty_input_is_clear_error():
    with pytest.raises(ValueError):
        process_results({}, [], _args(), _logger())


def test_process_results_penalty_formula_orders_by_score():
    # With penalty=10, tries=2: a=(1 failure, avg 4.0) -> (1*10 + 1*4)/2 = 7.0
    # b=(0 failures, avg 100.0) -> (0 + 2*100)/2 = 100.0
    # c=(2 failures, avg nan)   -> (2*10 + 0)/2 = 10.0
    results = {"a": (1, 4.0), "b": (0, 100.0), "c": (2, float("nan"))}
    ranked = process_results(
        results, [results], _args(num_of_tries=2, timeout_penalty=10.0), _logger()
    )
    assert ranked == ["a", "c", "b"]


def test_process_results_penalty_extreme_values_do_not_blow_up():
    results = {"a": (2, 1e308)}
    ranked = process_results(
        results, [results], _args(num_of_tries=2, timeout_penalty=1e308), _logger()
    )
    assert ranked == ["a"]


def test_process_results_ema_tie_order_is_discovery_order():
    results = {"b": (0, 1.0), "a": (0, 1.0)}
    ranked = process_results(results, [results], _args(ema=(2, 2.0)), _logger())
    assert ranked == ["b", "a"]


# ---------------------------------------------------------------- rank_outbounds


def _http_inbound(tag: str, port: int = 20000) -> dict:
    return {
        "tag": PREFIX + tag,
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "http",
        "settings": {"accounts": [{"user": "u", "pass": "p"}]},
    }


def _legacy_http_inbound(tag: str) -> dict:
    return {
        "tag": PREFIX + tag,
        "listen": "127.0.0.1",
        "port": 20001,
        "protocol": "http",
        "accounts": [{"user": "legacy-u", "pass": "legacy-p"}],
    }


async def test_rank_outbounds_uses_removeprefix_for_hyphenated_tags(monkeypatch):
    calls: list[str] = []

    async def fake_check(name, *args, **kwargs):
        calls.append(name)
        return {name: [1.0]}

    monkeypatch.setattr(health, "check_health", fake_check)
    ranked, _historical = await rank_outbounds(
        [], _args(), _logger(), http_inbounds=[_http_inbound("my-edge")]
    )
    assert calls == ["my-edge"]
    assert ranked == ["my-edge"]


async def test_rank_outbounds_reads_legacy_top_level_accounts(monkeypatch):
    seen: dict = {}

    async def fake_check(name, username, password, *args, **kwargs):
        seen["user"] = username
        seen["pass"] = password
        return {name: [1.0]}

    monkeypatch.setattr(health, "check_health", fake_check)
    await rank_outbounds(
        [], _args(), _logger(), http_inbounds=[_legacy_http_inbound("x")]
    )
    assert seen == {"user": "legacy-u", "pass": "legacy-p"}


async def test_rank_outbounds_empty_inbounds_is_clear_error():
    with pytest.raises(ValueError):
        await rank_outbounds([], _args(), _logger(), http_inbounds=[])


async def test_rank_outbounds_bounds_concurrent_probes(monkeypatch):
    active = 0
    peak = 0

    async def fake_check(name, *args, **kwargs):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        try:
            await asyncio.sleep(0.01)
        finally:
            active -= 1
        return {name: [1.0]}

    monkeypatch.setattr(health, "check_health", fake_check)
    inbounds = [
        _http_inbound(f"tag-{index}", port=20100 + index) for index in range(20)
    ]
    await rank_outbounds([], _args(), _logger(), http_inbounds=inbounds)
    assert peak <= 16
    assert peak > 1


async def test_rank_outbounds_cancellation_cancels_and_drains(monkeypatch):
    started = asyncio.Event()

    async def slow_check(name, *args, **kwargs):
        started.set()
        await asyncio.sleep(1000)
        return {name: [1.0]}

    monkeypatch.setattr(health, "check_health", slow_check)
    task = asyncio.create_task(
        rank_outbounds(
            [],
            _args(),
            _logger(),
            http_inbounds=[_http_inbound("a"), _http_inbound("b")],
        )
    )
    await asyncio.wait_for(started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # no leftover probe tasks
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    assert not pending


async def test_rank_outbounds_appends_history_and_returns_shape(monkeypatch):
    async def fake_check(name, *args, **kwargs):
        return {name: [1.0]}

    monkeypatch.setattr(health, "check_health", fake_check)
    historical: list = []
    ranked, historical = await rank_outbounds(
        historical, _args(), _logger(), http_inbounds=[_http_inbound("a")]
    )
    assert isinstance(ranked, list)
    assert historical == [{"a": (0, 1.0)}]


async def test_check_health_3xx_is_nan(monkeypatch):
    """`.ok` also accepts 3xx in aiohttp; only full 2xx counts as success."""

    class FakeContent:
        async def iter_chunked(self, size):
            yield b"x"

    class FakeResponse:
        status = 302
        ok = True  # aiohttp's ok property accepts 3xx
        content = FakeContent()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class FakeSession:
        def get(self, *args, **kwargs):
            return FakeResponse()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    monkeypatch.setattr(health.aiohttp, "ClientSession", lambda *a, **k: FakeSession())

    async def no_sleep(delay):
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)

    result = await check_health(
        "edge-one",
        "u",
        "p",
        "http://127.0.0.1:1",
        "http://example.test",
        num_of_tries=1,
        timeout=5,
    )
    assert all(math.isnan(value) for value in result["edge-one"])


def test_saturated_penalty_not_halved():
    """Normalized weights first: a full failure at max penalty scores max,
    not max/2 (clamping before division was mathematically wrong)."""
    import sys

    results = {"a": (2, float("nan")), "b": (1, 1e308)}
    ranked = process_results(
        results,
        [results],
        _args(num_of_tries=2, timeout_penalty=sys.float_info.max),
        _logger(),
    )
    # a: (2/2)*max + 0 = max; b: (1/2)*1e308 + (1/2)*1e308 = 1e308 -> b first.
    assert ranked == ["b", "a"]


def test_saturated_ema_does_not_overflow():
    """Weights normalized before multiplying: two max observations with
    smoothing 1 stay finite instead of overflowing the sum."""
    import sys

    result = calculate_ema([sys.float_info.max, sys.float_info.max], 2, 1.0)
    assert math.isfinite(result)
    assert math.isclose(result, sys.float_info.max, rel_tol=1e-9)


def test_process_results_tie_order_without_ema():
    """Stable sort keeps discovery order for equal scores."""
    results = {"b": (0, 1.0), "a": (0, 1.0)}
    ranked = process_results(results, [results], _args(), _logger())
    assert ranked == ["b", "a"]


async def test_rank_outbounds_rejects_duplicate_probe_results(monkeypatch):
    """Merge in input order and reject duplicates instead of ChainMap,
    which reverses discovery order."""

    async def fake_check(name, *args, **kwargs):
        return {name: [1.0]}

    monkeypatch.setattr(health, "check_health", fake_check)
    duplicate = _http_inbound("dup", port=20500)
    other = _http_inbound("dup", port=20501)
    with pytest.raises(ValueError):
        await rank_outbounds([], _args(), _logger(), http_inbounds=[duplicate, other])
