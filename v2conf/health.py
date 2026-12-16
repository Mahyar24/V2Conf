#! /usr/bin/env python3.9

"""
In this module, we are going to check the health and performance of
all the outbounds and rank them based on their health and performance.

GitHub: https://github.com/Mahyar24/V2Conf
Mahyar@Mahyar24.com, Sun Nov 13 2022
"""

import argparse
import asyncio
import logging
import math
import statistics
import sys
import time
from typing import Any, Union

import aiohttp

from .configs import PROBE_INBOUND_PREFIX

# Upper bound on concurrently active probe loops.
MAX_ACTIVE_PROBES = 16


def calculate_ema(nums: list[Union[int, float]], n_th: int, smoothing: float) -> float:
    """
    Calculating Exponential Moving Average over the last `n_th` non-NaN
    observations. Weights are geometric (`smoothing ** i`, oldest first) and
    normalized before the weighted sum; they are computed iteratively so
    extreme smoothing values cannot overflow.
    """
    # Removing NaNs.
    selected_nums = [num for num in nums if not math.isnan(num)][-n_th:]
    # If no number exists (happens in early stages and only in latency)
    # return 0. It's a harmless cause when latency is NaN; we rank the outbound lower by using
    # No. of failures.
    if not selected_nums:
        return 0.0

    count = len(selected_nums)
    weights = [0.0] * count
    if smoothing >= 1:
        # Walk newest first, shrinking weights towards the past by 1/smoothing;
        # every weight stays <= 1, so no overflow is possible.
        weight = 1.0
        for index in range(count - 1, -1, -1):
            weights[index] = weight
            weight /= smoothing
    else:
        # For smoothing < 1 every direct weight is already <= 1.
        weight = 1.0
        for index in range(count):
            weights[index] = weight
            weight *= smoothing

    total_weight = sum(weights)
    # Normalize weights before multiplying so saturated observations cannot
    # overflow the weighted sum.
    return sum(
        (weight / total_weight) * num for weight, num in zip(weights, selected_nums)
    )


async def check_health(
    outbound_name: str,
    username: str,
    password: str,
    proxy: str,
    test_site: str,
    *,
    num_of_tries: int,
    timeout: int,
) -> dict[str, list[float]]:
    """
    Check the health of a proxy by pinging it and checking its latency.
    If an error, timeout, non-2xx status or truncated body happens, it will be
    recorded as a NaN, otherwise we will record the latency (monotonic,
    request plus fully-read body). The first result is biased towards
    previously chosen outbound, and it consists of establishing the session,
    so we will ignore it. Cancellation propagates.
    """
    result: list[float] = []

    async with aiohttp.ClientSession() as session:
        proxy_auth = aiohttp.BasicAuth(username, password)

        for attempt in range(num_of_tries + 1):
            start_time = time.monotonic()
            try:
                async with session.get(
                    test_site, proxy=proxy, proxy_auth=proxy_auth, timeout=timeout
                ) as resp:
                    # Only a full 2xx success counts; 206 is partial content
                    # (aiohttp's `.ok` also accepts 3xx).
                    if 200 <= resp.status < 300 and resp.status != 206:
                        # Fetch the data chunk by chunk
                        async for _ in resp.content.iter_chunked(2048):
                            pass
                        result.append(time.monotonic() - start_time)
                    else:
                        result.append(float("nan"))
            except (
                asyncio.exceptions.TimeoutError,
                aiohttp.client_exceptions.ClientError,
            ):
                result.append(float("nan"))

            if attempt < num_of_tries:
                # Keep the existing spacing between attempts; never after the last.
                await asyncio.sleep(5)

    return {outbound_name: result[1:]}


def calculate(results: list[float]) -> tuple[int, float]:
    """
    Calculate the health of an outbound.
    Returns a tuple of (number of errors, average latency).
    """
    number_of_nans = sum(map(math.isnan, results))
    if number_of_nans == len(results):
        return number_of_nans, float("nan")
    return number_of_nans, statistics.mean(filter(lambda x: not math.isnan(x), results))


def _penalty_score(
    failures: int, mean: float, num_of_tries: int, penalty: float
) -> float:
    """
    `(failures / N) * penalty + (successes / N) * valid_mean`: weights are
    normalized before multiplying, so extreme finite floats stay comparable;
    a small guard covers round-off overflow of the sum.
    """
    successes = num_of_tries - failures
    latency = 0.0 if math.isnan(mean) else mean
    score = (failures / num_of_tries) * penalty + (successes / num_of_tries) * latency
    if not math.isfinite(score):
        return math.copysign(sys.float_info.max, score)
    return score


def _sort_key(item: tuple[str, Any]) -> Any:
    value = item[1]
    if isinstance(value, tuple):
        failures, mean = value
        # All-fail rows carry a NaN mean; use infinity for comparison only.
        return (failures, math.inf if math.isnan(mean) else mean)
    if isinstance(value, float) and math.isnan(value):
        return math.inf
    return value


def process_results(
    results: dict[str, tuple[int, float]],
    historical_results: list[dict[str, tuple[int, float]]],
    args: argparse.Namespace,
    logger: logging.Logger,
) -> list[str]:
    """
    Processing fixed-schema results based on `--ema` and `--timeout-penalty`
    flags. Only current outbound keys are scored; history rows may contain
    added or removed tags without producing errors or stale winners.
    """
    if not results:
        raise ValueError("No health results to process; nothing to rank.")

    current_keys = list(results.keys())

    if args.timeout_penalty:
        penalty = float(args.timeout_penalty)
        processed_results: dict[str, Any] = {}
        for key in current_keys:
            scores = [
                _penalty_score(row[key][0], row[key][1], args.num_of_tries, penalty)
                for row in historical_results
                if key in row
            ]
            processed_results[key] = calculate_ema(
                scores,
                # N = 1, does nothing.
                n_th=1 if not args.ema else int(args.ema[0]),
                smoothing=1 if not args.ema else args.ema[1],
            )
    elif args.ema:
        window = int(args.ema[0])
        smoothing = args.ema[1]
        processed_results = {
            key: (
                calculate_ema(
                    [row[key][0] for row in historical_results if key in row],
                    n_th=window,
                    smoothing=smoothing,
                ),
                calculate_ema(
                    [row[key][1] for row in historical_results if key in row],
                    n_th=window,
                    smoothing=smoothing,
                ),
            )
            for key in current_keys
        }
    else:
        processed_results = {key: results[key] for key in current_keys}

    if args.ema:
        logger.info(
            f"Using EMA ({int(args.ema[0])}, {args.ema[1]:.2f}) for ranking outbounds."
            f" Results: {processed_results}"
        )
    # Stable sort keeps the existing discovery order for equal scores.
    return list(dict(sorted(processed_results.items(), key=_sort_key)).keys())


def _probe_credentials(http_inbound: dict) -> tuple[str, str]:
    """
    Read probe credentials from `settings.accounts`, still tolerating the
    legacy top-level `accounts` location used by older caller objects.
    """
    settings = http_inbound.get("settings")
    accounts = settings.get("accounts") if isinstance(settings, dict) else None
    if not accounts:
        accounts = http_inbound.get("accounts")
    if not accounts:
        raise ValueError(
            f"Probe inbound {http_inbound.get('tag')!r} has no accounts configured"
        )
    account = accounts[0]
    return account["user"], account["pass"]


async def rank_outbounds(
    historical_results: list[dict[str, tuple[int, float]]],
    args: argparse.Namespace,
    logger: logging.Logger,
    *,
    http_inbounds: list[dict],
) -> tuple[list[str], list[dict[str, tuple[int, float]]]]:
    """
    Rank the outbounds by their health Best to worst.
    If `--timeout-penalty` is disabled, we will sort the outbounds first by number of errors,
    then by average latency of succeeded attempts; otherwise, sorting will be based on overall
    calculated average latency and failures will be considered as attempts
    with `--timeout-penalty` latency.
    """
    if not http_inbounds:
        raise ValueError("No HTTP probe inbounds found; cannot rank outbounds.")

    probe_semaphore = asyncio.Semaphore(MAX_ACTIVE_PROBES)

    async def probe(http_inbound: dict) -> dict[str, list[float]]:
        async with probe_semaphore:
            username, password = _probe_credentials(http_inbound)
            return await check_health(
                http_inbound["tag"].removeprefix(PROBE_INBOUND_PREFIX),
                username,
                password,
                f"http://{http_inbound['listen']}:{http_inbound['port']}",
                args.website,
                num_of_tries=args.num_of_tries,
                timeout=args.timeout,
            )

    tasks = [asyncio.create_task(probe(inbound)) for inbound in http_inbounds]
    try:
        gathered = await asyncio.gather(*tasks)
    except BaseException:
        # Propagate cancellation/failures only after cancelling and draining
        # the remaining probe tasks.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise

    # Merge in input order (discovery order); duplicates are rejected instead
    # of silently reversed by ChainMap.
    results: dict[str, list[float]] = {}
    for outcome in gathered:
        for name, values in outcome.items():
            if name in results:
                raise ValueError(f"Duplicate probe results for outbound {name!r}")
            results[name] = values

    scored_results: dict[str, tuple[int, float]] = {
        k: calculate(v) for k, v in results.items()
    }
    logger.info(f"Results: {scored_results}")

    historical_results.append(scored_results)
    num_historical_results = 1 if not args.ema else int(args.ema[0])
    historical_results = historical_results[-num_historical_results:]

    return (
        process_results(scored_results, historical_results, args, logger),
        historical_results,
    )
