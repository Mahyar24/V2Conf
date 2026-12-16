#! /usr/bin/env python3.9

"""
This package helps you to create the configuration file for V2Ray automatically
and find the best outbounds and change the routing rules periodically based on
outbounds performances.
Dependencies:
    - requests
    - aiohttp
    - [jdatetime] (optional) (if you want to configure the Jalali date-time for logging)

Check out this Gist for detecting abnormal user traffic:
https://gist.github.com/Mahyar24/d712a30a35576e5b8584c562e15e550c

Compatible with Python 3.9+
GitHub: https://github.com/Mahyar24/V2Conf
Mahyar@Mahyar24.com, Sun Nov 13 2022
"""

import argparse
import asyncio
import logging
import math
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import time
from datetime import datetime, timezone
from pathlib import Path
from time import struct_time
from typing import Optional
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from .configs import (
    PROBE_INBOUND_PREFIX,
    ConfigSnapshot,
    ConfSnapshot,
    build_conf_from_snapshot,
    definitions_fingerprint,
    read_config_snapshot,
    restore_conf,
    serialize_conf_strict,
    snapshot_conf,
    write_conf_bytes,
)
from .configs import make_conf as make_conf  # preserved import: predates M2
from .core import (
    ConfigRejected,
    CoreError,
    CoreInfo,
    CoreTimeout,
    RestartFailed,
    candidate_diagnosis_command,
    detect_core,
    isolate_rejected_outbounds,
    restart_service,
    validate_config_file,
)
from .health import rank_outbounds

__version__ = "0.2.0"
__author__ = "Mahyar Mahdavi"
__email__ = "Mahyar@Mahyar24.com"
__license__ = "GPLv3"
__url__ = "https://GitHub.com/Mahyar24/V2Conf"
__pypi__ = "https://PyPI.org/project/V2Conf"


def check_requirements() -> None:
    """
    Require root privileges; fail concisely instead of asserting.
    """
    if os.getuid() != 0:
        raise SystemExit("You must have super user permissions to run this program.")


def tehran_time(*_, **__) -> time.struct_time:
    """
    Struct_time for Jalali date-time.
    """

    try:
        import jdatetime  # type: ignore
    except ImportError as err:
        raise ImportError(
            "Please install `jdatetime` module to use Jalali date-time for logging"
        ) from err

    tehran_dt = jdatetime.datetime.now(tz=ZoneInfo("Asia/Tehran"))
    return struct_time(
        (
            tehran_dt.year,
            tehran_dt.month,
            tehran_dt.day,
            tehran_dt.hour,
            tehran_dt.minute,
            tehran_dt.second,
            tehran_dt.weekday(),
            tehran_dt.yday(),
            1,
        )
    )


class _JalaliFormatter(logging.Formatter):
    """
    Formatter converting each record's own epoch timestamp to Jalali
    (Tehran time), instead of mutating global logging state.
    """

    def formatTime(
        self, record: logging.LogRecord, datefmt: Optional[str] = None
    ) -> str:
        try:
            import jdatetime  # type: ignore
        except ImportError as err:
            raise ImportError(
                "Please install `jdatetime` module to use Jalali date-time for logging"
            ) from err

        tehran = datetime.fromtimestamp(record.created, tz=timezone.utc).astimezone(
            ZoneInfo("Asia/Tehran")
        )
        jalali_dt = jdatetime.datetime.fromgregorian(
            datetime=tehran.replace(tzinfo=None)
        )
        return jalali_dt.strftime(datefmt or self.datefmt or "%Y-%m-%d %H:%M:%S")


def make_logger(args: argparse.Namespace) -> logging.Logger:
    """
    Make the V2Conf logger: own handlers on an owned logger, no global
    logging changes, no duplicate handlers on repeated calls.
    """
    logger = logging.getLogger("v2conf")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    # Replace handlers on repeated calls instead of leaking duplicates.
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    if args.jalali:
        formatter: logging.Formatter = _JalaliFormatter(
            "%(asctime)s:%(levelname)s:%(message)s.", datefmt="%Y-%m-%d %H:%M:%S"
        )
    else:
        formatter = logging.Formatter(
            "%(asctime)s:%(levelname)s:%(message)s.", datefmt="%Y-%m-%d %H:%M:%S"
        )

    stdout_handler = logging.StreamHandler(sys.stdout)
    stdout_handler.setFormatter(formatter)
    logger.addHandler(stdout_handler)

    if not args.quiet:
        try:
            file_handler = logging.FileHandler(args.log_file)
        except OSError as err:
            raise SystemExit(
                f"Cannot open V2Conf log file {args.log_file!r}: {err}"
            ) from None
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def validate_url(text: str) -> bool:
    """
    Check if the text is a valid http(s) URL: hostname, IPv4 or IPv6 host,
    optional sane port, no whitespace. No external lookup is performed.
    """
    if not text or any(character.isspace() for character in text):
        return False
    try:
        parts = urlsplit(text)
        port = parts.port
        hostname = parts.hostname
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https"):
        return False
    if not hostname:
        return False
    return port is None or 0 < port <= 65535


def _parse_ema(text: str) -> tuple[float, float]:
    parts = [part.strip() for part in text.split(",")]
    if len(parts) != 2:
        raise argparse.ArgumentTypeError(
            "EMA needs exactly two comma-separated numbers, e.g. '10,2.5'."
        )
    try:
        window, smoothing = (float(part) for part in parts)
    except ValueError:
        raise argparse.ArgumentTypeError("EMA values must be numbers.") from None
    if not (math.isfinite(window) and math.isfinite(smoothing)):
        raise argparse.ArgumentTypeError("EMA values must be finite numbers.")
    return (window, smoothing)


def checking_args(parser: argparse.ArgumentParser) -> argparse.Namespace:
    """
    Check the passed arguments and return the parsed arguments.
    """
    args = parser.parse_args()
    if not validate_url(args.website):
        parser.error("The website you entered is not a valid URL.")
    if not args.path_conf_dir.is_dir():
        parser.error(
            f"The directory you entered {args.path_conf_dir!r} is not a valid directory."
        )
    if args.num_of_tries < 1:
        parser.error("--num-of-tries must be a positive integer.")
    if args.timeout < 1:
        parser.error("--timeout must be a positive number of seconds.")
    if args.sleep_time < 0:
        parser.error("--sleep-time must not be negative.")
    if not 1 <= args.stats_port <= 65535:
        parser.error("--stats-port must be between 1 and 65535.")
    if args.timeout_penalty is not False and args.timeout_penalty is not None:
        penalty = float(args.timeout_penalty)
        if not math.isfinite(penalty) or penalty < 0:
            parser.error(
                "--timeout-penalty must be a finite non-negative number (0 disables it)."
            )
    if args.ema:
        window, smoothing = args.ema
        if window <= 1 or window != int(window):
            parser.error("EMA first value must be an integer greater than 1.")
        if smoothing <= 0:
            parser.error("EMA second value must be a number greater than 0.")
    if not re.fullmatch(r"[A-Z]{2}", args.country_code or ""):
        parser.error("--country-code must be an ISO 3166-1 alpha-2 code (two letters).")

    # When args.starts_port is not default and the --stats flag is not enabled.
    if args.stats_port != 10_085 and not args.stats:
        parser.error("You must enable --stats flag in order to use --stats-port flag.")

    if (args.sys_only or args.users_only) and not args.stats:
        parser.error(
            "You must enable --stats flag in order to use --sys-only or --users-only flags."
        )

    if args.use_default_when_all_down and not args.default_outbound:
        parser.error(
            "You must set --default-outbound when using --use-default-when-all-down."
        )

    return args


def parsing_args() -> argparse.Namespace:
    """
    Parsing the passed arguments, read help (-h, --help) for further information.
    """
    parser = argparse.ArgumentParser(
        epilog=textwrap.dedent(
            """
            Written by: Mahyar Mahdavi <Mahyar@Mahyar24.com>.
            License: GNU GPLv3.
            Source Code: <https://github.com/mahyar24/V2Conf>.
            Reporting Bugs and PRs are welcomed. :)
            """
        )
    )
    group = parser.add_mutually_exclusive_group()
    group1 = parser.add_mutually_exclusive_group()

    parser.add_argument(
        "path_conf_dir",
        nargs="?",
        default=Path.cwd(),
        type=Path,
        help="Select configuration directory, default is $PWD.",
    )

    parser.add_argument(
        "-c",
        "--config-file",
        default=Path("/usr/local/etc/v2ray/config.json"),
        type=Path,
        help="Select configuration file, default is '/usr/local/etc/v2ray/config.json'.",
    )

    parser.add_argument(
        "-p",
        "--process-name",
        default="v2ray",
        type=str,
        help="Select the process name, default is 'v2ray'. If you are using 'xray'"
        " set it here and in the custom config file path in '-c' flag.",
    )

    parser.add_argument(
        "--core-binary",
        default=None,
        type=Path,
        help="Path to the real core binary, for renamed or custom service units."
        " Default: look up the process name (minus a '.service' suffix) in PATH.",
    )

    parser.add_argument(
        "--country-code",
        help="Exclude a country from the list of IPs to be routed; "
        "default is 'IR'. (ISO 3166-1 alpha-2)",
        type=lambda x: x.upper(),
        default="IR",
    )

    parser.add_argument(
        "--no-geoip",
        help="Instead of using V2Ray GeoIP database, "
        "downloading IPs from 'ripe.net' (more recent IPs but may slow V2Ray)",
        action="store_true",
    )

    parser.add_argument(
        "-t",
        "--timeout",
        help="Set the timeout for checking the health of proxies, default is 15 seconds.",
        type=int,
        default=15,
    )

    parser.add_argument(
        "-w",
        "--website",
        help="Set the website to be used for checking the health of proxies, "
        "default is 'https://facebook.com'.",
        default="https://facebook.com",
    )

    parser.add_argument(
        "-n",
        "--num-of-tries",
        help="Set the number of tries for checking the health of proxies, default is 10.",
        type=int,
        default=10,
    )

    parser.add_argument(
        "--timeout-penalty",
        help="Converting timeouts to latency by this factor (in seconds), DISABLED by default.",
        type=float,
        default=False,
    )

    parser.add_argument(
        "--freedom-tag",
        help="Explicitly set the tag for the freedom (direct) outbound.",
        type=str,
    )

    parser.add_argument(
        "--default-outbound",
        help="Default outbound to use for first configuration file.",
        type=str,
        default=None,
    )

    # mandate that default must have been set already:
    parser.add_argument(
        "--use-default-when-all-down",
        help="If all outbounds are down, use the default outbound"
        " instead of the first ranked outbound.",
        action="store_true",
    )

    parser.add_argument(
        "--backup-outbounds",
        help="Choosing a list of outbounds to be only used as"
        " backups in case of other outbounds failure.",
        type=lambda x: tuple(set(map(str, x.split(",")))),
        default=tuple(),
    )

    parser.add_argument(
        "--ema",
        help="Instead of choosing OutBound based on latest evaluation, "
        "rank based on exponential moving average of last Nth tests and smoothing variable."
        " (e.g. --ema 10,2.5) DISABLED by default.",
        type=_parse_ema,
        default=False,
    )

    parser.add_argument(
        "-s",
        "--sleep-time",
        help="Set the sleep time between each checkup, default is 1,800s. (in seconds)",
        type=int,
        default=1_800,
    )

    parser.add_argument(
        "-l",
        "--log-level",
        help="Set the V2Ray log level, default is 'warning'.",
        choices=["debug", "info", "warning", "error", "none"],
        default="warning",
    )

    group.add_argument(
        "-q",
        "--quiet",
        help="No log file (V2Conf). (printing to stdout anyway)",
        action="store_true",
    )

    group.add_argument(
        "--log-file",
        help="Path for V2Conf log file. default is '$PWD/V2Conf.log'",
        default=Path.cwd() / "V2Conf.log",
        type=Path,
    )

    parser.add_argument(
        "--jalali", help="Use Jalali datetime for V2Conf logging", action="store_true"
    )

    parser.add_argument(
        "--stats", help="Activating traffic statistics", action="store_true"
    )

    # If you want to change the default port,
    # remember to change it in `checking_args` function too.
    parser.add_argument(
        "--stats-port",
        help="Set the port for statistics API. Default is: 10085",
        type=int,
        default=10_085,
    )

    group1.add_argument(
        "--sys-only", help="Only system traffic statistics", action="store_true"
    )
    group1.add_argument(
        "--users-only", help="Only users traffic statistics", action="store_true"
    )

    parser.add_argument(
        "-v",
        "--version",
        help="Show version and exit.",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    return checking_args(parser)


def restart_v2ray(logger: logging.Logger, process_name: str = "v2ray") -> None:
    """
    Restart the core service via systemctl with a bounded timeout.
    Raises RestartFailed with a safe message when the restart fails; success
    is logged only after the command returns.
    """
    restart_service(logger, process_name)


def choose_outbound(
    ranked_outbounds: list[str],
    historical_results: list[dict[str, tuple[int, float]]],
    args: argparse.Namespace,
    logger: logging.Logger,
) -> str:
    """
    Choose the outbound to activate.
    When every latest evaluation fully failed, `--use-default-when-all-down`
    selects the explicit default; otherwise the first ranked outbound is used.
    Otherwise the best ranked latest-live primary wins, falling back to the
    best ranked latest-live backup. A fully failed route never wins while a
    live option exists in the eligible pool, even if it ranks higher.
    """
    latest_results = historical_results[-1]
    num_of_tries = args.num_of_tries

    all_down = all(row[0] >= num_of_tries for row in latest_results.values())
    if all_down:
        if args.use_default_when_all_down:
            logger.warning(
                f"All outbounds are down, using the default outbound: "
                f"{args.default_outbound!r}"
            )
            return args.default_outbound
        logger.warning(
            f"All outbounds are down, using the first ranked outbound: "
            f"{ranked_outbounds[0]!r}"
        )
        return ranked_outbounds[0]

    backups = set(args.backup_outbounds)
    live_ranked = [
        tag
        for tag in ranked_outbounds
        if tag in latest_results and latest_results[tag][0] < num_of_tries
    ]
    primaries = [tag for tag in live_ranked if tag not in backups]
    if primaries:
        return primaries[0]
    logger.warning(
        "All non-backup outbounds are down, using the best backup outbound: "
        f"{live_ranked[0]!r}"
    )
    return live_ranked[0]


def main() -> None:
    """
    Main function.
    """
    try:
        _run()
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except KeyError as err:
        # Missing per-file tag: friendly, non-sensitive message.
        raise SystemExit(f"v2conf: {err.args[0] if err.args else err}") from None
    except (OSError, ValueError, subprocess.SubprocessError, CoreError) as err:
        # Expected runtime failures only (core errors carry safe classified
        # messages); genuine programmer errors stay visible. Raw core
        # diagnostics are never surfaced here.
        raise SystemExit(f"v2conf: {err}") from None


def _preflight_candidate(
    core: CoreInfo, data: bytes, known_outbound_tags: set[str]
) -> Optional[ConfigRejected]:
    """
    Validate the exact serialized candidate bytes with the real core in a
    private temporary subdirectory (a .json file the service cannot glob from
    a confdir). Returns None when accepted, otherwise the safe ConfigRejected
    with a placeholder diagnosis command (the temp file is deleted).
    """
    with tempfile.TemporaryDirectory(prefix="v2conf-preflight-") as work_dir:
        candidate = Path(work_dir) / "candidate.json"
        candidate.write_bytes(data)
        try:
            validate_config_file(
                core, candidate, known_outbound_tags=known_outbound_tags
            )
            return None
        except ConfigRejected as err:
            # The preflight temp file is deleted; surface an explicit
            # placeholder command for a separately generated candidate
            # instead of a dead path or the active config.
            return ConfigRejected(err.detail, candidate_diagnosis_command(core))


def _prepare_candidate(
    args: argparse.Namespace,
    core: CoreInfo,
    logger: logging.Logger,
    snapshot: ConfigSnapshot,
    outbound_tag: Optional[str],
    *,
    cold_start: bool,
) -> tuple[dict, bytes, str, ConfigSnapshot]:
    """
    Build the candidate, serialize it once (strict JSON) and preflight those
    exact bytes with the real core before any replacement. On rejection,
    quarantine is attempted only with unambiguous anchored tag evidence; the
    accepted snapshot (after any quarantine) and its exact serialized bytes
    are returned together so activation installs the validated bytes
    unchanged.

    `cold_start` marks a startup with no explicit tag: after quarantine
    removed the chosen outbound, the builder reselects a fresh random primary
    via build_conf_from_snapshot(..., None). For a requested switch (tag
    originally not None) whose target became invalid, the refused candidate
    is left unapplied (ConfigRejected) and the active config stays.
    """
    conf, outbound_tag = build_conf_from_snapshot(args, logger, snapshot, outbound_tag)
    while True:
        data = serialize_conf_strict(conf)
        known_outbound_tags = set(snapshot.outbounds) | set(snapshot.portal_tags)
        rejection = _preflight_candidate(core, data, known_outbound_tags)
        if rejection is None:
            return conf, data, outbound_tag, snapshot
        isolated = isolate_rejected_outbounds(
            core, args, logger, snapshot, rejection.detail
        )
        if isolated is None:
            raise rejection
        snapshot, removed = isolated
        if outbound_tag in removed:
            if not cold_start:
                # Requested switch target became invalid: keep active and do
                # not replace with an unrelated route.
                raise rejection
            conf, outbound_tag = build_conf_from_snapshot(args, logger, snapshot, None)
        else:
            conf, outbound_tag = build_conf_from_snapshot(
                args, logger, snapshot, outbound_tag
            )


def _rollback_after_restart_failure(
    args: argparse.Namespace,
    logger: logging.Logger,
    snapshot: ConfSnapshot,
    err: RestartFailed,
) -> None:
    """
    Roll back after a restart failure: restore the previous bytes and mode
    exactly, or remove the newly installed file when none existed. Attempts
    the old service restart once when a previous config existed. Raises
    SystemExit surfacing both failures when the old-service restart also
    fails; returns when recovered (or when cleanup was complete).
    """
    try:
        restore_conf(snapshot)
    except OSError as restore_err:
        raise SystemExit(
            f"v2conf: restart failed ({err}); rollback also failed ({restore_err})"
        ) from None
    if not snapshot.existed:
        logger.warning(
            "Restart failed; the newly installed configuration was removed "
            "(no previous file existed)"
        )
        return
    try:
        restart_service(logger, args.process_name)
    except RestartFailed as retry_err:
        raise SystemExit(
            f"v2conf: restart failed ({err}); previous configuration restored, "
            f"but the service restart failed again ({retry_err})"
        ) from None
    logger.warning(
        "Restart failed; previous configuration restored and service restarted"
    )


def _restore_after_interruption(
    args: argparse.Namespace, logger: logging.Logger, snapshot: ConfSnapshot
) -> None:
    """
    Ctrl-C during restart: the systemd job may already have been submitted.
    Restore the old bytes, then make the same bounded old-service restart
    attempt as other failures (only when a previous config existed). Rollback
    failures are reported, never hidden; the caller still exits 130.
    """
    try:
        restore_conf(snapshot)
    except OSError as err:
        logger.error(f"Rollback after interruption failed: {err}")
        return
    if not snapshot.existed:
        logger.warning(
            "Interruption; the newly installed configuration was removed "
            "(no previous file existed)"
        )
        return
    try:
        restart_service(logger, args.process_name)
    except RestartFailed as err:
        logger.warning(
            f"Interruption; previous configuration restored, but the service "
            f"restart failed again ({err})"
        )
        return
    logger.warning(
        "Interruption; previous configuration restored and service restarted"
    )


def _activate(args: argparse.Namespace, logger: logging.Logger, data: bytes) -> None:
    """
    Snapshot the resolved active target once (bytes + metadata), write the
    pre-validated bytes over exactly that target reusing the snapshot's
    metadata (no second resolution of a potentially changed symlink), then
    restart. A failed validation/write never reaches here (validation happens
    before this). Restart failure rolls back exactly and attempts the old
    service restart once; unrecoverable outcomes surface both failures as
    SystemExit. Ctrl-C during restart restores the old bytes and makes the
    same bounded old-service restart attempt.
    """
    snapshot = snapshot_conf(args.config_file)
    write_conf_bytes(snapshot, data)
    try:
        restart_service(logger, args.process_name)
    except RestartFailed as err:
        _rollback_after_restart_failure(args, logger, snapshot, err)
        raise
    except KeyboardInterrupt:
        _restore_after_interruption(args, logger, snapshot)
        raise


def _run() -> None:
    # Help/version are handled by argparse before the runtime permission check.
    args = parsing_args()
    check_requirements()
    logger = make_logger(args)

    if args.timeout_penalty:
        logger.info(f"Using '{args.timeout_penalty:.2f}' as timeout penalty")

    # Discover the core binary separately from the service unit and detect
    # its identity before touching any configuration file.
    core = detect_core(args.process_name, args.core_binary)
    logger.info(f"Using {core.name} {core.version} ({core.binary})")

    # At the first run, we will make a naive configuration file. An explicit
    # default outbound is honored (even as a backup); otherwise a random
    # non-backup candidate is chosen. The actual startup route is tracked so
    # the first checkup does not restart on the same selection.
    if args.default_outbound:
        logger.info(f"Using the default outbound: {args.default_outbound!r}")
    snapshot = read_config_snapshot(args.path_conf_dir)
    conf, data, chosen_outbound, accepted_snapshot = _prepare_candidate(
        args,
        core,
        logger,
        snapshot,
        args.default_outbound,
        cold_start=args.default_outbound is None,
    )
    _activate(args, logger, data)
    active_conf = conf
    previous_outbound = chosen_outbound
    # Definition identity comes from the actually accepted snapshot (after
    # any quarantine).
    fingerprint = definitions_fingerprint(accepted_snapshot)
    logger.info("Naive configuration file is written")
    # Stats announcement only after activation succeeds.
    if args.stats:
        logger.info(f"Traffic statistics is available at '127.0.0.1:{args.stats_port}'")

    time.sleep(30)

    # Saving records in case of an ema flag
    historical_results: list[dict[str, tuple[int, float]]] = []

    while True:
        # Ranking outbound performances. Probe metadata matches the actual
        # active config after activation.
        ranked_outbounds, historical_results = asyncio.run(
            rank_outbounds(
                historical_results,
                args,
                logger,
                http_inbounds=[
                    inbound
                    for inbound in active_conf["inbounds"]
                    if str(inbound.get("tag", "")).startswith(PROBE_INBOUND_PREFIX)
                ],
            )
        )

        # Change and restart only when the new outbound differs from the
        # actual active route.
        chosen_outbound = choose_outbound(
            ranked_outbounds, historical_results, args, logger
        )
        if chosen_outbound != previous_outbound:
            try:
                # Preserve the re-read of user config when selection changes
                # (legacy behavior).
                new_snapshot = read_config_snapshot(args.path_conf_dir)
                new_conf, new_data, new_tag, accepted = _prepare_candidate(
                    args,
                    core,
                    logger,
                    new_snapshot,
                    chosen_outbound,
                    cold_start=False,
                )
                _activate(args, logger, new_data)
                # Activation succeeded: update history and definition
                # identity from the accepted snapshot only; a rejected
                # candidate cannot mutate them.
                new_fingerprint = definitions_fingerprint(accepted)
                if new_fingerprint != fingerprint:
                    # Definitions changed for existing tags: stale history
                    # must not decide the next selection.
                    historical_results = []
                    fingerprint = new_fingerprint
                    logger.info(
                        "Outbound definitions changed; resetting evaluation history"
                    )
                active_conf = new_conf
                previous_outbound = new_tag
                logger.info("New configuration file is written")
            except RestartFailed:
                # Restart failed but recovery completed (unrecoverable cases
                # surface SystemExit from the rollback): keep the previous
                # active config/choice and retry at the next evaluation.
                logger.info(
                    f"Keeping previous configuration and route ({previous_outbound!r})"
                )
            except (ConfigRejected, CoreTimeout, ValueError, KeyError, OSError) as err:
                # Expected runtime re-read/validation/fs failures: the old
                # route remains valid, so keep the in-memory active state and
                # retry at the next evaluation (no restart happened).
                logger.error(f"Keeping previous route {previous_outbound!r}: {err}")
        else:
            logger.info(f"Keeping same configurations ({previous_outbound})")

        # Sleeping until the next checkup.
        logger.info(f"Sleeping for {args.sleep_time:,} seconds")
        time.sleep(args.sleep_time)


if __name__ == "__main__":
    main()
