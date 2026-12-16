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
    _make_conf_with_tag,
    make_conf,
    write_conf,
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
    Restart V2Ray service. (Systemctl)
    When `check=True` is passed to `run`, `CalledProcessError` is raised if the
    exit code was non-zero.
    """
    subprocess.run(["systemctl", "restart", process_name], check=True)
    logger.warning(f"V2Ray ({process_name}) is restarted")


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
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        # Expected runtime failures only; genuine programmer errors stay
        # visible. Never surface raw core/subprocess diagnostics that may
        # contain keys (M2 will provide suitable exception types).
        raise SystemExit(f"v2conf: {err}") from None


def _run() -> None:
    # Help/version are handled by argparse before the runtime permission check.
    args = parsing_args()
    check_requirements()
    logger = make_logger(args)

    if args.timeout_penalty:
        logger.info(f"Using '{args.timeout_penalty:.2f}' as timeout penalty")

    # At the first run, we will make a naive configuration file.
    # An explicit default outbound is honored (even as a backup); otherwise a
    # random non-backup candidate is chosen. The actual startup route is
    # tracked so the first checkup does not restart on the same selection.
    if args.default_outbound:
        logger.info(f"Using the default outbound: {args.default_outbound!r}")
    conf, chosen_outbound = _make_conf_with_tag(args, logger, args.default_outbound)
    write_conf(args.config_file, conf)
    logger.info("Naive configuration file is written")

    if args.stats:
        logger.info(f"Traffic statistics is available at '127.0.0.1:{args.stats_port}'")

    restart_v2ray(logger, args.process_name)

    time.sleep(30)

    previous_outbound: Optional[str] = chosen_outbound

    # Saving records in case of an ema flag
    historical_results: list[dict[str, tuple[int, float]]] = []

    while True:
        # Ranking outbound performances.
        ranked_outbounds, historical_results = asyncio.run(
            rank_outbounds(
                historical_results,
                args,
                logger,
                http_inbounds=[
                    inbound
                    for inbound in conf["inbounds"]
                    if str(inbound.get("tag", "")).startswith(PROBE_INBOUND_PREFIX)
                ],
            )
        )

        # Change and restart if new outbound is different, or we're cold starting.
        chosen_outbound = choose_outbound(
            ranked_outbounds, historical_results, args, logger
        )
        if chosen_outbound != previous_outbound:
            # Make the new configuration file and set all inbounds to the best inbound.
            conf = make_conf(args, logger, chosen_outbound)
            # Write the new configuration file.
            write_conf(args.config_file, conf)
            logger.info("New configuration file is written")
            # Restarting to apply the new configuration file.
            restart_v2ray(logger, args.process_name)
            previous_outbound = chosen_outbound
        else:
            logger.info(f"Keeping same configurations ({previous_outbound})")

        # Sleeping until the next checkup.
        logger.info(f"Sleeping for {args.sleep_time:,} seconds")
        time.sleep(args.sleep_time)


if __name__ == "__main__":
    main()
