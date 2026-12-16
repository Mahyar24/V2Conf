"""L1 regressions: argument validation, URL parsing, logger hygiene."""

import argparse
import logging
import sys
from pathlib import Path

import pytest

from v2conf.__main__ import (
    check_requirements,
    make_logger,
    parsing_args,
    validate_url,
)

# ---------------------------------------------------------------- validate_url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "http://example.com/path?q=1",
        "http://localhost:8080",
        "https://192.0.2.1:443/x",
        "http://[2001:db8::1]:8080/path",
        "http://[::1]",
        "HTTPS://EXAMPLE.COM",
    ],
)
def test_validate_url_accepts(url):
    assert validate_url(url) is True


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "example.com",
        "http://",
        "http:///path",
        "http://example.com:99999",
        "http://exa mple.com",
        "https://exam\nple.com",
        "http://[::1",
        "",
    ],
)
def test_validate_url_rejects(url):
    assert validate_url(url) is False


# ---------------------------------------------------------------- checking_args


def _run_cli(monkeypatch, tmp_path, *extra):
    monkeypatch.setattr(sys, "argv", ["v2conf", str(tmp_path), *extra])
    return parsing_args()


def test_cli_accepts_valid_arguments(monkeypatch, tmp_path):
    args = _run_cli(monkeypatch, tmp_path)
    assert args.country_code == "IR"


def test_cli_core_binary_flag(monkeypatch, tmp_path):
    args = _run_cli(monkeypatch, tmp_path, "--core-binary", "/usr/bin/xray")
    assert args.core_binary == Path("/usr/bin/xray")
    # Default: discovery via the process name (minus '.service') in PATH.
    default_args = _run_cli(monkeypatch, tmp_path)
    assert default_args.core_binary is None


def test_cli_rejects_bad_ema(monkeypatch, tmp_path):
    with pytest.raises(SystemExit) as err:
        _run_cli(monkeypatch, tmp_path, "--ema", "1,2")
    assert err.value.code == 2


def test_cli_rejects_non_integral_ema_window(monkeypatch, tmp_path):
    with pytest.raises(SystemExit) as err:
        _run_cli(monkeypatch, tmp_path, "--ema", "2.5,2")
    assert err.value.code == 2


def test_cli_rejects_single_value_ema(monkeypatch, tmp_path):
    with pytest.raises(SystemExit) as err:
        _run_cli(monkeypatch, tmp_path, "--ema", "10")
    assert err.value.code == 2


def test_cli_rejects_nonpositive_tries_and_timeout(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "-n", "0")
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "-t", "0")


def test_cli_rejects_negative_sleep(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "-s", "-5")


def test_cli_allows_zero_sleep(monkeypatch, tmp_path):
    args = _run_cli(monkeypatch, tmp_path, "-s", "0")
    assert args.sleep_time == 0


def test_cli_rejects_invalid_stats_port(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "--stats-port", "0")
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "--stats-port", "70000")


def test_cli_rejects_negative_penalty(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "--timeout-penalty", "-1")


def test_cli_accepts_zero_penalty_as_off(monkeypatch, tmp_path):
    args = _run_cli(monkeypatch, tmp_path, "--timeout-penalty", "0")
    assert args.timeout_penalty == 0 or args.timeout_penalty == 0.0


def test_cli_rejects_bad_country_code(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "--country-code", "IRA")
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "--country-code", "1A")


def test_cli_rejects_invalid_url(monkeypatch, tmp_path):
    with pytest.raises(SystemExit) as err:
        _run_cli(monkeypatch, tmp_path, "-w", "not-a-url")
    assert err.value.code == 2


def test_cli_option_relationships_kept(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "--sys-only")
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, tmp_path, "--use-default-when-all-down")


# ---------------------------------------------------------------- runtime checks


def test_check_requirements_raises_systemexit_not_assertion(monkeypatch):
    monkeypatch.setattr("os.getuid", lambda: 1000)
    with pytest.raises(SystemExit):
        check_requirements()


def test_version_is_parsed_before_permission_check(monkeypatch, tmp_path):
    monkeypatch.setattr("os.getuid", lambda: 1000)
    monkeypatch.setattr(sys, "argv", ["v2conf", "--version"])
    with pytest.raises(SystemExit) as err:
        from v2conf.__main__ import main

        main()
    assert err.value.code == 0


# ---------------------------------------------------------------- make_logger


def test_make_logger_does_not_touch_global_logging_state(tmp_path):
    converter_before = logging.Formatter.converter
    raise_before = logging.raiseExceptions
    args = argparse.Namespace(jalali=False, quiet=True, log_file=tmp_path / "x.log")
    make_logger(args)
    assert logging.Formatter.converter is converter_before
    assert logging.raiseExceptions is raise_before


def test_make_logger_repeat_calls_do_not_duplicate_handlers(tmp_path):
    args = argparse.Namespace(jalali=False, quiet=False, log_file=tmp_path / "x.log")
    first = make_logger(args)
    count = len(first.handlers)
    second = make_logger(args)
    assert second is first
    assert len(second.handlers) == count


def test_make_logger_stdout_handler_targets_stdout(tmp_path):
    args = argparse.Namespace(jalali=False, quiet=True, log_file=tmp_path / "x.log")
    logger = make_logger(args)
    streams = [getattr(h, "stream", None) for h in logger.handlers]
    assert sys.stdout in streams


def test_make_logger_reports_file_errors(tmp_path):
    args = argparse.Namespace(
        jalali=False, quiet=False, log_file=tmp_path / "missing-dir" / "x.log"
    )
    with pytest.raises(SystemExit) as err:
        make_logger(args)
    assert "x.log" in str(err.value)


def test_make_logger_jalali_formats_per_record(tmp_path):
    from datetime import datetime, timezone
    from zoneinfo import ZoneInfo

    import jdatetime

    args = argparse.Namespace(jalali=True, quiet=True, log_file=tmp_path / "x.log")
    logger = make_logger(args)
    record = logging.LogRecord(
        name="t",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="hello",
        args=(),
        exc_info=None,
    )
    record.created = 1_700_000_000.0  # fixed epoch
    text = logger.handlers[0].format(record)
    tehran = datetime.fromtimestamp(record.created, tz=timezone.utc).astimezone(
        ZoneInfo("Asia/Tehran")
    )
    jalali = jdatetime.datetime.fromgregorian(datetime=tehran.replace(tzinfo=None))
    assert str(jalali.year) in text


def test_main_handles_expected_failures_concisely(monkeypatch):
    from v2conf.__main__ import main

    def fail():
        raise ValueError("bad config 'x.json'")

    monkeypatch.setattr("v2conf.__main__._run", fail)
    with pytest.raises(SystemExit) as err:
        main()
    assert err.value.code != 0
    assert "bad config" in str(err.value)


def test_main_propagates_programmer_errors(monkeypatch):
    """Genuine programmer errors must stay visible, not be swallowed."""
    from v2conf.__main__ import main

    def bug():
        raise AttributeError("typo in code")

    monkeypatch.setattr("v2conf.__main__._run", bug)
    with pytest.raises(AttributeError):
        main()
