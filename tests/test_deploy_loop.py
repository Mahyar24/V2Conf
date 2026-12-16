"""M2 regressions: deployment transaction orchestration in the main loop.

Everything external (core probing, validation, restart, sleep, ranking) is
mocked; no real core, service or network is used here.
"""

import json
import logging
from pathlib import Path

import pytest

from v2conf.core import (
    CANDIDATE_PLACEHOLDER,
    ConfigRejected,
    CoreInfo,
    CoreNotFound,
    RejectionDetail,
    RestartFailed,
)


class _StopLoop(BaseException):
    """Uncaught sentinel: ends the simulated main loop."""


class _RecordingHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages: list[str] = []

    def emit(self, record):
        self.messages.append(record.getMessage())


def _fallback_route(conf: dict) -> str:
    """The selected fallback outboundTag (user-inbound rule) of a conf."""
    for rule in conf["routing"]["rules"]:
        if (
            rule.get("type") == "field"
            and isinstance(rule.get("inboundTag"), list)
            and "client-a" in rule["inboundTag"]
            and "outboundTag" in rule
            and set(rule) <= {"type", "inboundTag", "outboundTag"}
        ):
            return rule["outboundTag"]
    raise AssertionError("no fallback rule found")


@pytest.fixture(name="loop_harness")
def fixture_loop_harness(monkeypatch, conf_dir, args_factory, tmp_path):
    from v2conf import __main__ as m

    state = {
        "restarts": [],
        "sleeps": 0,
        "validate_calls": [],
        "rankings": [["edge-one"]],
        "records": [],
        "on_restart": None,  # optional callable(count) -> None (raise to fail)
    }

    args = args_factory(
        no_geoip=True,
        sleep_time=0,
        default_outbound="edge-one",
        num_of_tries=2,
    )

    def fake_parsing_args():
        return args

    def fake_check_requirements():
        return None

    def fake_make_logger(_args):
        logger = logging.getLogger("v2conf-loop-test")
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
        logger.setLevel(logging.INFO)
        handler = _RecordingHandler()
        state["records"] = handler.messages
        logger.addHandler(handler)
        logger.propagate = False
        return logger

    def fake_detect(process_name, core_binary=None):
        return CoreInfo(
            binary=Path("/bin/true"),
            name="Xray",
            major=26,
            version="26.11.9",
            flavor="xray",
        )

    def fake_validate(core, path, known_outbound_tags=None):
        state["validate_calls"].append(Path(path))

    def fake_restart(logger, unit):
        state["restarts"].append(unit)
        if state["on_restart"] is not None:
            state["on_restart"](len(state["restarts"]))
        # Mirrors restart_service: success is logged only after the command
        # returns.
        logger.warning(f"V2Ray ({unit}) is restarted")

    def fake_sleep(seconds):
        state["sleeps"] += 1
        if state["sleeps"] >= 2:
            raise _StopLoop()

    async def fake_rank(historical, a, logger, *, http_inbounds):
        ranked = state["rankings"].pop(0)
        historical = historical + [{tag: (0, 1.0) for tag in ranked}]
        return ranked, historical

    monkeypatch.setattr(m, "parsing_args", fake_parsing_args)
    monkeypatch.setattr(m, "check_requirements", fake_check_requirements)
    monkeypatch.setattr(m, "make_logger", fake_make_logger)
    monkeypatch.setattr(m, "detect_core", fake_detect)
    monkeypatch.setattr(m, "validate_config_file", fake_validate)
    monkeypatch.setattr(m, "restart_service", fake_restart)
    monkeypatch.setattr(m, "rank_outbounds", fake_rank)
    monkeypatch.setattr("time.sleep", fake_sleep)
    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    state["args"] = args
    state["main_module"] = m
    return state


def test_first_checkup_does_not_restart_on_same_selection(loop_harness):
    from v2conf.__main__ import _run

    with pytest.raises(_StopLoop):
        _run()
    # Only the initial activation restarts; the same choice never restarts.
    assert loop_harness["restarts"] == ["xray"]
    assert len(loop_harness["validate_calls"]) == 1
    conf = json.loads((loop_harness["args"].config_file).read_text(encoding="utf-8"))
    assert _fallback_route(conf) == "edge-one"


def test_selection_change_rebuilds_validates_then_restarts(loop_harness):
    from v2conf.__main__ import _run

    loop_harness["args"].default_outbound = "edge-two"
    loop_harness["rankings"] = [["edge-one"]]
    with pytest.raises(_StopLoop):
        _run()
    assert loop_harness["restarts"] == ["xray", "xray"]
    # Preflight validation happened before the replacement write.
    assert len(loop_harness["validate_calls"]) == 2
    conf = json.loads((loop_harness["args"].config_file).read_text(encoding="utf-8"))
    assert _fallback_route(conf) == "edge-one"
    assert any(
        "New configuration file is written" in m for m in loop_harness["records"]
    )


def test_preflight_failure_leaves_active_file_untouched(loop_harness, monkeypatch):
    from v2conf.__main__ import _run

    def reject(core, path, known_outbound_tags=None):
        # No unambiguous outbound tag: isolation fails closed, so the
        # candidate is refused and the active file stays untouched.
        raise ConfigRejected(RejectionDetail(exit_code=23), "manual command")

    monkeypatch.setattr(loop_harness["main_module"], "validate_config_file", reject)
    with pytest.raises(ConfigRejected):
        _run()
    assert not loop_harness["args"].config_file.exists()
    assert loop_harness["restarts"] == []


def test_preflight_rejection_surfaces_placeholder_command(loop_harness, monkeypatch):
    """The preflight temp file is deleted; the surfaced rejection names the
    explicit placeholder candidate, never the dead temp path nor the active
    config (which may still contain the previous version)."""
    from v2conf.__main__ import _run

    dead_paths = []

    def reject(core, path, known_outbound_tags=None):
        dead_paths.append(str(path))
        raise ConfigRejected(RejectionDetail(exit_code=23), str(path))

    monkeypatch.setattr(loop_harness["main_module"], "validate_config_file", reject)
    with pytest.raises(ConfigRejected) as err:
        _run()
    assert dead_paths and all("v2conf-preflight-" in p for p in dead_paths)
    message = str(err.value)
    assert CANDIDATE_PLACEHOLDER in message
    for dead in dead_paths:
        assert dead not in message
    assert str(loop_harness["args"].config_file) not in message


def test_quarantine_salvages_rejected_candidate(loop_harness, monkeypatch):
    from v2conf.__main__ import _run

    loop_harness["args"].default_outbound = "edge-two"
    loop_harness["rankings"] = [["edge-two"]]

    calls = {"full": 0}

    def reject_once(core, path, known_outbound_tags=None):
        calls["full"] += 1
        if calls["full"] == 1:
            raise ConfigRejected(
                RejectionDetail(exit_code=23, outbound_tag="edge-one"), "cmd"
            )

    monkeypatch.setattr(
        loop_harness["main_module"], "validate_config_file", reject_once
    )
    # Only the broken candidate is independently rejected standalone.
    monkeypatch.setattr(
        "v2conf.core.validate_outbound_fragment",
        lambda core, outbound: outbound["tag"] != "edge-one",
    )
    with pytest.raises(_StopLoop):
        _run()
    conf = json.loads((loop_harness["args"].config_file).read_text(encoding="utf-8"))
    outbound_tags = {outbound["tag"] for outbound in conf["outbounds"]}
    assert "edge-one" not in outbound_tags  # quarantined
    assert {"direct", "edge-two", "block"} <= outbound_tags
    assert calls["full"] == 2  # full candidate, then the rebuilt candidate
    assert loop_harness["restarts"] == ["xray"]  # one restart, after acceptance
    assert any("Quarantined outbounds" in m for m in loop_harness["records"])


def test_restart_failure_recovers_previous_configuration(loop_harness):
    from v2conf.__main__ import _run

    loop_harness["args"].default_outbound = "edge-two"
    loop_harness["rankings"] = [["edge-one"]]
    captured = {}

    def on_restart(count):
        if count == 1:
            captured["initial"] = loop_harness["args"].config_file.read_bytes()
        if count == 2:
            raise RestartFailed("systemctl restart failed (exit code 1)")

    loop_harness["on_restart"] = on_restart
    with pytest.raises(_StopLoop):
        _run()
    # Initial restart, failed change restart, then the old-service restart.
    assert len(loop_harness["restarts"]) == 3
    # Exact rollback: previous bytes are back in place.
    assert loop_harness["args"].config_file.read_bytes() == captured["initial"]
    assert any(
        "previous configuration restored and service restarted" in m
        for m in loop_harness["records"]
    )
    assert any("Keeping previous configuration" in m for m in loop_harness["records"])


def test_fatal_rollback_failure_surfaces_both_errors(loop_harness, monkeypatch):
    from v2conf.__main__ import _run

    loop_harness["args"].default_outbound = "edge-two"

    def on_restart(count):
        if count == 2:
            raise RestartFailed("systemctl restart failed (exit code 1)")

    loop_harness["on_restart"] = on_restart

    def fail_restore(snapshot):
        raise OSError("cannot write back")

    monkeypatch.setattr(loop_harness["main_module"], "restore_conf", fail_restore)
    with pytest.raises(SystemExit) as err:
        _run()
    message = str(err.value)
    assert "restart failed" in message
    assert "rollback also failed" in message


def test_initial_startup_failure_removes_new_file(loop_harness):
    from v2conf.__main__ import _run

    def on_restart(count):
        raise RestartFailed("systemctl restart failed (exit code 1)")

    loop_harness["on_restart"] = on_restart
    with pytest.raises(RestartFailed):
        _run()
    # No previous file existed: the newly installed file is removed.
    assert not loop_harness["args"].config_file.exists()
    assert any(
        "newly installed configuration was removed" in m
        for m in loop_harness["records"]
    )


def test_stats_announced_only_after_activation_succeeds(loop_harness):
    from v2conf.__main__ import _run

    loop_harness["args"].stats = True
    with pytest.raises(_StopLoop):
        _run()
    records = loop_harness["records"]
    restart_index = next(i for i, m in enumerate(records) if "is restarted" in m)
    stats_index = next(i for i, m in enumerate(records) if "Traffic statistics" in m)
    assert restart_index < stats_index


def test_stats_not_announced_when_activation_fails(loop_harness):
    from v2conf.__main__ import _run

    loop_harness["args"].stats = True

    def on_restart(count):
        raise RestartFailed("systemctl restart failed (exit code 1)")

    loop_harness["on_restart"] = on_restart
    with pytest.raises(RestartFailed):
        _run()
    assert not any("Traffic statistics" in m for m in loop_harness["records"])


def test_definition_change_resets_evaluation_history(loop_harness, conf_dir):
    from v2conf.__main__ import _run

    loop_harness["rankings"] = [["edge-two"]]

    async def rank_with_edit(historical, a, logger, *, http_inbounds):
        # Simulate a user edit landing between the initial build and the
        # first checkup's selection change.
        edge_two = conf_dir / "outbounds" / "edge-two.json"
        data = json.loads(edge_two.read_text(encoding="utf-8"))
        data["settings"]["servers"][0]["port"] = 8443
        edge_two.write_text(json.dumps(data), encoding="utf-8")
        ranked = ["edge-two"]
        historical = historical + [{tag: (0, 1.0) for tag in ranked}]
        return ranked, historical

    loop_harness["main_module"].rank_outbounds = rank_with_edit
    with pytest.raises(_StopLoop):
        _run()
    assert any("resetting evaluation history" in m for m in loop_harness["records"])


def test_inbound_definition_change_resets_evaluation_history(loop_harness, conf_dir):
    """User inbound definitions (including reverse declarations) are part of
    the conservative fingerprint comparison; generated probe ports/creds are
    not in the snapshot, so regenerating them cannot reset history."""
    from v2conf.__main__ import _run

    loop_harness["rankings"] = [["edge-two"]]

    async def rank_with_inbound_edit(historical, a, logger, *, http_inbounds):
        client = conf_dir / "inbounds" / "alpha.json"
        data = json.loads(client.read_text(encoding="utf-8"))
        data["port"] = 1085
        client.write_text(json.dumps(data), encoding="utf-8")
        ranked = ["edge-two"]
        historical = historical + [{tag: (0, 1.0) for tag in ranked}]
        return ranked, historical

    loop_harness["main_module"].rank_outbounds = rank_with_inbound_edit
    with pytest.raises(_StopLoop):
        _run()
    assert any("resetting evaluation history" in m for m in loop_harness["records"])


def test_activation_installs_preflighted_bytes_unchanged(loop_harness, monkeypatch):
    """The bytes preflighted in the private temp subdirectory are exactly the
    bytes installed; the preflight never lives where a service globs."""
    from v2conf.__main__ import _run

    captured = {}

    def capture(core, path, known_outbound_tags=None):
        candidate = Path(path)
        captured["path"] = candidate
        captured["bytes"] = candidate.read_bytes()

    monkeypatch.setattr(loop_harness["main_module"], "validate_config_file", capture)
    with pytest.raises(_StopLoop):
        _run()
    assert captured["bytes"] is not None
    installed = loop_harness["args"].config_file.read_bytes()
    assert installed == captured["bytes"]
    # The preflight file is a .json in a private subdirectory outside the
    # configuration directory tree.
    assert captured["path"].name == "candidate.json"
    assert not captured["path"].is_relative_to(loop_harness["args"].config_file.parent)


@pytest.mark.parametrize(
    "error",
    [
        OSError("config directory busy"),
        ValueError("required tag missing from the layout"),
        KeyError("client-a"),
    ],
    ids=["oserror", "valerror", "keyerror"],
)
def test_runtime_expected_failures_keep_active_state(loop_harness, monkeypatch, error):
    """Expected runtime re-read failures (including missing required tags)
    must not exit while the old route remains valid: keep the in-memory
    active state and retry at the next evaluation."""
    from v2conf.__main__ import _run

    loop_harness["rankings"] = [["edge-two"]]
    reads = {"count": 0}
    real_read = loop_harness["main_module"].read_config_snapshot

    def flaky_read(path):
        reads["count"] += 1
        if reads["count"] > 1:  # startup read succeeds; the change re-read fails
            raise error
        return real_read(path)

    monkeypatch.setattr(loop_harness["main_module"], "read_config_snapshot", flaky_read)
    with pytest.raises(_StopLoop):
        _run()
    assert loop_harness["restarts"] == ["xray"]  # initial only; change aborted
    assert any("Keeping previous route" in m for m in loop_harness["records"])
    # The originally activated config is still in place.
    conf = json.loads(loop_harness["args"].config_file.read_text(encoding="utf-8"))
    assert _fallback_route(conf) == "edge-one"


def test_rejected_candidate_does_not_reset_history_or_restart(
    loop_harness, monkeypatch, conf_dir
):
    """A rejected candidate cannot mutate history or the fingerprint: the
    reset/identity update happens only after a successful activation."""
    from v2conf.__main__ import _run

    loop_harness["args"].default_outbound = "edge-two"
    loop_harness["rankings"] = [["edge-one"]]
    # Edit an outbound definition so the fingerprint would change if the
    # candidate were accepted.
    edge_one = conf_dir / "outbounds" / "edge-one.json"
    data = json.loads(edge_one.read_text(encoding="utf-8"))
    data["settings"]["vnext"][0]["port"] = 8443
    edge_one.write_text(json.dumps(data), encoding="utf-8")

    calls = {"n": 0}

    def reject_after_startup(core, path, known_outbound_tags=None):
        calls["n"] += 1
        if calls["n"] > 1:  # startup accepted; the selection change refused
            raise ConfigRejected(RejectionDetail(exit_code=23), "manual command")

    monkeypatch.setattr(
        loop_harness["main_module"], "validate_config_file", reject_after_startup
    )
    with pytest.raises(_StopLoop):
        _run()
    assert not any("resetting evaluation history" in m for m in loop_harness["records"])
    assert loop_harness["restarts"] == ["xray"]  # no restart for the refusal
    assert any("Keeping previous route" in m for m in loop_harness["records"])


def test_ctrl_c_during_restart_restores_and_restarts_old_service(loop_harness):
    """Ctrl-C while restarting: the systemd job may have been submitted, so
    after restoring the old bytes the same bounded old-service restart is
    attempted; the interruption still exits 130."""
    from v2conf.__main__ import _run

    loop_harness["args"].default_outbound = "edge-two"
    captured = {}

    def on_restart(count):
        if count == 1:
            captured["initial"] = loop_harness["args"].config_file.read_bytes()
        if count == 2:
            raise KeyboardInterrupt()

    loop_harness["on_restart"] = on_restart
    with pytest.raises(KeyboardInterrupt):
        _run()
    # Initial restart, interrupted change restart, old-service restart.
    assert len(loop_harness["restarts"]) == 3
    assert loop_harness["args"].config_file.read_bytes() == captured["initial"]
    assert any(
        "previous configuration restored and service restarted" in m
        for m in loop_harness["records"]
    )


def test_ctrl_c_during_restart_reports_rollback_failure(loop_harness, monkeypatch):
    """Rollback failures after interruption are reported, never hidden."""
    from v2conf.__main__ import _run

    loop_harness["args"].default_outbound = "edge-two"

    def on_restart(count):
        if count == 2:
            raise KeyboardInterrupt()

    loop_harness["on_restart"] = on_restart

    def fail_restore(snapshot):
        raise OSError("cannot write back")

    monkeypatch.setattr(loop_harness["main_module"], "restore_conf", fail_restore)
    with pytest.raises(KeyboardInterrupt):
        _run()
    # No old-service restart after a failed rollback.
    assert len(loop_harness["restarts"]) == 2
    assert any(
        "Rollback after interruption failed" in m for m in loop_harness["records"]
    )


def test_main_exit_130_on_keyboard_interrupt(monkeypatch):
    from v2conf.__main__ import main

    def fail():
        raise KeyboardInterrupt()

    monkeypatch.setattr("v2conf.__main__._run", fail)
    with pytest.raises(SystemExit) as err:
        main()
    assert err.value.code == 130


def test_main_converts_core_errors_concisely(monkeypatch):
    from v2conf.__main__ import main

    def fail():
        raise CoreNotFound("core binary 'xray' was not found in PATH")

    monkeypatch.setattr("v2conf.__main__._run", fail)
    with pytest.raises(SystemExit) as err:
        main()
    assert err.value.code != 0
    assert "v2conf:" in str(err.value)
    assert "not found in PATH" in str(err.value)
