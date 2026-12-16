"""M2 regressions: core discovery, version probing, validation and restart.

All subprocesses are mocked; no real core, service or network is used here.
"""

import argparse
import logging
import shlex
import subprocess
from pathlib import Path

import pytest

from v2conf.core import (
    CANDIDATE_PLACEHOLDER,
    RESTART_TIMEOUT,
    VALIDATION_TIMEOUT,
    VERSION_PROBE_TIMEOUT,
    ConfigRejected,
    CoreInfo,
    CoreNotFound,
    CoreTimeout,
    CoreVersionError,
    RejectionDetail,
    RestartFailed,
    candidate_diagnosis_command,
    classify_rejection,
    detect_core,
    find_core_binary,
    isolate_rejected_outbounds,
    probe_core,
    restart_service,
    validate_config_file,
    validation_command,
)

XRAY_INFO = CoreInfo(
    binary=Path("/bin/true"),
    name="Xray",
    major=26,
    version="26.11.9",
    flavor="xray",
)
V4_INFO = CoreInfo(
    binary=Path("/bin/true"),
    name="V2Ray",
    major=4,
    version="4.45.2",
    flavor="v2ray-v4",
)
V5_INFO = CoreInfo(
    binary=Path("/bin/true"),
    name="V2Ray",
    major=5,
    version="5.53.0",
    flavor="v2ray-v5",
)


def _completed(rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(
        args=[], returncode=rc, stdout=stdout, stderr=stderr
    )


# ---------------------------------------------------------------- find_core_binary


def test_find_core_binary_strips_service_suffix(monkeypatch):
    calls = []

    def fake_which(name):
        calls.append(name)
        return "/usr/bin/xray"

    monkeypatch.setattr("v2conf.core.shutil.which", fake_which)
    binary = find_core_binary("xray.service")
    assert calls == ["xray"]
    assert binary == Path("/usr/bin/xray")


def test_find_core_binary_missing_reports_instruction(monkeypatch):
    monkeypatch.setattr("v2conf.core.shutil.which", lambda name: None)
    with pytest.raises(CoreNotFound) as err:
        find_core_binary("v2ray")
    assert "--core-binary" in str(err.value)


def test_find_core_binary_explicit_path_wins(tmp_path):
    binary = tmp_path / "custom-core"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    assert find_core_binary("xray", binary) == binary


def test_find_core_binary_explicit_missing_rejected(tmp_path):
    with pytest.raises(CoreNotFound):
        find_core_binary("xray", tmp_path / "nope")


# ---------------------------------------------------------------- probe_core


def test_probe_core_probes_version_flag_first(monkeypatch):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        return _completed(stdout="Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6")

    monkeypatch.setattr("v2conf.core.subprocess.run", fake_run)
    info = probe_core(Path("/bin/xray"))
    assert commands == [["/bin/xray", "-version"]]
    assert info.name == "Xray"
    assert info.major == 26
    assert info.version == "26.11.9"
    assert info.flavor == "xray"


def test_probe_core_v4_uses_version_flag_never_subcommand(monkeypatch):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        return _completed(
            stdout="V2Ray 4.45.2 (V2Fly, a community-driven edition of V2Ray.)"
        )

    monkeypatch.setattr("v2conf.core.subprocess.run", fake_run)
    info = probe_core(Path("/bin/v2ray"))
    # `version` is never tried first on v4 (it attempts normal startup).
    assert commands == [["/bin/v2ray", "-version"]]
    assert info.flavor == "v2ray-v4"
    assert info.major == 4


def test_probe_core_v5_falls_back_to_version_subcommand(monkeypatch):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        if command[-1] == "-version":
            return _completed(rc=2, stderr="flag provided but not defined: -version")
        return _completed(
            stdout="V2Ray 5.53.0 (V2Fly, a community-driven edition of V2Ray.)"
        )

    monkeypatch.setattr("v2conf.core.subprocess.run", fake_run)
    info = probe_core(Path("/bin/v2ray"))
    assert commands == [["/bin/v2ray", "-version"], ["/bin/v2ray", "version"]]
    assert info.flavor == "v2ray-v5"
    assert info.major == 5


def test_probe_core_unknown_output_is_reported(monkeypatch):
    monkeypatch.setattr(
        "v2conf.core.subprocess.run",
        lambda command, **kwargs: _completed(stdout="some wrapper output"),
    )
    with pytest.raises(CoreVersionError) as err:
        probe_core(Path("/bin/unknown"))
    assert "--core-binary" in str(err.value)


def test_probe_core_both_probes_fail(monkeypatch):
    monkeypatch.setattr(
        "v2conf.core.subprocess.run",
        lambda command, **kwargs: _completed(rc=1, stderr="boom"),
    )
    with pytest.raises(CoreVersionError):
        probe_core(Path("/bin/unknown"))


def test_probe_timeout_and_oserror_are_expected_failures(monkeypatch):
    def raise_timeout(command, **kwargs):
        raise subprocess.TimeoutExpired(cmd=command, timeout=1)

    monkeypatch.setattr("v2conf.core.subprocess.run", raise_timeout)
    with pytest.raises(CoreTimeout):
        probe_core(Path("/bin/xray"))

    def raise_oserror(command, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("v2conf.core.subprocess.run", raise_oserror)
    with pytest.raises(CoreNotFound):
        probe_core(Path("/bin/xray"))


def test_probe_keeps_caller_environment_and_closes_stdin(monkeypatch):
    kwargs_seen = {}

    def fake_run(command, **kwargs):
        kwargs_seen.update(kwargs)
        return _completed(stdout="Xray 26.11.9")

    monkeypatch.setattr("v2conf.core.subprocess.run", fake_run)
    probe_core(Path("/bin/xray"))
    assert kwargs_seen["stdin"] == subprocess.DEVNULL
    assert kwargs_seen["timeout"] == VERSION_PROBE_TIMEOUT


def test_detect_core_uses_explicit_binary(monkeypatch, tmp_path):
    custom = tmp_path / "custom-xray"
    custom.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(
        "v2conf.core.subprocess.run",
        lambda command, **kwargs: _completed(stdout="Xray 26.11.9"),
    )
    info = detect_core("anything", custom)
    assert info.binary == custom


# ---------------------------------------------------------------- validation commands


def test_validation_command_shapes():
    assert validation_command(XRAY_INFO, Path("/tmp/c.json")) == [
        "/bin/true",
        "run",
        "-test",
        "-config",
        "/tmp/c.json",
    ]
    assert validation_command(V4_INFO, Path("/tmp/c.json")) == [
        "/bin/true",
        "-test",
        "-config",
        "/tmp/c.json",
    ]
    assert validation_command(V5_INFO, Path("/tmp/c.json")) == [
        "/bin/true",
        "test",
        "-config",
        "/tmp/c.json",
    ]


def test_validation_command_adds_format_flag_for_non_json(tmp_path):
    staged = tmp_path / "candidate.txt"
    command = validation_command(V5_INFO, staged)
    assert command[-2:] == ["-format", "json"]
    # Xray gets the same flag; 26.11.9 rejects non-.json extensions itself.
    assert validation_command(XRAY_INFO, staged)[-2:] == ["-format", "json"]


# ---------------------------------------------------------------- validate_config_file


def test_validate_config_file_accepts_and_bounds(monkeypatch):
    kwargs_seen = {}

    def fake_run(command, **kwargs):
        kwargs_seen.update(kwargs)
        kwargs_seen["command"] = command
        return _completed()

    monkeypatch.setattr("v2conf.core.subprocess.run", fake_run)
    validate_config_file(XRAY_INFO, Path("/tmp/c.json"))
    assert kwargs_seen["command"] == [
        "/bin/true",
        "run",
        "-test",
        "-config",
        "/tmp/c.json",
    ]
    assert kwargs_seen["stdin"] == subprocess.DEVNULL
    assert kwargs_seen["timeout"] == VALIDATION_TIMEOUT


def test_validate_config_file_rejection_is_classified_and_safe(monkeypatch):
    diagnostic = (
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        ' > common/errors: The feature "legacy reverse" has '
        'been removed and migrated to "VLESS Reverse Proxy". key=SECRETVALUE123'
    )
    monkeypatch.setattr(
        "v2conf.core.subprocess.run",
        lambda command, **kwargs: _completed(rc=23, stderr=diagnostic),
    )
    with pytest.raises(ConfigRejected) as err:
        validate_config_file(XRAY_INFO, Path("/tmp/c.json"))
    message = str(err.value)
    assert err.value.detail.removed_feature == "legacy reverse"
    assert err.value.detail.exit_code == 23
    assert "run -test" in message  # manual diagnosis command example
    # Raw diagnostics (which may contain keys) are never surfaced.
    assert "SECRETVALUE123" not in message


def test_validate_config_file_decodes_byte_output(monkeypatch):
    """Real subprocess output is bytes; classification must decode it."""
    diagnostic = (
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > infra/conf: failed to build outbound config with tag my broken tag"
        ' > common/errors: The feature "allowInsecure" has been removed'
    ).encode("utf-8")
    monkeypatch.setattr(
        "v2conf.core.subprocess.run",
        lambda command, **kwargs: _completed(rc=23, stderr=diagnostic),
    )
    with pytest.raises(ConfigRejected) as err:
        validate_config_file(
            XRAY_INFO, Path("/tmp/c.json"), known_outbound_tags={"my broken tag"}
        )
    assert err.value.detail.outbound_tag == "my broken tag"


def test_candidate_diagnosis_command_uses_explicit_placeholder():
    """The preflight temp file is deleted; the diagnosis command names an
    explicit placeholder, never a dead temp path."""
    command = candidate_diagnosis_command(XRAY_INFO)
    assert command == shlex.join(
        validation_command(XRAY_INFO, Path(CANDIDATE_PLACEHOLDER))
    )
    assert "tmp" not in command


def test_manual_command_is_shlex_joined_and_identifies_the_candidate(monkeypatch):
    """The diagnosis command is shlex.join'd and must be presented as the
    rejected candidate, not the active config (which may still hold the old
    version)."""
    monkeypatch.setattr(
        "v2conf.core.subprocess.run",
        lambda command, **kwargs: _completed(
            rc=1, stderr="Failed to start: main: failed to load config files: [x]"
        ),
    )
    candidate = Path("/tmp/my dir/candidate.json")  # a path needing quoting
    with pytest.raises(ConfigRejected) as err:
        validate_config_file(XRAY_INFO, candidate)
    message = str(err.value)
    assert shlex.join(validation_command(XRAY_INFO, candidate)) in message
    assert "candidate" in message


def test_validate_config_file_timeout(monkeypatch):
    def raise_timeout(command, **kwargs):
        raise subprocess.TimeoutExpired(cmd=command, timeout=VALIDATION_TIMEOUT)

    monkeypatch.setattr("v2conf.core.subprocess.run", raise_timeout)
    with pytest.raises(CoreTimeout):
        validate_config_file(XRAY_INFO, Path("/tmp/c.json"))


# ---------------------------------------------------------------- classify_rejection


def test_classify_rejection_anchored_fields():
    detail = classify_rejection(
        23,
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > infra/conf: failed to build outbound config with tag edge-one"
        ' > common/errors: The feature "allowInsecure" has been removed and migrated',
        known_outbound_tags={"edge-one"},
    )
    assert detail.outbound_tag == "edge-one"
    assert detail.removed_feature == "allowInsecure"

    detail = classify_rejection(
        1,
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > infra/conf: failed to build routing configuration"
        " > common/geodata: failed to check code US from geoip.dat > EOF",
    )
    assert detail.geoip_code == "US"

    detail = classify_rejection(
        2,
        "Failed to start: main: failed to load config files: [/tmp/bad.cfg]"
        " > core: Failed to get format of /tmp/bad.cfg",
    )
    assert detail.unsupported_extension is True

    detail = classify_rejection(
        23,
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > app/router: this rule has no effective fields",
    )
    assert detail.no_effective_fields is True

    detail = classify_rejection(1, "totally unknown error shape")
    assert detail.outbound_tag is None
    assert detail.removed_feature is None


def test_classify_preserves_full_tag_with_spaces_from_structured_line():
    """The real target line: the tag may contain spaces; the stage boundary
    (' > ') ends it."""
    detail = classify_rejection(
        23,
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > infra/conf: failed to build outbound config with tag my broken tag"
        " > infra/conf: failed to build stream settings for outbound detour",
        known_outbound_tags={"my broken tag"},
    )
    assert detail.outbound_tag == "my broken tag"


def test_classify_ignores_anchors_outside_structured_fatal_lines():
    """Anchors in arbitrary log lines or nested values are never parsed, even
    when the tag would otherwise match a known tag."""
    diagnostic = (
        "[Info] infra/conf/serial: Reading config: &{Name:/tmp/c.json Format:json}\n"
        "note: infra/conf: failed to build outbound config with tag fake-tag\n"
        'password=SECRETVALUE123 The feature "fakeFeature" has been removed\n'
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > common/errors: some unrelated failure"
    )
    detail = classify_rejection(1, diagnostic, known_outbound_tags={"fake-tag"})
    assert detail.outbound_tag is None
    assert detail.removed_feature is None
    assert detail.removed_feature_unrecognized is False


def test_classify_hides_tag_not_in_candidate_known_tags():
    """A parsed tag only reaches user-visible errors when it matches a
    candidate-known tag exactly."""
    detail = classify_rejection(
        23,
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > infra/conf: failed to build outbound config with tag secret-tag"
        " > common/errors: some failure",
        known_outbound_tags={"edge-one"},
    )
    assert detail.outbound_tag is None
    assert "secret-tag" not in detail.safe_message()


def test_classify_without_candidate_context_hides_tag():
    """Without candidate-known tags, no parsed tag is shown."""
    detail = classify_rejection(
        23,
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > infra/conf: failed to build outbound config with tag edge-one",
    )
    assert detail.outbound_tag is None


def test_classify_removed_feature_recognition_is_whitelist_only():
    """Recognized release errors are named; unrecognized captures are never
    echoed (they could carry secret-like text)."""
    # Recognized quoted forms.
    detail = classify_rejection(
        23,
        "Failed to start: a > b > common/errors:"
        ' The feature "proxySettings" has been removed and migrated',
    )
    assert detail.removed_feature == "proxySettings"

    # Recognized unquoted form (observed for Legacy XTLS on the target).
    detail = classify_rejection(
        23,
        "Failed to start: a > common/errors:"
        " The feature Legacy XTLS has been removed and migrated to xtls-rprx-vision",
    )
    assert detail.removed_feature == "Legacy XTLS"

    # Unrecognized: generic safe classification, capture not echoed.
    detail = classify_rejection(
        23,
        "Failed to start: a > common/errors:"
        ' The feature "secretFeatureName" has been removed and migrated',
    )
    assert detail.removed_feature is None
    assert detail.removed_feature_unrecognized is True
    message = detail.safe_message()
    assert "secretFeatureName" not in message
    assert "removed" in message


def test_classify_secret_like_text_is_never_surfaced():
    """Crafted diagnostics with secret-like text: only the safe classified
    fields reach the message."""
    detail = classify_rejection(
        23,
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > infra/conf: failed to build outbound config with tag edge-one"
        " > common/errors: privateKey=SECRETVALUE456 publicKey=SUPERSECRET789",
        known_outbound_tags={"edge-one"},
    )
    message = detail.safe_message()
    assert "SECRETVALUE456" not in message
    assert "SUPERSECRET789" not in message
    assert detail.outbound_tag == "edge-one"


def test_classify_transport_removals_use_fixed_safe_names():
    """Removed HTTP/QUIC transports stay diagnosable via fixed known names;
    parenthetical text (which could carry values) is never echoed."""
    detail = classify_rejection(
        23,
        "Failed to start: main: failed to load config files: [/tmp/c.json]"
        " > infra/conf: failed to build outbound config with tag o"
        " > common/errors: The feature HTTP transport (without header padding,"
        " token=SECRETVALUE321) has been removed and migrated to XHTTP",
        known_outbound_tags={"o"},
    )
    assert detail.removed_transport == "HTTP"
    assert detail.outbound_tag == "o"
    assert "SECRETVALUE321" not in detail.safe_message()

    detail = classify_rejection(
        23,
        "Failed to start: a > common/errors: The feature QUIC transport"
        " (without web service, etc.) has been removed and migrated to XHTTP",
    )
    assert detail.removed_transport == "QUIC"
    assert "removed QUIC transport" in detail.safe_message()


def test_rejection_detail_safe_message_has_no_raw_text():
    detail = RejectionDetail(exit_code=23, removed_feature="allowInsecure")
    message = detail.safe_message()
    assert "allowInsecure" in message
    assert "exit code 23" in message


# ---------------------------------------------------------------- restart_service


def test_restart_service_command_and_errors(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return _completed()

    logger = logging.getLogger("test-restart")
    monkeypatch.setattr("v2conf.core.subprocess.run", fake_run)
    restart_service(logger, "xray.service")
    command, kwargs = calls[0]
    assert command == ["systemctl", "restart", "--", "xray.service"]
    assert kwargs["check"] is True
    assert kwargs["timeout"] == RESTART_TIMEOUT
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert kwargs["capture_output"] is True

    def fail_run(command, **kwargs):
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr("v2conf.core.subprocess.run", fail_run)
    with pytest.raises(RestartFailed):
        restart_service(logger, "xray.service")

    def timeout_run(command, **kwargs):
        raise subprocess.TimeoutExpired(cmd=command, timeout=RESTART_TIMEOUT)

    monkeypatch.setattr("v2conf.core.subprocess.run", timeout_run)
    with pytest.raises(RestartFailed):
        restart_service(logger, "xray.service")


def test_restart_logs_only_after_command_returns(monkeypatch):
    events = []

    def fake_run(command, **kwargs):
        events.append("run")
        return _completed()

    class RecordingLogger:
        def warning(self, message):
            events.append("log")

    monkeypatch.setattr("v2conf.core.subprocess.run", fake_run)
    restart_service(RecordingLogger(), "xray")
    assert events == ["run", "log"]


# ---------------------------------------------------------------- isolation


def _snapshot_factory(tmp_path, outbounds, *, rules=None):
    from tests.conftest import write_json_file
    from v2conf.configs import read_config_snapshot

    base = tmp_path / "conf"
    (base / "rules").mkdir(parents=True, exist_ok=True)
    write_json_file(
        base / "inbounds",
        "a.json",
        {"tag": "client-a", "port": 1080, "protocol": "vless", "settings": {}},
    )
    for name, outbound in outbounds.items():
        write_json_file(base / "outbounds", f"{name}.json", outbound)
    if rules:
        for name, rule in rules.items():
            write_json_file(base / "rules", f"{name}.json", rule)
    return read_config_snapshot(base)


VLESS_OUT = {
    "protocol": "vless",
    "settings": {"vnext": [{"address": "192.168.1.10", "port": 443}]},
}


def _args(**overrides):
    namespace = argparse.Namespace(
        default_outbound=None,
        backup_outbounds=(),
        freedom_tag=None,
        stats=False,
    )
    for key, value in overrides.items():
        setattr(namespace, key, value)
    return namespace


def test_eligibility_excludes_required_and_first(tmp_path):
    from v2conf.configs import quarantine_eligible_tags

    snapshot = _snapshot_factory(
        tmp_path,
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "edge-one": {"tag": "edge-one", **VLESS_OUT},
            "edge-two": {"tag": "edge-two", **VLESS_OUT},
            "block": {"tag": "block", "protocol": "blackhole"},
        },
    )
    assert quarantine_eligible_tags(_args(), snapshot) == {"edge-one", "edge-two"}
    assert quarantine_eligible_tags(_args(default_outbound="edge-one"), snapshot) == {
        "edge-two"
    }
    assert quarantine_eligible_tags(
        _args(backup_outbounds=("edge-two",)), snapshot
    ) == {"edge-one"}


def test_eligibility_excludes_referenced_tags(tmp_path):
    from v2conf.configs import quarantine_eligible_tags

    snapshot = _snapshot_factory(
        tmp_path,
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "edge-one": {"tag": "edge-one", **VLESS_OUT},
            "edge-two": {"tag": "edge-two", **VLESS_OUT},
        },
        rules={
            "local": {
                "tag": "local",
                "type": "field",
                "domain": ["x.com"],
                "outboundTag": "edge-one",
            }
        },
    )
    assert "edge-one" not in quarantine_eligible_tags(_args(), snapshot)

    # Peer dependency: another outbound chains to the candidate (known chain
    # field and opaque extensions both count via exact-string scan).
    snapshot = _snapshot_factory(
        tmp_path / "peer",
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "edge-one": {"tag": "edge-one", **VLESS_OUT},
            "edge-two": {
                "tag": "edge-two",
                **VLESS_OUT,
                "streamSettings": {
                    "network": "raw",
                    "sockopt": {"dialerProxy": "edge-one"},
                },
            },
        },
    )
    assert "edge-one" not in quarantine_eligible_tags(_args(), snapshot)


def test_eligibility_never_removes_first_concrete_outbound(tmp_path):
    from v2conf.configs import ConfigSnapshot, quarantine_eligible_tags

    # Discovery order here is explicit: edge-first is the first concrete
    # outbound of the generated config, so it must never be removable.
    snapshot = ConfigSnapshot(
        path=tmp_path,
        inbounds={"client-a": {"tag": "client-a", "port": 1080, "protocol": "vless"}},
        outbounds={
            "edge-first": {"tag": "edge-first", **VLESS_OUT},
            "edge-good": {"tag": "edge-good", **VLESS_OUT},
            "direct": {"tag": "direct", "protocol": "freedom"},
        },
        reverses={},
        portal_tags=[],
        user_rules={},
    )
    assert quarantine_eligible_tags(_args(), snapshot) == {"edge-good"}


def test_isolation_uses_anchored_tag_evidence(monkeypatch, tmp_path):
    snapshot = _snapshot_factory(
        tmp_path,
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "broken-edge": {"tag": "broken-edge", **VLESS_OUT},
            "edge-good": {"tag": "edge-good", **VLESS_OUT},
        },
    )
    fragments = []

    def fake_fragment(core, outbound):
        fragments.append(outbound["tag"])
        return outbound["tag"] != "broken-edge"

    monkeypatch.setattr("v2conf.core.validate_outbound_fragment", fake_fragment)
    logger = logging.getLogger("test-isolate")
    detail = RejectionDetail(exit_code=23, outbound_tag="broken-edge")
    result = isolate_rejected_outbounds(XRAY_INFO, _args(), logger, snapshot, detail)
    assert result is not None
    new_snapshot, removed = result
    assert removed == ["broken-edge"]
    # Only the core-blamed tag is fragment-validated.
    assert fragments == ["broken-edge"]
    assert "broken-edge" not in new_snapshot.outbounds
    assert "edge-good" in new_snapshot.outbounds


def test_isolation_fails_closed_without_unambiguous_tag(monkeypatch, tmp_path):
    """No anchored tag: fail closed. Independently rejected candidates may
    reject standalone for a different runtime context, so they must not be
    scanned/quarantined."""
    snapshot = _snapshot_factory(
        tmp_path,
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "bad-one": {"tag": "bad-one", **VLESS_OUT},
            "bad-two": {"tag": "bad-two", **VLESS_OUT},
            "edge-good": {"tag": "edge-good", **VLESS_OUT},
        },
    )
    fragments = []

    def fake_fragment(core, outbound):
        fragments.append(outbound["tag"])
        return outbound["tag"] not in ("bad-one", "bad-two")

    monkeypatch.setattr("v2conf.core.validate_outbound_fragment", fake_fragment)
    logger = logging.getLogger("test-isolate")
    result = isolate_rejected_outbounds(
        XRAY_INFO, _args(), logger, snapshot, RejectionDetail(exit_code=1)
    )
    assert result is None
    assert fragments == []  # no standalone scanning without the anchor


def test_isolation_requires_tag_to_match_a_known_outbound(monkeypatch, tmp_path):
    """The extracted tag must match a known outbound exactly."""
    snapshot = _snapshot_factory(
        tmp_path,
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "edge-good": {"tag": "edge-good", **VLESS_OUT},
        },
    )
    monkeypatch.setattr(
        "v2conf.core.validate_outbound_fragment", lambda core, outbound: False
    )
    logger = logging.getLogger("test-isolate")
    result = isolate_rejected_outbounds(
        XRAY_INFO,
        _args(),
        logger,
        snapshot,
        RejectionDetail(exit_code=23, outbound_tag="unknown-tag"),
    )
    assert result is None


def test_isolation_declines_when_anchored_tag_is_accepted_standalone(
    monkeypatch, tmp_path
):
    """Anchored evidence alone is not enough: the same core must reject the
    standalone fragment (otherwise the failure is context-dependent)."""
    snapshot = _snapshot_factory(
        tmp_path,
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "edge-good": {"tag": "edge-good", **VLESS_OUT},
        },
    )
    monkeypatch.setattr(
        "v2conf.core.validate_outbound_fragment", lambda core, outbound: True
    )
    logger = logging.getLogger("test-isolate")
    result = isolate_rejected_outbounds(
        XRAY_INFO,
        _args(),
        logger,
        snapshot,
        RejectionDetail(exit_code=23, outbound_tag="edge-good"),
    )
    assert result is None  # context-dependent failure: active stays untouched


def test_isolation_declines_when_blamed_tag_is_required(monkeypatch, tmp_path):
    snapshot = _snapshot_factory(
        tmp_path,
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "edge-good": {"tag": "edge-good", **VLESS_OUT},
        },
        rules={
            "local": {
                "tag": "local",
                "type": "field",
                "domain": ["x.com"],
                "outboundTag": "edge-good",
            }
        },
    )
    logger = logging.getLogger("test-isolate")
    result = isolate_rejected_outbounds(
        XRAY_INFO,
        _args(),
        logger,
        snapshot,
        RejectionDetail(exit_code=23, outbound_tag="edge-good"),
    )
    assert result is None


def test_isolation_requires_remaining_primary(monkeypatch, tmp_path):
    snapshot = _snapshot_factory(
        tmp_path,
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "only-primary": {"tag": "only-primary", **VLESS_OUT},
        },
    )
    monkeypatch.setattr(
        "v2conf.core.validate_outbound_fragment", lambda core, outbound: False
    )
    logger = logging.getLogger("test-isolate")
    result = isolate_rejected_outbounds(
        XRAY_INFO,
        _args(),
        logger,
        snapshot,
        RejectionDetail(exit_code=23, outbound_tag="only-primary"),
    )
    assert result is None  # removing it would leave no primary


def test_isolation_not_attempted_on_timeout(monkeypatch, tmp_path):
    snapshot = _snapshot_factory(
        tmp_path,
        {
            "direct": {"tag": "direct", "protocol": "freedom"},
            "edge-good": {"tag": "edge-good", **VLESS_OUT},
        },
    )

    def raise_timeout(core, outbound):
        raise CoreTimeout("fragment validation timed out")

    monkeypatch.setattr("v2conf.core.validate_outbound_fragment", raise_timeout)
    logger = logging.getLogger("test-isolate")
    result = isolate_rejected_outbounds(
        XRAY_INFO,
        _args(),
        logger,
        snapshot,
        RejectionDetail(exit_code=23, outbound_tag="edge-good"),
    )
    assert result is None
