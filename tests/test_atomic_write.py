"""M2 regressions: atomic write_conf, snapshot and exact rollback."""

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from v2conf.configs import (
    restore_conf,
    serialize_conf_strict,
    snapshot_conf,
    write_conf,
    write_conf_bytes,
)


def _current_mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_write_conf_new_file_is_restrictive_and_strict_json(tmp_path):
    target = tmp_path / "config.json"
    conf = {"a": 1, "b": ["x"]}
    write_conf(target, conf)
    assert _current_mode(target) & 0o077 == 0  # restrictive for new files
    assert json.loads(target.read_text(encoding="utf-8")) == conf
    assert target.read_text(encoding="utf-8").startswith('{\n    "a": 1')
    # No leftover temp siblings.
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json"]


def test_write_conf_replaces_preserving_mode(tmp_path):
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    os.chmod(target, 0o640)
    info_before = target.stat()
    write_conf(target, {"new": True})
    assert _current_mode(target) == 0o640
    assert target.stat().st_uid == info_before.st_uid
    assert json.loads(target.read_text(encoding="utf-8")) == {"new": True}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json"]


def test_write_conf_preserves_symlink_by_replacing_resolved_target(tmp_path):
    real = tmp_path / "real-config.json"
    real.write_text('{"old": true}', encoding="utf-8")
    link = tmp_path / "config.json"
    link.symlink_to(real)
    write_conf(link, {"new": True})
    # The link itself is preserved; the resolved regular target was replaced.
    assert link.is_symlink()
    assert link.resolve() == real
    assert json.loads(real.read_text(encoding="utf-8")) == {"new": True}
    assert not real.is_symlink()


def test_write_conf_refuses_nonregular_targets(tmp_path):
    directory = tmp_path / "config.json"
    directory.mkdir()
    with pytest.raises(ValueError):
        write_conf(directory, {"a": 1})
    assert directory.is_dir()

    # A dangling symlink resolves to a regular target path that can be created.
    link = tmp_path / "dangling.json"
    link.symlink_to(tmp_path / "missing-target.json")
    write_conf(link, {"a": 1})
    assert (tmp_path / "missing-target.json").exists()
    assert link.is_symlink()


def test_write_conf_symlink_to_directory_refused(tmp_path):
    directory = tmp_path / "real-dir"
    directory.mkdir()
    link = tmp_path / "config.json"
    link.symlink_to(directory)
    with pytest.raises(ValueError):
        write_conf(link, {"a": 1})


def test_write_conf_failure_leaves_original_intact_and_removes_temp(
    monkeypatch, tmp_path
):
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")

    def fail_replace(src, dst):
        raise OSError("replace failed")

    monkeypatch.setattr("v2conf.configs.os.replace", fail_replace)
    with pytest.raises(OSError):
        write_conf(target, {"new": True})
    assert target.read_text(encoding="utf-8") == '{"old": true}'
    # Temp sibling removed; only the original remains.
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json"]


def test_write_conf_serializes_once_and_before_staging(tmp_path, monkeypatch):
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    calls = []
    real_dumps = json.dumps

    def spy(*args, **kwargs):
        calls.append(args)
        return real_dumps(*args, **kwargs)

    monkeypatch.setattr(json, "dumps", spy)
    write_conf(target, {"a": 1})
    assert len(calls) == 1  # exactly one serialization per write

    # A non-serializable value fails before any file is touched.
    target.write_text('{"old": true}', encoding="utf-8")
    with pytest.raises(TypeError):
        write_conf(target, {"bad": {1, 2}})
    assert target.read_text(encoding="utf-8") == '{"old": true}'
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json"]


# ------------------------------------------------- strict JSON and staging


def test_write_conf_rejects_non_finite_floats(tmp_path):
    """Strict JSON (allow_nan=False): NaN/Infinity never reach the disk."""
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    with pytest.raises(ValueError):
        write_conf(target, {"a": float("nan")})
    with pytest.raises(ValueError):
        write_conf(target, {"a": float("inf")})
    assert target.read_text(encoding="utf-8") == '{"old": true}'
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json"]


def test_stage_temp_file_is_not_json_named(monkeypatch, tmp_path):
    """The atomic-write temp must not be *.json where a service could glob
    the confdir."""
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    seen = []

    def capture_replace(src, dst):
        seen.append(str(src))
        raise OSError("captured")

    monkeypatch.setattr("v2conf.configs.os.replace", capture_replace)
    with pytest.raises(OSError):
        write_conf(target, {"new": True})
    assert seen and not seen[0].endswith(".json")
    assert target.read_text(encoding="utf-8") == '{"old": true}'
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json"]


def _fstat_with_foreign_ownership(monkeypatch):
    """Make the temp file appear owned by a different uid/gid."""
    real_fstat = os.fstat

    def fake_fstat(fd):
        info = real_fstat(fd)
        return SimpleNamespace(st_uid=info.st_uid + 1, st_gid=info.st_gid)

    monkeypatch.setattr("v2conf.configs.os.fstat", fake_fstat)


def test_write_conf_fchown_only_when_ownership_differs(monkeypatch, tmp_path):
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    _fstat_with_foreign_ownership(monkeypatch)
    calls = []
    monkeypatch.setattr(
        "v2conf.configs.os.fchown", lambda fd, uid, gid: calls.append((uid, gid))
    )
    write_conf(target, {"new": True})
    assert len(calls) == 1  # ownership differed: fchown was needed


def test_write_conf_skips_fchown_when_ownership_matches(monkeypatch, tmp_path):
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    calls = []
    monkeypatch.setattr(
        "v2conf.configs.os.fchown", lambda fd, uid, gid: calls.append((uid, gid))
    )
    write_conf(target, {"new": True})
    assert calls == []  # temp already owned like the target: no fchown


def test_write_conf_ownership_failure_leaves_target_intact(monkeypatch, tmp_path):
    """When existing protection cannot be preserved, fail without altering
    the target."""
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    _fstat_with_foreign_ownership(monkeypatch)

    def fail_fchown(fd, uid, gid):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr("v2conf.configs.os.fchown", fail_fchown)
    with pytest.raises(OSError):
        write_conf(target, {"new": True})
    assert target.read_text(encoding="utf-8") == '{"old": true}'
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json"]


def test_fchmod_applied_after_fchown(monkeypatch, tmp_path):
    """chown can clear setuid/setgid bits, so the mode must be applied
    afterwards."""
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    os.chmod(target, 0o640)
    _fstat_with_foreign_ownership(monkeypatch)
    events = []
    monkeypatch.setattr(
        "v2conf.configs.os.fchown", lambda fd, uid, gid: events.append("fchown")
    )
    real_fchmod = os.fchmod
    monkeypatch.setattr(
        "v2conf.configs.os.fchmod",
        lambda fd, mode: (events.append("fchmod"), real_fchmod(fd, mode)),
    )
    write_conf(target, {"new": True})
    assert events == ["fchown", "fchmod"]
    assert _current_mode(target) == 0o640


def test_write_conf_bytes_writes_pre_validated_bytes(tmp_path):
    """The activation writer takes the snapshot (bytes + metadata) and writes
    exactly the snapshotted target without re-resolving or re-statting."""
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    os.chmod(target, 0o640)
    data = b'{\n    "new": true\n}'
    write_conf_bytes(snapshot_conf(target), data)
    assert target.read_bytes() == data
    assert _current_mode(target) == 0o640
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json"]


def test_write_conf_bytes_uses_snapshotted_target_without_re_resolution(tmp_path):
    """The snapshot resolves the symlink once; the write replaces exactly the
    snapshotted regular target and preserves the link."""
    real = tmp_path / "real.json"
    real.write_text('{"old": true}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    snapshot = snapshot_conf(link)
    assert snapshot.target == real
    write_conf_bytes(snapshot, b'{"new": true}')
    assert real.read_bytes() == b'{"new": true}'
    assert link.is_symlink()


def test_fsync_sees_written_bytes(monkeypatch, tmp_path):
    """Buffered writes must be flushed before fsync: the fsync has to observe
    the actual bytes, not a zero-length file."""
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    observed: list[int] = []
    real_fsync = os.fsync

    def spy_fsync(fd):
        observed.append(os.fstat(fd).st_size)
        return real_fsync(fd)

    monkeypatch.setattr("v2conf.configs.os.fsync", spy_fsync)
    conf = {"new": True}
    write_conf(target, conf)
    expected = len(serialize_conf_strict(conf))
    assert expected > 0
    assert observed == [expected]


# ---------------------------------------------------------------- snapshot/restore


def test_snapshot_and_restore_exactly_restores_bytes_and_mode(tmp_path):
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    os.chmod(target, 0o640)
    snapshot = snapshot_conf(target)
    assert snapshot.existed is True

    # Replace with different bytes and mode.
    write_conf(target, {"new": True})
    os.chmod(target, 0o600)
    restore_conf(snapshot)
    assert target.read_text(encoding="utf-8") == '{"old": true}'
    assert _current_mode(target) == 0o640


def test_restore_removes_newly_installed_file_when_none_existed(tmp_path):
    target = tmp_path / "config.json"
    snapshot = snapshot_conf(target)
    assert snapshot.existed is False
    write_conf(target, {"new": True})
    restore_conf(snapshot)
    assert not target.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == []


def test_restore_is_idempotent_when_file_already_gone(tmp_path):
    target = tmp_path / "config.json"
    snapshot = snapshot_conf(target)
    restore_conf(snapshot)  # no file, nothing to remove: cleanup complete


def test_snapshot_preserves_symlink_target(tmp_path):
    real = tmp_path / "real-config.json"
    real.write_text('{"old": true}', encoding="utf-8")
    link = tmp_path / "config.json"
    link.symlink_to(real)
    snapshot = snapshot_conf(link)
    assert snapshot.target == real
    write_conf(link, {"new": True})
    restore_conf(snapshot)
    assert real.read_text(encoding="utf-8") == '{"old": true}'
    assert link.is_symlink()


def test_snapshot_refuses_nonregular_target(tmp_path):
    directory = tmp_path / "config.json"
    directory.mkdir()
    with pytest.raises(ValueError):
        snapshot_conf(directory)
