#! /usr/bin/env python3.9

"""
Core binary discovery, version probing and configuration validation.

Private module: it is not part of the public package API. Diagnostics from
the core are classified into safe fields and never surfaced raw, because Go
errors can print passwords or keys.

GitHub: https://github.com/Mahyar24/V2Conf
Mahyar@Mahyar24.com, Sun Nov 13 2022
"""

import argparse
import logging
import re
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterable, Optional, Union

from .configs import (
    ConfigSnapshot,
    quarantine_eligible_tags,
    serialize_conf_strict,
)

# Probes and validations are bounded; systemctl restarts too.
VERSION_PROBE_TIMEOUT = 10
VALIDATION_TIMEOUT = 30
RESTART_TIMEOUT = 30

# Anchored diagnostic patterns (exact fragments, verified against the local
# target/older cores). Only these anchored fields are extracted; the raw
# diagnostic text is never logged or re-raised. Observed removal forms:
# quoted ('The feature "X" has been removed', 'The feature outbound "X" ...')
# and unquoted ('The feature Legacy XTLS has been removed').
_REMOVED_FEATURE_QUOTED = re.compile(
    r'The feature(?: outbound)? "([^"]+)" has been removed'
)
_REMOVED_FEATURE_BARE = re.compile(
    r"The feature ([A-Za-z][A-Za-z0-9 _-]*) has been removed"
)
# Transport removals (verified on the target): 'The feature HTTP transport
# (without header padding, etc.) has been removed ...' and the QUIC form.
# Only the fixed transport names are captured; the parenthetical text is
# matched but never echoed.
_TRANSPORT_REMOVAL_PATTERN = re.compile(
    r"The feature (HTTP|QUIC) transport \([^)]*\) has been removed"
)
# Recognized release removals are named in diagnostics; anything else is a
# generic safe classification (captured strings could carry secret-like text).
_RECOGNIZED_REMOVED_FEATURES = frozenset(
    {"legacy reverse", "allowInsecure", "proxySettings", "Legacy XTLS"}
)
# Only this exact stage form is parsed for the outbound tag; the tag may
# contain spaces and the stage boundary (' > ') ends it.
_OUTBOUND_TAG_PATTERN = re.compile(
    r"infra/conf: failed to build outbound config with tag (.+)$"
)
_GEOIP_CODE_PATTERN = re.compile(r"failed to check code (\w+) from geoip\.dat")
_UNSUPPORTED_EXTENSION_PATTERN = re.compile(
    r"unsupported config file extension|Failed to get format of "
)
_NO_EFFECTIVE_FIELDS_PATTERN = re.compile(r"this rule has no effective fields")

# Structured fatal line shapes (verified on the local cores): Xray starts
# with 'Failed to start:', V2Fly v5 with 'Test failed:', V2Fly v4 with
# 'main: failed to read config files:'. Go error chains are separated by
# ' > '. Only these lines are scanned for anchored patterns — never arbitrary
# log lines or nested config values.
_FATAL_LINE_PREFIXES = ("Failed to start:", "Test failed:", "main: failed to")
_STAGE_SEPARATOR = " > "

# Go's flag package rejects unknown flags with this exact wording (V2Ray v5
# has no `-version` flag; the `version` subcommand is the documented way).
_FLAG_NOT_DEFINED = "flag provided but not defined"

_VERSION_PATTERN = re.compile(r"(Xray|V2Ray)\s+v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)


class CoreError(Exception):
    """
    Base class for expected core failures. Messages are safe to surface.
    """


class CoreNotFound(CoreError):
    """The core binary is missing or not usable."""


class CoreVersionError(CoreError):
    """The core identity could not be detected from version output."""


class CoreTimeout(CoreError):
    """A core probe or validation exceeded its bounded timeout."""


class RestartFailed(CoreError):
    """`systemctl restart` failed."""


@dataclass(frozen=True)
class CoreInfo:
    """
    Detected core: binary path, family name ("Xray"/"V2Ray"), major version
    and the validation flavor used to build test commands.
    """

    binary: Path
    name: str
    major: int
    version: str
    flavor: str


def find_core_binary(process_name: str, explicit: Optional[Path] = None) -> Path:
    """
    Discover the core binary separately from the service unit: by default,
    look up the command name after stripping a `.service` suffix from the
    process name. An explicit `--core-binary` path wins for renamed/custom
    units. Unknown wrappers are reported instead of guessed at.
    """
    if explicit is not None:
        if not explicit.is_file():
            raise CoreNotFound(
                f"core binary {explicit} does not exist or is not a file"
            )
        return explicit

    unit = process_name
    if unit.endswith(".service"):
        unit = unit[: -len(".service")]
    found = shutil.which(unit)
    if found is None:
        raise CoreNotFound(
            f"core binary {unit!r} was not found in PATH; install the real core "
            "binary or pass --core-binary /path/to/binary for renamed or custom "
            "service units"
        )
    return Path(found)


def _run_probe(command: list[str], timeout: int) -> subprocess.CompletedProcess:
    """
    Run a bounded subprocess with stdin closed; caller environment is kept
    (core asset discovery may rely on it).
    """
    try:
        return subprocess.run(
            command,
            check=False,  # the caller inspects returncode itself
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise CoreTimeout(f"{command[0]!r} timed out after {timeout}s") from None
    except OSError as err:
        raise CoreNotFound(
            f"cannot execute {command[0]!r}: {err.strerror or err}"
        ) from None


def _parse_version(text: str) -> Optional[tuple[str, int, str]]:
    match = _VERSION_PATTERN.search(text)
    if match is None:
        return None
    # Keep the documented spelling from the output ("Xray"/"V2Ray").
    name = match.group(1)
    version = match.group(2)
    major = int(version.split(".")[0])
    return (name, major, version)


def probe_core(binary: Path) -> CoreInfo:
    """
    Detect Xray and V2Ray major versions from documented version output.
    `-version` is probed first (works on Xray and V2Fly 4.45.2); V2Ray v5
    rejects it with "flag provided but not defined", so the `version`
    subcommand is only tried then. `version` is never tried first on v4
    (it attempts normal startup/config discovery).
    """
    proc = _run_probe([str(binary), "-version"], VERSION_PROBE_TIMEOUT)
    text = f"{proc.stdout}\n{proc.stderr}"
    if proc.returncode != 0:
        if _FLAG_NOT_DEFINED in text:
            proc = _run_probe([str(binary), "version"], VERSION_PROBE_TIMEOUT)
            text = f"{proc.stdout}\n{proc.stderr}"
        if proc.returncode != 0:
            raise CoreVersionError(
                f"cannot detect the version of {binary!s}; supply the real core "
                "binary via --core-binary"
            )
    parsed = _parse_version(text)
    if parsed is None:
        raise CoreVersionError(
            f"unrecognized version output of {binary!s}; supply the real core "
            "binary via --core-binary"
        )
    name, major, version = parsed
    if name.lower() == "xray":
        flavor = "xray"
    elif major == 4:
        flavor = "v2ray-v4"
    else:
        # Documented current V2Ray command shape (`test -config`).
        flavor = "v2ray-v5"
    return CoreInfo(
        binary=binary,
        name=name,
        major=major,
        version=version,
        flavor=flavor,
    )


def detect_core(process_name: str, core_binary: Optional[Path] = None) -> CoreInfo:
    """
    Discover and probe the core; raises CoreNotFound/CoreVersionError with
    safe instructions when the identity is unknown.
    """
    return probe_core(find_core_binary(process_name, core_binary))


def validation_command(core: CoreInfo, path: Path) -> list[str]:
    """
    Build the validation command for the detected core. Non-.json staged
    files get `-format json` (verified on V2Fly 4.45.2/5.53.0; Xray 26.11.9
    rejects non-.json extensions itself, surfacing its own safe error).
    """
    if core.flavor == "xray":
        command = [str(core.binary), "run", "-test", "-config", str(path)]
    elif core.flavor == "v2ray-v4":
        command = [str(core.binary), "-test", "-config", str(path)]
    else:
        command = [str(core.binary), "test", "-config", str(path)]
    if path.suffix != ".json":
        command += ["-format", "json"]
    return command


@dataclass(frozen=True)
class RejectionDetail:
    """
    Safe classification of a core rejection: anchored fields only, never the
    raw diagnostic text. Recognized removal features are named; unrecognized
    ones get a generic classification and are never echoed.
    """

    exit_code: int
    removed_feature: Optional[str] = None
    removed_feature_unrecognized: bool = False
    removed_transport: Optional[str] = None
    outbound_tag: Optional[str] = None
    geoip_code: Optional[str] = None
    unsupported_extension: bool = False
    no_effective_fields: bool = False

    def safe_message(self) -> str:
        """User-safe summary built from classified fields only."""
        parts = [f"configuration rejected (exit code {self.exit_code})"]
        if self.removed_feature:
            parts.append(
                f"removed feature {self.removed_feature!r}: update the config "
                "per the release notes (older cores may still accept it)"
            )
        elif self.removed_feature_unrecognized:
            parts.append(
                "a feature used here was removed in this release; consult the "
                "release notes (the unrecognized diagnostic is not echoed)"
            )
        if self.removed_transport:
            parts.append(
                f"removed {self.removed_transport} transport: migrate per the "
                "release notes (older cores may still accept it)"
            )
        if self.outbound_tag:
            parts.append(f"outbound {self.outbound_tag!r} failed to build")
        if self.geoip_code:
            parts.append(
                f"geoip asset entry {self.geoip_code!r} is missing from geoip.dat"
            )
        if self.unsupported_extension:
            parts.append("unsupported config file extension; use a .json file")
        if self.no_effective_fields:
            parts.append("a routing rule has no effective fields")
        return "; ".join(parts)


def _decode_output(raw: Union[bytes, str]) -> str:
    """Decode subprocess output (real runs give bytes; tests may give str)."""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


def _fatal_stages(diagnostic: str) -> list[str]:
    """
    Stage chains of the core's structured fatal lines only. Arbitrary log
    lines and nested config values are never scanned for anchored patterns.
    """
    stages: list[str] = []
    for line in diagnostic.splitlines():
        stripped = line.strip()
        if _STAGE_SEPARATOR not in stripped:
            continue
        if stripped.startswith(_FATAL_LINE_PREFIXES):
            stages.extend(stage.strip() for stage in stripped.split(_STAGE_SEPARATOR))
    return stages


def classify_rejection(
    exit_code: int,
    diagnostic: str,
    known_outbound_tags: Optional[Iterable[str]] = None,
) -> RejectionDetail:
    """
    Classify a core rejection using exactly anchored known diagnostics from
    the structured fatal line's stages. The outbound tag is taken only from
    the 'infra/conf: failed to build outbound config with tag ...' stage and
    is kept only when it matches a candidate-known tag exactly, so
    user-visible errors never echo arbitrary captured text.
    """
    detail = RejectionDetail(exit_code=exit_code)
    for stage in _fatal_stages(diagnostic):
        if detail.removed_feature is None and not detail.removed_feature_unrecognized:
            match = _REMOVED_FEATURE_QUOTED.search(
                stage
            ) or _REMOVED_FEATURE_BARE.search(stage)
            if match is not None:
                name = match.group(1)
                if name in _RECOGNIZED_REMOVED_FEATURES:
                    detail = _with_field(detail, "removed_feature", name)
                else:
                    detail = _with_field(detail, "removed_feature_unrecognized", True)
        if detail.removed_transport is None:
            transport = _TRANSPORT_REMOVAL_PATTERN.search(stage)
            if transport is not None:
                detail = _with_field(detail, "removed_transport", transport.group(1))
        if detail.outbound_tag is None and known_outbound_tags is not None:
            tag = _OUTBOUND_TAG_PATTERN.search(stage)
            if tag is not None and tag.group(1) in known_outbound_tags:
                detail = _with_field(detail, "outbound_tag", tag.group(1))
        if detail.geoip_code is None:
            geoip = _GEOIP_CODE_PATTERN.search(stage)
            if geoip is not None:
                detail = _with_field(detail, "geoip_code", geoip.group(1))
        if not detail.unsupported_extension and _UNSUPPORTED_EXTENSION_PATTERN.search(
            stage
        ):
            detail = _with_field(detail, "unsupported_extension", True)
        if not detail.no_effective_fields and _NO_EFFECTIVE_FIELDS_PATTERN.search(
            stage
        ):
            detail = _with_field(detail, "no_effective_fields", True)
    return detail


def _with_field(detail: RejectionDetail, field: str, value: Any) -> RejectionDetail:
    """Return a copy of the frozen detail with one field set."""
    return replace(detail, **{field: value})


class ConfigRejected(CoreError):
    """
    The core rejected a configuration; the message carries only the safe
    classified fields plus a manual diagnosis command example. The command
    applies to the rejected candidate, not the active config (which may still
    contain the previous version).
    """

    def __init__(self, detail: RejectionDetail, manual_command: str) -> None:
        self.detail = detail
        super().__init__(
            f"{detail.safe_message()}; to diagnose, run against the rejected "
            f"candidate file (the active config may still contain the previous "
            f"version): {manual_command}"
        )


def validate_config_file(
    core: CoreInfo,
    path: Path,
    known_outbound_tags: Optional[Iterable[str]] = None,
) -> None:
    """
    Validate a real config file with the actual core (caller environment is
    kept; no production paths beyond the authorized config target). The
    optional known outbound tags gate which parsed tag may appear in the
    user-visible error. Raises ConfigRejected with safe context, or
    CoreTimeout. Never logs raw output.
    """
    command = validation_command(core, path)
    proc = _run_probe(command, VALIDATION_TIMEOUT)
    if proc.returncode != 0:
        diagnostic = f"{_decode_output(proc.stdout)}\n{_decode_output(proc.stderr)}"
        detail = classify_rejection(proc.returncode, diagnostic, known_outbound_tags)
        manual = shlex.join(validation_command(core, path))
        raise ConfigRejected(detail, manual)


CANDIDATE_PLACEHOLDER = "candidate.json"


def candidate_diagnosis_command(core: CoreInfo) -> str:
    """
    Manual diagnosis command for a candidate generated separately by the
    caller: an explicit placeholder path, never a deleted preflight temp file
    nor the active config (which may still contain the previous version).
    """
    return shlex.join(validation_command(core, Path(CANDIDATE_PLACEHOLDER)))


def validate_outbound_fragment(core: CoreInfo, outbound: dict) -> bool:
    """
    Validate a standalone `outbounds:[obj]` fragment (no inbounds, geoip,
    reverse, etc.) with the same validator. Strict serialization happens
    before staging (a serialization failure leaks nothing) and the private
    temp directory is always cleaned up. Returns True when the core accepts
    the fragment on its own.
    """
    data = serialize_conf_strict({"outbounds": [outbound]})
    with tempfile.TemporaryDirectory(prefix="v2conf-fragment-") as work_dir:
        fragment = Path(work_dir) / "fragment.json"
        fragment.write_bytes(data)
        try:
            validate_config_file(core, fragment)
            return True
        except ConfigRejected:
            return False


def isolate_rejected_outbounds(
    core: CoreInfo,
    args: argparse.Namespace,
    logger: logging.Logger,
    snapshot: ConfigSnapshot,
    detail: RejectionDetail,
) -> Optional[tuple[ConfigSnapshot, list[str]]]:
    """
    Try to prove which clearly optional outbounds can be quarantined.

    - Isolation requires unambiguous anchored tag evidence from the core's
      structured fatal line: the extracted tag (spaces preserved) must match
      a known outbound exactly. Without it, isolation fails closed, because
      a standalone fragment may reject for a different runtime context than
      the full config.
    - The anchored outbound is removed only when the same validator
      independently rejects its standalone fragment; a fresh remaining
      primary must exist. Eligibility already excluded required tags
      (default/backup selections, user rules, selected Freedom, peer
      dependencies, other referencing user input, freedom/blackhole/portal/API
      definitions and the first concrete outbound).

    Returns `(new snapshot, removed tags)`, or None when isolation cannot be
    proved (the caller then leaves the active config untouched). Isolation is
    not attempted on timeouts.
    """
    if detail.outbound_tag is None:
        return None  # no unambiguous tag: fail closed
    if detail.outbound_tag not in snapshot.outbounds:
        return None  # extracted tag does not match a known outbound exactly
    eligible = quarantine_eligible_tags(args, snapshot)
    if detail.outbound_tag not in eligible:
        return None  # required or protected tag: never quarantined
    try:
        if validate_outbound_fragment(core, snapshot.outbounds[detail.outbound_tag]):
            return None  # standalone accepted: context-dependent failure
    except CoreTimeout:
        return None

    removed = [detail.outbound_tag]
    remaining = {
        tag: outbound
        for tag, outbound in snapshot.outbounds.items()
        if tag not in removed
    }
    primaries = [
        tag
        for tag, outbound in remaining.items()
        if str(outbound.get("protocol", "")).lower() not in ("freedom", "blackhole")
        and tag not in args.backup_outbounds
    ]
    if not primaries:
        return None

    logger.info(
        f"Quarantined outbounds (independently rejected by the core): {sorted(removed)!r}"
    )
    return replace(snapshot, outbounds=remaining), removed


def restart_service(logger: logging.Logger, unit: str) -> None:
    """
    Restart the service via systemctl with a bounded timeout. Success is
    logged only after the command returns; raw systemctl output is captured,
    never logged.
    """
    try:
        subprocess.run(
            ["systemctl", "restart", "--", unit],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=RESTART_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        raise RestartFailed(
            f"systemctl restart of {unit!r} timed out after {RESTART_TIMEOUT}s"
        ) from None
    except subprocess.CalledProcessError as err:
        raise RestartFailed(
            f"systemctl restart of {unit!r} failed (exit code {err.returncode})"
        ) from None
    except OSError as err:
        raise RestartFailed(
            f"cannot run systemctl for {unit!r}: {err.strerror or err}"
        ) from None
    logger.warning(f"V2Ray ({unit}) is restarted")
