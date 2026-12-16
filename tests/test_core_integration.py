"""Opt-in core integration tests (skipped unless the env vars are set).

Synthetic config and credentials only; isolated processes with timeouts and
cleanup; no services, no production paths, no downloads. Tests use the trusted
supplied local binaries only.

Env vars:
  V2CONF_TEST_XRAY      target Xray binary (cores/xray/xray, 26.11.9)
  V2CONF_TEST_OLD_XRAY  older Xray binary (/usr/local/bin/xray, 26.3.27)
  V2CONF_TEST_V2RAY     V2Ray v5 binary (cores/v2ray/v2ray, 5.53.0)
  V2CONF_TEST_V2RAY4    V2Ray v4 binary (cores/v2ray4/v2ray, 4.45.2)
"""

import base64
import contextlib
import json
import logging
import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.conftest import write_json_file

TARGET_XRAY = os.environ.get("V2CONF_TEST_XRAY")
OLD_XRAY = os.environ.get("V2CONF_TEST_OLD_XRAY")
V2RAY_V5 = os.environ.get("V2CONF_TEST_V2RAY")
V2RAY_V4 = os.environ.get("V2CONF_TEST_V2RAY4")

CLIENT_UUID = "00000000-0000-0000-0000-000000000001"
SERVER_UUID = "00000000-0000-0000-0000-000000000002"
# Valid 32-byte REALITY key (synthetic).
REALITY_KEY = base64.urlsafe_b64encode(b"X" * 32).decode().rstrip("=")


def _logger() -> logging.Logger:
    return logging.getLogger("core-integration")


def _probe_core(binary: str):
    from v2conf.core import probe_core

    return probe_core(Path(binary))


def _validate(binary: str, path: Path, known_outbound_tags=None) -> None:
    """Raises v2conf.core.ConfigRejected when the core rejects the file.

    known_outbound_tags gates which parsed tag may appear in the safe error
    (matching the deployment flow, which passes the candidate's tags).
    """
    from v2conf.core import validate_config_file

    validate_config_file(
        _probe_core(binary), path, known_outbound_tags=known_outbound_tags
    )


def _minimal_args(conf_dir: Path, tmp_path: Path):
    import argparse

    return argparse.Namespace(
        path_conf_dir=conf_dir,
        config_file=tmp_path / "generated.json",
        country_code="IR",
        no_geoip=True,
        freedom_tag="direct",
        default_outbound=None,
        backup_outbounds=(),
        stats=False,
        stats_port=10085,
        log_level="warning",
        users_only=False,
        sys_only=False,
    )


# ------------------------------------------------- M1: VLESS reverse syntax


@pytest.mark.skipif(
    not TARGET_XRAY, reason="set V2CONF_TEST_XRAY to run core syntax tests"
)
def test_generated_vless_reverse_config_passes_core_syntax_test(tmp_path, monkeypatch):
    """A generated config with a real VLESS inbound `reverse: {tag: ...}`
    declaration and a rule targeting the dynamic tag must pass the target
    core's syntax test. Acceptance of missing route tags at -test time is
    not proof of runtime validity (see PLAN evidence contract)."""
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf_dir = tmp_path / "conf"
    write_json_file(
        conf_dir / "inbounds",
        "client.json",
        {
            "tag": "client-a",
            "port": 1080,
            "protocol": "vless",
            "settings": {
                "decryption": "none",
                "clients": [
                    {
                        "id": CLIENT_UUID,
                        "decryption": "none",
                        "reverse": {"tag": "dyn-rev-out"},
                    }
                ],
            },
        },
    )
    write_json_file(
        conf_dir / "outbounds",
        "direct.json",
        {"tag": "direct", "protocol": "freedom"},
    )
    write_json_file(
        conf_dir / "outbounds",
        "edge.json",
        {
            "tag": "edge",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "192.168.1.10",  # private: unencrypted VLESS allowed
                        "port": 443,
                        "users": [
                            {
                                "id": SERVER_UUID,
                                "encryption": "none",
                            }
                        ],
                    }
                ]
            },
            "streamSettings": {"network": "raw"},
        },
    )
    write_json_file(
        conf_dir / "rules",
        "dyn.json",
        # A matcher is required by the core; route client-a to the dynamic tag.
        {
            "tag": "rule-dyn",
            "type": "field",
            "inboundTag": ["client-a"],
            "outboundTag": "dyn-rev-out",
        },
    )

    conf = make_conf(_minimal_args(conf_dir, tmp_path), _logger(), "edge")
    config_path = tmp_path / "generated.json"
    config_path.write_text(json.dumps(conf), encoding="utf-8")

    result = subprocess.run(
        [TARGET_XRAY, "run", "-test", "-config", str(config_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")[-500:]


# ------------------------------------------------- version detection


def _version_cases():
    cases = []
    if TARGET_XRAY:
        cases.append((TARGET_XRAY, "Xray", "xray"))
    if OLD_XRAY:
        cases.append((OLD_XRAY, "Xray", "xray"))
    if V2RAY_V5:
        cases.append((V2RAY_V5, "V2Ray", "v2ray-v5"))
    if V2RAY_V4:
        cases.append((V2RAY_V4, "V2Ray", "v2ray-v4"))
    return cases


@pytest.mark.skipif(not _version_cases(), reason="set core binary env vars")
@pytest.mark.parametrize(
    "binary,name,flavor", _version_cases(), ids=lambda v: str(v)[:60]
)
def test_version_detection(binary, name, flavor):
    info = _probe_core(binary)
    assert info.name == name
    assert info.flavor == flavor
    assert info.major >= 1
    # Version string comes from the documented version output.
    parts = info.version.split(".")
    assert len(parts) >= 2 and all(part.isdigit() for part in parts[:2])


# ------------------------------------------------- generated config acceptance


def _acceptable_conf_dir(tmp_path: Path) -> Path:
    """Synthetic layout accepted by all four local cores (private addresses,
    single VLESS user, unencrypted; network tcp is the common alias)."""
    base = tmp_path / "conf"
    write_json_file(
        base / "inbounds",
        "client.json",
        {
            "tag": "client-a",
            "port": 1080,
            "protocol": "vless",
            "settings": {
                "decryption": "none",
                "clients": [{"id": CLIENT_UUID, "decryption": "none"}],
            },
        },
    )
    write_json_file(
        base / "outbounds", "direct.json", {"tag": "direct", "protocol": "freedom"}
    )
    write_json_file(
        base / "outbounds",
        "edge.json",
        {
            "tag": "edge",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "192.168.1.10",
                        "port": 443,
                        "users": [{"id": SERVER_UUID, "encryption": "none"}],
                    }
                ]
            },
            "streamSettings": {"network": "tcp"},
        },
    )
    (base / "rules").mkdir(parents=True, exist_ok=True)
    return base


@pytest.mark.skipif(not _version_cases(), reason="set core binary env vars")
@pytest.mark.parametrize(
    "binary",
    [case[0] for case in _version_cases()],
    ids=lambda v: Path(v).name + "-" + v[-20:],
)
def test_generated_config_accepted_by_each_core(binary, tmp_path, monkeypatch):
    """The M1 generator's output validates with each real core."""
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf_dir = _acceptable_conf_dir(tmp_path)
    conf = make_conf(_minimal_args(conf_dir, tmp_path), _logger(), "edge")
    config_path = tmp_path / "generated.json"
    config_path.write_text(json.dumps(conf), encoding="utf-8")
    _validate(binary, config_path)  # raises ConfigRejected on failure


# ------------------------------------------------- Xray transport/config table


def _vless_outbound(stream: dict) -> dict:
    return {
        "tag": "o",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": "192.168.1.10",
                    "port": 443,
                    "users": [{"id": SERVER_UUID, "encryption": "none"}],
                }
            ]
        },
        "streamSettings": stream,
    }


def _reality_stream(network: str) -> dict:
    return {
        "network": network,
        "security": "reality",
        "realitySettings": {
            "publicKey": REALITY_KEY,
            "shortId": "0123456789abcdef",
            "fingerprint": "chrome",
            "serverName": "example.com",
        },
    }


# (name, outbound, expected accepted, classified detail attribute/value)
TRANSPORT_CASES = [
    ("tcp", _vless_outbound({"network": "tcp"}), True, None),
    ("raw", _vless_outbound({"network": "raw"}), True, None),
    ("xhttp", _vless_outbound({"network": "xhttp"}), True, None),
    ("splithttp", _vless_outbound({"network": "splithttp"}), True, None),
    (
        "ws",
        _vless_outbound({"network": "ws", "wsSettings": {"path": "/x"}}),
        True,
        None,
    ),
    (
        "websocket",
        _vless_outbound({"network": "websocket", "wsSettings": {"path": "/x"}}),
        True,
        None,
    ),
    (
        "httpupgrade",
        _vless_outbound(
            {
                "network": "httpupgrade",
                "httpupgradeSettings": {"path": "/x", "host": "example.com"},
            }
        ),
        True,
        None,
    ),
    (
        "grpc",
        _vless_outbound({"network": "grpc", "grpcSettings": {"serviceName": "x"}}),
        True,
        None,
    ),
    ("reality_raw", _vless_outbound(_reality_stream("raw")), True, None),
    ("reality_xhttp", _vless_outbound(_reality_stream("xhttp")), True, None),
    ("reality_grpc", _vless_outbound(_reality_stream("grpc")), True, None),
    (
        "tls_allow_insecure_false",
        _vless_outbound(
            {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"allowInsecure": False, "serverName": "example.com"},
            }
        ),
        True,
        None,
    ),
    (
        "dialer_proxy_sockopt",
        {
            "tag": "o",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "192.168.1.10",
                        "port": 443,
                        "users": [{"id": SERVER_UUID, "encryption": "none"}],
                    }
                ]
            },
            "streamSettings": {
                "network": "raw",
                "sockopt": {"dialerProxy": "direct"},
            },
        },
        True,
        None,
    ),
    (
        "trojan",
        {
            "tag": "o",
            "protocol": "trojan",
            "settings": {
                "servers": [{"address": "192.168.1.10", "port": 443, "password": "x"}]
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": "example.com"},
            },
        },
        True,
        None,
    ),
    (
        "shadowsocks",
        {
            "tag": "o",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": "192.168.1.10",
                        "port": 443,
                        "method": "aes-256-gcm",
                        "password": "y",
                    }
                ]
            },
        },
        True,
        None,
    ),
    (
        "http_outbound",
        {
            "tag": "o",
            "protocol": "http",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 8118}]},
        },
        True,
        None,
    ),
    (
        "finalmask_settings",
        {
            "tag": "o",
            "protocol": "freedom",
            "settings": {"finalMask": {"strategy": "fakedns"}},
        },
        True,
        None,
    ),
    (
        "finalmask_stream",
        _vless_outbound({"network": "raw", "finalMask": {"strategy": "fakedns"}}),
        True,
        None,
    ),
    (
        "freedom_fragment_deprecated",
        {
            "tag": "o",
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "size": "10-20",
                    "packets": "tlshello",
                    "length": "5-10",
                    "interval": "1-3",
                }
            },
        },
        True,
        None,
    ),
    (
        "freedom_noises_hex_deprecated",
        {
            "tag": "o",
            "protocol": "freedom",
            "settings": {"noises": [{"type": "hex", "count": 3}]},
        },
        True,
        None,
    ),
    # Rejected by the target (kept available on older cores; no auto-migration).
    (
        "allow_insecure_true_removed",
        _vless_outbound(
            {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"allowInsecure": True, "serverName": "example.com"},
            }
        ),
        False,
        ("removed_feature", "allowInsecure"),
    ),
    ("h2_removed", _vless_outbound({"network": "h2"}), False, ("outbound_tag", "o")),
    ("h3_removed", _vless_outbound({"network": "h3"}), False, ("outbound_tag", "o")),
    (
        "quic_removed",
        _vless_outbound({"network": "quic"}),
        False,
        ("outbound_tag", "o"),
    ),
    (
        "xtls_legacy_removed",
        _vless_outbound(
            {
                "network": "raw",
                "security": "xtls",
                "xtlsSettings": {"serverName": "example.com"},
            }
        ),
        False,
        ("outbound_tag", "o"),
    ),
    (
        "proxysettings_legacy_removed",
        {
            "tag": "o",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "192.168.1.10",
                        "port": 443,
                        "users": [{"id": SERVER_UUID, "encryption": "none"}],
                    }
                ]
            },
            "proxySettings": {"tag": "direct"},
        },
        False,
        ("removed_feature", "proxySettings"),
    ),
]


@pytest.mark.skipif(not TARGET_XRAY, reason="set V2CONF_TEST_XRAY")
@pytest.mark.parametrize(
    "case", TRANSPORT_CASES, ids=[case[0] for case in TRANSPORT_CASES]
)
def test_target_transport_table(case, tmp_path):
    from v2conf.core import ConfigRejected

    name, outbound, expected_ok, detail_expectation = case
    conf = {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "tag": "in1",
                "port": 1080,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, outbound],
    }
    config_path = tmp_path / f"{name}.json"
    config_path.write_text(json.dumps(conf), encoding="utf-8")
    known_tags = {outbound["tag"] for outbound in conf["outbounds"]}

    if expected_ok:
        _validate(TARGET_XRAY, config_path, known_outbound_tags=known_tags)
        return
    with pytest.raises(ConfigRejected) as err:
        _validate(TARGET_XRAY, config_path, known_outbound_tags=known_tags)
    if detail_expectation is not None:
        attribute, expected_value = detail_expectation
        assert getattr(err.value.detail, attribute) == expected_value


# ------------------------------------------------- legacy reverse compatibility diff


def _legacy_reverse_config(tmp_path: Path, name: str) -> Path:
    conf = {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "tag": "in1",
                "port": 1080,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "reverse": {
            "portals": [{"tag": "portal-out", "domain": "127.0.0.1"}],
            "bridges": [{"tag": "bridge-in", "domain": "127.0.0.1"}],
        },
    }
    path = tmp_path / name
    path.write_text(json.dumps(conf), encoding="utf-8")
    return path


@pytest.mark.skipif(not TARGET_XRAY, reason="set V2CONF_TEST_XRAY")
def test_target_rejects_legacy_reverse_with_removal_diagnostic(tmp_path):
    from v2conf.core import ConfigRejected

    path = _legacy_reverse_config(tmp_path, "reverse.json")
    with pytest.raises(ConfigRejected) as err:
        _validate(TARGET_XRAY, path)
    assert err.value.detail.removed_feature == "legacy reverse"


@pytest.mark.skipif(
    not (OLD_XRAY or V2RAY_V5 or V2RAY_V4), reason="set an older-core env var"
)
@pytest.mark.parametrize(
    "binary",
    [b for b in (OLD_XRAY, V2RAY_V5, V2RAY_V4) if b],
    ids=lambda v: Path(v).name + "-" + str(v)[-20:],
)
def test_legacy_reverse_still_accepted_by_older_cores(binary, tmp_path):
    """Removed-feature cases stay available on older cores; no auto-migration."""
    path = _legacy_reverse_config(tmp_path, "reverse.json")
    _validate(binary, path)


# ------------------------------------------------- geoip asset entries


@pytest.mark.skipif(not TARGET_XRAY, reason="set V2CONF_TEST_XRAY")
@pytest.mark.parametrize("code,expected_ok", [("ir", True), ("us", False)])
def test_geoip_bundled_asset_entries(tmp_path, monkeypatch, code, expected_ok):
    """The bundled target asset carries IR but not US: report missing entries
    clearly; never auto-download or remove the rule. A fully missing asset
    file cannot be simulated here (a system-level asset fallback exists)."""
    from v2conf.core import ConfigRejected

    asset_dir = Path(TARGET_XRAY).parent
    assert (asset_dir / "geoip.dat").is_file(), "expected bundled geoip.dat"
    monkeypatch.setenv("XRAY_LOCATION_ASSET", str(asset_dir))

    conf = {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "tag": "in1",
                "port": 1080,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {
            "rules": [
                {"type": "field", "ip": [f"geoip:{code}"], "outboundTag": "direct"}
            ]
        },
    }
    path = tmp_path / f"geoip-{code}.json"
    path.write_text(json.dumps(conf), encoding="utf-8")

    if expected_ok:
        _validate(TARGET_XRAY, path)
    else:
        with pytest.raises(ConfigRejected) as err:
            _validate(TARGET_XRAY, path)
        assert err.value.detail.geoip_code == code.upper()


# ------------------------------------------------- quarantine with the real core


@pytest.mark.skipif(not TARGET_XRAY, reason="set V2CONF_TEST_XRAY")
def test_quarantine_salvage_with_real_core(tmp_path, monkeypatch):
    """A broken optional outbound is independently rejected standalone by the
    real core; the anchored full-config evidence identifies it; the rebuilt
    candidate validates. Synthetic credentials only."""
    from v2conf.configs import build_conf_from_snapshot, read_config_snapshot
    from v2conf.core import (
        ConfigRejected,
        isolate_rejected_outbounds,
        validate_config_file,
    )

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf_dir = tmp_path / "conf"
    write_json_file(
        conf_dir / "inbounds",
        "client.json",
        {
            "tag": "client-a",
            "port": 1080,
            "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": CLIENT_UUID}]},
        },
    )
    write_json_file(
        conf_dir / "outbounds", "direct.json", {"tag": "direct", "protocol": "freedom"}
    )
    # Independently broken: VLESS vnext without users.
    write_json_file(
        conf_dir / "outbounds",
        "broken-edge.json",
        {
            "tag": "broken-edge",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "192.168.1.10", "port": 443}]},
        },
    )
    write_json_file(
        conf_dir / "outbounds",
        "edge-good.json",
        {
            "tag": "edge-good",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "192.168.1.10",
                        "port": 443,
                        "users": [{"id": SERVER_UUID, "encryption": "none"}],
                    }
                ]
            },
            "streamSettings": {"network": "raw"},
        },
    )
    (conf_dir / "rules").mkdir(parents=True, exist_ok=True)

    args = _minimal_args(conf_dir, tmp_path)
    core = _probe_core(TARGET_XRAY)
    snapshot = read_config_snapshot(conf_dir)
    conf, chosen = build_conf_from_snapshot(args, _logger(), snapshot, "edge-good")
    assert chosen == "edge-good"

    config_path = tmp_path / "candidate.json"
    config_path.write_text(json.dumps(conf), encoding="utf-8")
    with pytest.raises(ConfigRejected) as err:
        validate_config_file(
            core, config_path, known_outbound_tags=set(snapshot.outbounds)
        )
    # The real core anchors the failure to the broken outbound's tag.
    assert err.value.detail.outbound_tag == "broken-edge"

    result = isolate_rejected_outbounds(
        core, args, _logger(), snapshot, err.value.detail
    )
    assert result is not None
    new_snapshot, removed = result
    assert removed == ["broken-edge"]

    rebuilt, rebuilt_tag = build_conf_from_snapshot(
        args, _logger(), new_snapshot, "edge-good"
    )
    assert rebuilt_tag == "edge-good"
    config_path.write_text(json.dumps(rebuilt), encoding="utf-8")
    validate_config_file(core, config_path)  # accepted now
    assert "broken-edge" not in {outbound["tag"] for outbound in rebuilt["outbounds"]}


# ------------------------------------------------- functional loopback


def _start_server(handler):
    """Start a loopback socket server; returns (port, stop_fn)."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def accept_loop():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()

    def shutdown():
        stop.set()
        listener.close()
        thread.join(timeout=5)

    return port, shutdown


def _read_request_head(conn) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return data
        data += chunk
    return data


def _origin_handler(conn):
    """Origin HTTP server: responds 200 'ok' to any request."""
    try:
        _read_request_head(conn)
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _connect_proxy_handler(conn):
    """Local upstream CONNECT proxy forwarding to the requested host:port."""
    try:
        head = _read_request_head(conn)
        line = head.split(b"\r\n")[0].decode(errors="replace")
        parts = line.split()
        if not parts or parts[0].upper() != "CONNECT":
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            return
        host, _, port_text = parts[1].rpartition(":")
        upstream = socket.create_connection((host, int(port_text)), timeout=5)
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")

        def pipe(src, dst):
            try:
                while True:
                    chunk = src.recv(4096)
                    if not chunk:
                        break
                    dst.sendall(chunk)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        thread = threading.Thread(target=pipe, args=(conn, upstream), daemon=True)
        thread.start()
        pipe(upstream, conn)
        thread.join(timeout=5)
        upstream.close()
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


@contextlib.contextmanager
def _functional_probe_fixture(tmp_path, monkeypatch, unused_tcp_port):
    """Isolated functional fixture: loopback origin and CONNECT proxy servers,
    a generated config with one HTTP probe inbound (synthetic credentials) and
    a broad user rule that would otherwise capture loopback traffic, and the
    target core running on that config. Processes and servers are cleaned up.
    Yields the probe inbound definition and the probe/origin URLs."""
    from v2conf.configs import PROBE_INBOUND_PREFIX, make_conf

    origin_port, stop_origin = _start_server(_origin_handler)
    proxy_port, stop_proxy = _start_server(_connect_proxy_handler)
    proc = None
    try:
        conf_dir = tmp_path / "conf"
        write_json_file(
            conf_dir / "inbounds",
            "client.json",
            {
                "tag": "client-a",
                "port": unused_tcp_port,
                "protocol": "http",
            },
        )
        write_json_file(
            conf_dir / "outbounds",
            "direct.json",
            {"tag": "direct", "protocol": "freedom"},
        )
        write_json_file(
            conf_dir / "outbounds",
            "edge.json",
            {
                "tag": "edge",
                "protocol": "http",
                "settings": {"servers": [{"address": "127.0.0.1", "port": proxy_port}]},
            },
        )
        write_json_file(
            conf_dir / "outbounds",
            "block.json",
            {"tag": "block", "protocol": "blackhole"},
        )
        # A broad user rule that would capture traffic destined to loopback;
        # the generated probe rule must take precedence over it.
        write_json_file(
            conf_dir / "rules",
            "loopback.json",
            {
                "tag": "rule-loopback",
                "type": "field",
                "ip": ["127.0.0.1/32"],
                "outboundTag": "block",
            },
        )

        monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
        args = _minimal_args(conf_dir, tmp_path)
        args.log_level = "none"
        conf = make_conf(args, _logger(), "edge")

        config_path = tmp_path / "generated.json"
        config_path.write_text(json.dumps(conf), encoding="utf-8")

        proc = subprocess.Popen(
            [TARGET_XRAY, "run", "-c", str(config_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        probe_inbound = next(
            inbound
            for inbound in conf["inbounds"]
            if inbound["tag"] == f"{PROBE_INBOUND_PREFIX}edge"
        )

        # Wait until the probe inbound accepts connections.
        deadline = 15
        ready = False
        while deadline > 0:
            try:
                with socket.create_connection(
                    ("127.0.0.1", probe_inbound["port"]), timeout=1
                ):
                    ready = True
                    break
            except OSError:
                if proc.poll() is not None:
                    pytest.fail("core process exited during startup")
                time.sleep(0.25)
                deadline -= 0.25
        assert ready, "probe inbound never became ready"

        yield SimpleNamespace(
            proc=proc,
            probe_inbound=probe_inbound,
            proxy_url=f"http://127.0.0.1:{probe_inbound['port']}",
            origin_url=f"http://127.0.0.1:{origin_port}/",
        )
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        stop_origin()
        stop_proxy()


@pytest.mark.skipif(not TARGET_XRAY, reason="set V2CONF_TEST_XRAY")
def test_functional_loopback_probe_auth_and_precedence(
    tmp_path, monkeypatch, unused_tcp_port
):
    """Isolated functional proof on the target core: the generated HTTP probe
    inbound rejects unauthenticated requests (407) and accepts authenticated
    ones (200 through the generated probe route), and the probe route precedes
    a broad user rule that would otherwise capture that traffic. Loopback
    only; synthetic credentials; processes and servers are cleaned up."""
    import requests

    with _functional_probe_fixture(tmp_path, monkeypatch, unused_tcp_port) as fixture:
        account = fixture.probe_inbound["settings"]["accounts"][0]

        # Auth failure: no Proxy-Authorization -> 407 from the core.
        anonymous = requests.get(
            fixture.origin_url, proxies={"http": fixture.proxy_url}, timeout=10
        )
        assert anonymous.status_code == 407

        # Auth success through the probe route: 200 with the origin body. If
        # the broad user rule had precedence, traffic would hit the blackhole
        # outbound and this would not be a 200. The Proxy-Authorization header
        # is set explicitly (requests' auth= does not emit it for proxies).
        credential = base64.b64encode(
            f"{account['user']}:{account['pass']}".encode()
        ).decode()
        authenticated = requests.get(
            fixture.origin_url,
            proxies={"http": fixture.proxy_url},
            headers={"Proxy-Authorization": f"Basic {credential}"},
            timeout=10,
        )
        assert authenticated.status_code == 200
        assert authenticated.text == "ok"


@pytest.mark.skipif(not TARGET_XRAY, reason="set V2CONF_TEST_XRAY")
def test_functional_loopback_aiohttp_check_health(
    tmp_path, monkeypatch, unused_tcp_port
):
    """The real aiohttp-based check_health against the synthetic authenticated
    probe route: one finite completed attempt proves the aiohttp upgrade still
    emits Proxy-Authorization for proxy requests (without it the core answers
    407, which scores NaN). aiohttp 3.14.5 deprecates proxy_auth but it still
    works on the pinned version; only the inter-attempt delay is patched.
    Loopback only; synthetic credentials; cleanup in the fixture."""
    import asyncio
    import math

    from v2conf.health import check_health

    with _functional_probe_fixture(tmp_path, monkeypatch, unused_tcp_port) as fixture:
        account = fixture.probe_inbound["settings"]["accounts"][0]

        real_sleep = asyncio.sleep

        async def fast_sleep(delay, *args, **kwargs):
            # Patch only the inter-attempt delay; delegate everything else.
            return await real_sleep(0 if delay >= 5 else delay, *args, **kwargs)

        monkeypatch.setattr(asyncio, "sleep", fast_sleep)

        result = asyncio.run(
            check_health(
                "edge",
                account["user"],
                account["pass"],
                fixture.proxy_url,
                fixture.origin_url,
                num_of_tries=1,
                timeout=10,
            )
        )

        values = result["edge"]
        assert len(values) == 1, "the warm-up attempt must be discarded"
        assert not math.isnan(values[0]), "the measured attempt did not complete"
        assert values[0] > 0
