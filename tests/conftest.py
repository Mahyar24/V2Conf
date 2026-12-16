"""Shared fixtures for V2Conf regressions. All data is synthetic; no real services."""

import argparse
import json
from pathlib import Path

import pytest


def write_json_file(directory: Path, name: str, data: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(json.dumps(data, indent=4), encoding="utf-8")
    return path


@pytest.fixture(name="conf_dir")
def fixture_conf_dir(tmp_path: Path) -> Path:
    """Synthetic config directory: two user inbounds, three evaluated outbounds,
    one blackhole outbound used by a user rule."""
    base = tmp_path / "conf"
    write_json_file(
        base / "inbounds",
        "alpha.json",
        {
            "tag": "client-a",
            "port": 1080,
            "protocol": "vless",
            "settings": {"clients": [{"id": "00000000-0000-0000-0000-000000000001"}]},
        },
    )
    write_json_file(
        base / "inbounds",
        "beta.json",
        {
            "tag": "client-b",
            "port": 1081,
            "protocol": "shadowsocks",
            "settings": {"network": "tcp"},
        },
    )
    write_json_file(
        base / "outbounds",
        "direct.json",
        {"tag": "direct", "protocol": "freedom"},
    )
    write_json_file(
        base / "outbounds",
        "edge-one.json",
        {
            "tag": "edge-one",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "192.0.2.10", "port": 443}]},
            "streamSettings": {"network": "raw", "security": "reality"},
        },
    )
    write_json_file(
        base / "outbounds",
        "edge-two.json",
        {
            "tag": "edge-two",
            "protocol": "trojan",
            "settings": {"servers": [{"address": "192.0.2.20", "port": 443}]},
        },
    )
    write_json_file(
        base / "outbounds",
        "block.json",
        {"tag": "block", "protocol": "blackhole"},
    )
    write_json_file(
        base / "rules",
        "local.json",
        {
            "tag": "rule-local",
            "type": "field",
            "domain": ["geosite:category-ads-all"],
            "outboundTag": "block",
        },
    )
    return base


@pytest.fixture(name="args_factory")
def fixture_args_factory(tmp_path: Path, conf_dir: Path):
    def factory(**overrides) -> argparse.Namespace:
        namespace = argparse.Namespace(
            path_conf_dir=conf_dir,
            config_file=tmp_path / "config.json",
            process_name="xray",
            core_binary=None,
            country_code="IR",
            no_geoip=True,
            timeout=15,
            website="http://127.0.0.1:9",
            num_of_tries=2,
            timeout_penalty=False,
            freedom_tag=None,
            default_outbound=None,
            use_default_when_all_down=False,
            backup_outbounds=(),
            ema=False,
            sleep_time=0,
            log_level="warning",
            quiet=True,
            log_file=tmp_path / "V2Conf.log",
            jalali=False,
            stats=False,
            stats_port=10085,
            sys_only=False,
            users_only=False,
        )
        for key, value in overrides.items():
            setattr(namespace, key, value)
        return namespace

    return factory


@pytest.fixture(name="logger")
def fixture_logger():
    import logging

    return logging.getLogger("v2conf-tests")


@pytest.fixture(name="no_ripe")
def fixture_no_ripe(monkeypatch: pytest.MonkeyPatch):
    """Block accidental RIPE network access; tests may override the return value."""

    def fake_get_ips(country_code: str, logger) -> list[str]:
        return []

    monkeypatch.setattr("v2conf.exclude.get_ips", fake_get_ips)
    return fake_get_ips
