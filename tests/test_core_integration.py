"""Opt-in core syntax validation (skipped unless V2CONF_TEST_XRAY is set).

Synthetic config and credentials only; isolated `-test` run, no services.
"""

import argparse
import json
import logging
import os
import subprocess
from pathlib import Path

import pytest

from tests.conftest import write_json_file

TARGET_XRAY = os.environ.get("V2CONF_TEST_XRAY")


def _minimal_args(conf_dir: Path, tmp_path: Path) -> argparse.Namespace:
    return argparse.Namespace(
        path_conf_dir=conf_dir,
        config_file=tmp_path / "generated.json",
        country_code="IR",
        no_geoip=True,
        freedom_tag="direct",
        backup_outbounds=(),
        stats=False,
        stats_port=10085,
        log_level="warning",
        users_only=False,
        sys_only=False,
    )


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
                        "id": "00000000-0000-0000-0000-000000000001",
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
                                "id": "00000000-0000-0000-0000-000000000002",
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

    conf = make_conf(_minimal_args(conf_dir, tmp_path), logging.getLogger("t"), "edge")
    config_path = tmp_path / "generated.json"
    config_path.write_text(json.dumps(conf), encoding="utf-8")

    result = subprocess.run(
        [TARGET_XRAY, "run", "-test", "-config", str(config_path)],
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")[-500:]
