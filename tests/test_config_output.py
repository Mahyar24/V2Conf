"""C2 regressions: config generation, outbound selection, ports, probe inbounds."""

import logging

import pytest

from tests.conftest import write_json_file


def _logger():
    return logging.getLogger("v2conf-tests-output")


def test_make_conf_is_side_effect_free_and_returns_dict(
    conf_dir, args_factory, monkeypatch, tmp_path
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    active = tmp_path / "active.json"
    active.write_text('{"sentinel": true}', encoding="utf-8")
    args = args_factory(config_file=active)
    before = active.read_bytes()

    conf = make_conf(args, _logger())

    assert isinstance(conf, dict)
    assert active.read_bytes() == before  # no file touched by make_conf
    assert set(conf) <= {
        "log",
        "inbounds",
        "outbounds",
        "routing",
        "reverse",
        "stats",
        "policy",
        "api",
    }


def test_cold_start_chooses_random_non_backup_candidate(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import _make_conf_with_tag

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    args = args_factory(backup_outbounds=("edge-two",))
    for _ in range(20):
        conf, chosen = _make_conf_with_tag(args, _logger(), None)
        assert chosen == "edge-one"  # only non-backup candidate


def test_explicit_default_is_honored_even_if_backup(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import _make_conf_with_tag

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    args = args_factory(backup_outbounds=("edge-two",))
    conf, chosen = _make_conf_with_tag(args, _logger(), "edge-two")
    assert chosen == "edge-two"


def test_invalid_explicit_outbound_rejected(conf_dir, args_factory, monkeypatch):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    with pytest.raises(ValueError):
        make_conf(args_factory(), _logger(), outbound_tag="ghost")


def test_all_backup_leaves_no_primary(conf_dir, args_factory, monkeypatch):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    with pytest.raises(ValueError):
        make_conf(args_factory(backup_outbounds=("edge-one", "edge-two")), _logger())


def test_stats_port_conflict_only_when_stats_enabled(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    write_json_file(
        conf_dir / "inbounds",
        "stats-clash.json",
        {"tag": "stats-clash", "port": 10085, "protocol": "dokodemo-door"},
    )
    # No stats: no conflict check, generation proceeds.
    conf = make_conf(args_factory(stats=False), _logger())
    assert any(i.get("tag") == "stats-clash" for i in conf["inbounds"])
    # Stats enabled: conflict must raise.
    with pytest.raises(ValueError) as err:
        make_conf(args_factory(stats=True), _logger())
    assert "10085" in str(err.value)


def test_numeric_port_forms_are_banned_not_rewritten(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    write_json_file(
        conf_dir / "inbounds",
        "ranges.json",
        {"tag": "range-user", "port": "40000-40010", "protocol": "http"},
    )
    write_json_file(
        conf_dir / "inbounds",
        "comma.json",
        {"tag": "comma-user", "port": "41000,41001", "protocol": "http"},
    )
    write_json_file(
        conf_dir / "inbounds",
        "envform.json",
        {"tag": "env-user", "port": "$PORT_ENV", "protocol": "http"},
    )
    conf = make_conf(args_factory(), _logger())

    by_tag = {i["tag"]: i for i in conf["inbounds"]}
    # Original port fields must not be rewritten.
    assert by_tag["range-user"]["port"] == "40000-40010"
    assert by_tag["comma-user"]["port"] == "41000,41001"
    assert by_tag["env-user"]["port"] == "$PORT_ENV"
    # Probe ports must avoid the numeric forms.
    probe_ports = [
        i["port"] for i in conf["inbounds"] if i["tag"].startswith("inbound-http-test-")
    ]
    for port in probe_ports:
        assert not 40000 <= port <= 40010
        assert port not in (41000, 41001)


def test_probe_inbounds_use_settings_accounts_and_exact_tags(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf = make_conf(args_factory(), _logger())
    probes = [i for i in conf["inbounds"] if i["tag"].startswith("inbound-http-test-")]
    assert {p["tag"].removeprefix("inbound-http-test-") for p in probes} == {
        "edge-one",
        "edge-two",
    }
    for probe in probes:
        assert probe["listen"] == "127.0.0.1"
        assert probe["protocol"] == "http"
        assert "accounts" not in probe  # legacy misplaced location must not be emitted
        accounts = probe["settings"]["accounts"]
        assert len(accounts) == 1
        assert accounts[0]["user"] and accounts[0]["pass"]


def test_freedom_and_blackhole_excluded_case_insensitively(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import _make_conf_with_tag

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    write_json_file(
        conf_dir / "outbounds",
        "capital-freedom.json",
        {"tag": "capital-freedom", "protocol": "Freedom"},
    )
    write_json_file(
        conf_dir / "outbounds",
        "capital-blackhole.json",
        {"tag": "capital-blackhole", "protocol": "BlackHole"},
    )
    args = args_factory(freedom_tag="direct")
    conf, chosen = _make_conf_with_tag(args, _logger(), None)
    probe_targets = {
        r["outboundTag"]
        for r in conf["routing"]["rules"]
        if isinstance(r.get("inboundTag"), list)
        and str(r["inboundTag"][0]).startswith("inbound-http-test-")
    }
    assert "capital-freedom" not in probe_targets
    assert "capital-blackhole" not in probe_targets
    assert chosen in {"edge-one", "edge-two"}


def test_api_tag_collision_rejected_only_when_stats(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    write_json_file(
        conf_dir / "inbounds",
        "api-clash.json",
        {"tag": "api", "port": 1083, "protocol": "dokodemo-door"},
    )
    conf = make_conf(args_factory(stats=False), _logger())
    assert any(i.get("tag") == "api" for i in conf["inbounds"])
    with pytest.raises(ValueError):
        make_conf(args_factory(stats=True), _logger())


def test_stats_inbound_is_loopback_with_policy_and_api_rule_first(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf = make_conf(args_factory(stats=True, stats_port=10086), _logger())
    stats_inbound = next(i for i in conf["inbounds"] if i.get("tag") == "api")
    assert stats_inbound["listen"] == "127.0.0.1"
    assert stats_inbound["protocol"] == "dokodemo-door"
    assert conf["api"]["tag"] == "api"
    assert conf["policy"]["levels"]["0"]["statsUserUplink"] is True
    assert conf["routing"]["rules"][0]["inboundTag"] == ["api"]
    assert conf["routing"]["rules"][0]["outboundTag"] == "api"


def test_write_conf_writes_strict_json(conf_dir, args_factory, monkeypatch, tmp_path):
    import json

    from v2conf.configs import make_conf, write_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf = make_conf(args_factory(), _logger())
    target = tmp_path / "out.json"
    write_conf(target, conf)
    assert json.loads(target.read_text(encoding="utf-8")) == conf


def test_portal_tags_join_evaluation_namespace(conf_dir, args_factory, monkeypatch):
    from v2conf.configs import _make_conf_with_tag

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    write_json_file(
        conf_dir / "reverse",
        "portal.json",
        {"portals": [{"tag": "portal-one", "domain": "example.com"}]},
    )
    args = args_factory(freedom_tag="direct")
    conf, _chosen = _make_conf_with_tag(args, _logger(), None)
    probe_targets = {
        r["outboundTag"]
        for r in conf["routing"]["rules"]
        if isinstance(r.get("inboundTag"), list)
        and str(r["inboundTag"][0]).startswith("inbound-http-test-")
    }
    assert "portal-one" in probe_targets


def test_single_primary_outbound_is_accepted(tmp_path, args_factory, monkeypatch):
    """The obsolete >=2 evaluated-outbound restriction is gone: one primary
    (also after M2 isolation) must work."""
    from v2conf.configs import _make_conf_with_tag

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf_dir = tmp_path / "single-conf"
    write_json_file(
        conf_dir / "inbounds",
        "only.json",
        {"tag": "client-a", "port": 1080, "protocol": "vless", "settings": {}},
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
            "settings": {"vnext": [{"address": "192.0.2.10", "port": 443}]},
        },
    )
    (conf_dir / "rules").mkdir()
    args = args_factory(path_conf_dir=conf_dir, freedom_tag="direct")
    conf, chosen = _make_conf_with_tag(args, _logger(), None)
    assert chosen == "edge"
    assert any(i["tag"] == "inbound-http-test-edge" for i in conf["inbounds"])


def test_duplicate_backup_args_do_not_create_phantom_shortage(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import _make_conf_with_tag

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    args = args_factory(backup_outbounds=("edge-two", "edge-two"))
    conf, chosen = _make_conf_with_tag(args, _logger(), None)
    # edge-one remains the only primary; duplicated backup must not consume it.
    assert chosen == "edge-one"


def test_domain_strategy_is_asis(conf_dir, args_factory, monkeypatch):
    """`UseIPv4` is not an effective routing strategy; emit `AsIs` explicitly."""
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf = make_conf(args_factory(), _logger())
    assert conf["routing"]["domainStrategy"] == "AsIs"
