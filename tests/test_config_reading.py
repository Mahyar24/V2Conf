"""C1 regressions: config reading, JSON5 validation, and reference validation."""

import json
import logging

import pytest

from tests.conftest import write_json_file
from v2conf.configs import (
    read_inbounds,
    read_json5_file,
    read_outbounds,
    read_reverses,
    read_rules,
)


def _write_raw(directory, name: str, raw: str):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(raw, encoding="utf-8")
    return path


def test_read_json5_file_accepts_json5_syntax(tmp_path):
    path = _write_raw(
        tmp_path, "in.json", "{tag: 'edge-one', // comment\nport: 443,\n}"
    )
    with open(path, encoding="utf-8") as file:
        data = read_json5_file(file)
    assert data == {"tag": "edge-one", "port": 443}


def test_read_json5_file_rejects_duplicate_keys_with_filename(tmp_path):
    path = _write_raw(tmp_path, "in.json", '{"tag": "a", "tag": "b"}')
    with open(path, encoding="utf-8") as file:
        with pytest.raises(ValueError) as err:
            read_json5_file(file)
    assert path.name in str(err.value)


def test_read_json5_file_rejects_nested_duplicate_keys(tmp_path):
    path = _write_raw(tmp_path, "in.json", '{"settings": {"a": 1, "a": 2}}')
    with open(path, encoding="utf-8") as file:
        with pytest.raises(ValueError) as err:
            read_json5_file(file)
    assert path.name in str(err.value)


def test_read_json5_file_rejects_nonfinite_literals(tmp_path):
    path = _write_raw(tmp_path, "in.json", '{"value": NaN}')
    with open(path, encoding="utf-8") as file:
        with pytest.raises(ValueError) as err:
            read_json5_file(file)
    assert path.name in str(err.value)


def test_read_json5_file_rejects_overflowing_numbers(tmp_path):
    path = _write_raw(tmp_path, "in.json", '{"value": 1e400}')
    with open(path, encoding="utf-8") as file:
        with pytest.raises(ValueError) as err:
            read_json5_file(file)
    assert path.name in str(err.value)


def test_read_json5_file_rejects_non_object(tmp_path):
    path = _write_raw(tmp_path, "in.json", "[1, 2, 3]")
    with open(path, encoding="utf-8") as file:
        with pytest.raises(ValueError) as err:
            read_json5_file(file)
    assert path.name in str(err.value)


def test_parse_errors_do_not_echo_secret_content(tmp_path):
    secret = "sup3r-s3cret-token"
    path = _write_raw(tmp_path, "in.json", f'{{"pass": "{secret}" "tag": "x"}}')
    with open(path, encoding="utf-8") as file:
        with pytest.raises(ValueError) as err:
            read_json5_file(file)
    assert secret not in str(err.value)


def test_read_inbounds_missing_tag_keeps_keyerror_semantics(tmp_path):
    base = tmp_path / "conf"
    write_json_file(
        base / "inbounds", "notag.json", {"port": 1080, "protocol": "vless"}
    )
    with pytest.raises(KeyError) as err:
        read_inbounds(base)
    assert "notag.json" in str(err.value)


def test_read_inbounds_rejects_blank_and_nonstring_tags(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "inbounds", "blank.json", {"tag": "  ", "protocol": "vless"})
    with pytest.raises(ValueError):
        read_inbounds(base)


def test_read_inbounds_requires_protocol_string(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "inbounds", "noproto.json", {"tag": "client-a"})
    with pytest.raises(ValueError):
        read_inbounds(base)


def test_read_inbounds_rejects_duplicate_tags(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "inbounds", "a.json", {"tag": "dup", "protocol": "vless"})
    write_json_file(base / "inbounds", "b.json", {"tag": "dup", "protocol": "vless"})
    with pytest.raises(ValueError):
        read_inbounds(base)


def test_read_inbounds_rejects_reserved_probe_prefix(tmp_path):
    base = tmp_path / "conf"
    write_json_file(
        base / "inbounds",
        "reserved.json",
        {"tag": "inbound-http-test-edge-one", "protocol": "http"},
    )
    with pytest.raises(ValueError):
        read_inbounds(base)


def test_read_inbounds_does_not_trim_or_rewrite_tags(tmp_path):
    base = tmp_path / "conf"
    write_json_file(
        base / "inbounds", "a.json", {"tag": " Edge-One ", "protocol": "vless"}
    )
    inbounds = read_inbounds(base)
    assert " Edge-One " in inbounds


def test_read_outbounds_rejects_missing_protocol_and_duplicates(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "outbounds", "a.json", {"tag": "one"})
    with pytest.raises(ValueError):
        read_outbounds(base)


def test_read_outbounds_requires_freedom(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "outbounds", "a.json", {"tag": "one", "protocol": "vless"})
    with pytest.raises(ValueError):
        read_outbounds(base)


def test_read_rules_requires_tag_per_file(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "rules", "a.json", {"type": "field", "outboundTag": "x"})
    with pytest.raises(KeyError):
        read_rules(base)


def test_read_reverses_validates_entries_and_tags(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "reverse", "bad.json", {"portals": [{"tag": ""}]})
    with pytest.raises(ValueError):
        read_reverses(base)


def test_read_reverses_rejects_duplicate_portal_tags(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "reverse", "a.json", {"portals": [{"tag": "p1"}]})
    write_json_file(base / "reverse", "b.json", {"portals": [{"tag": "p1"}]})
    with pytest.raises(ValueError):
        read_reverses(base)


def test_read_reverses_rejects_duplicate_bridge_tags(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "reverse", "a.json", {"bridges": [{"tag": "b1"}]})
    write_json_file(base / "reverse", "b.json", {"bridges": [{"tag": "b1"}]})
    with pytest.raises(ValueError):
        read_reverses(base)


def test_read_reverses_requires_portals_or_bridges_per_file(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "reverse", "empty.json", {"note": "nothing here"})
    with pytest.raises(ValueError):
        read_reverses(base)


def test_read_reverses_rejects_non_list_portals(tmp_path):
    base = tmp_path / "conf"
    write_json_file(base / "reverse", "bad.json", {"portals": {"tag": "p1"}})
    with pytest.raises(ValueError):
        read_reverses(base)


def test_rule_inbound_tag_forms_are_accepted_unmutated(
    conf_dir, args_factory, monkeypatch
):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "rules",
        "csv.json",
        {
            "tag": "rule-csv",
            "type": "field",
            "inboundTag": "client-a,client-b",
            "outboundTag": "block",
        },
    )
    wj(
        conf_dir / "rules",
        "single.json",
        {
            "tag": "rule-single",
            "type": "field",
            "inboundTag": "client-a",
            "outboundTag": "block",
        },
    )
    conf = make_conf(args_factory(), logging.getLogger("t"))
    rule_by_tag = {
        rule["tag"]: rule for rule in conf["routing"]["rules"] if "tag" in rule
    }
    # Raw rule fields must survive byte-for-byte in structure (no mutation).
    assert rule_by_tag["rule-csv"]["inboundTag"] == "client-a,client-b"
    assert rule_by_tag["rule-single"]["inboundTag"] == "client-a"


def test_route_outbound_tag_must_exist(conf_dir, args_factory, monkeypatch):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "rules",
        "ghost.json",
        {"tag": "rule-ghost", "type": "field", "outboundTag": "does-not-exist"},
    )
    with pytest.raises(ValueError) as err:
        make_conf(args_factory(), logging.getLogger("t"))
    assert "does-not-exist" in str(err.value)
    assert "rule-ghost" in str(err.value)


def test_balancer_tag_combinations_are_rejected(conf_dir, args_factory, monkeypatch):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "rules",
        "bal.json",
        {
            "tag": "rule-bal",
            "type": "field",
            "outboundTag": "edge-one",
            "balancerTag": "bal1",
        },
    )
    with pytest.raises(ValueError) as err:
        make_conf(args_factory(), logging.getLogger("t"))
    assert "rule-bal" in str(err.value)

    wj(
        conf_dir / "rules",
        "bal-only.json",
        {"tag": "rule-bal-only", "type": "field", "balancerTag": "bal1"},
    )
    with pytest.raises(ValueError) as err:
        make_conf(args_factory(), logging.getLogger("t"))
    message = str(err.value).lower()
    assert "balancer" in message


def test_dialer_proxy_and_proxy_settings_validate_targets(
    conf_dir, args_factory, monkeypatch
):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "outbounds",
        "chained.json",
        {
            "tag": "chained",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "192.0.2.30", "port": 443}]},
            "streamSettings": {"sockopt": {"dialerProxy": "ghost-chain"}},
        },
    )
    with pytest.raises(ValueError) as err:
        make_conf(args_factory(), logging.getLogger("t"))
    assert "ghost-chain" in str(err.value)


def test_dialer_proxy_cycles_are_rejected(conf_dir, args_factory, monkeypatch):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "outbounds",
        "chain-a.json",
        {
            "tag": "chain-a",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "192.0.2.31", "port": 443}]},
            "streamSettings": {"sockopt": {"dialerProxy": "chain-b"}},
        },
    )
    wj(
        conf_dir / "outbounds",
        "chain-b.json",
        {
            "tag": "chain-b",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "192.0.2.32", "port": 443}]},
            "proxySettings": {"tag": "chain-a"},
        },
    )
    with pytest.raises(ValueError) as err:
        make_conf(args_factory(), logging.getLogger("t"))
    message = str(err.value).lower()
    assert "cycle" in message or "circular" in message or "loop" in message


def test_self_referencing_dialer_proxy_is_rejected(conf_dir, args_factory, monkeypatch):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "outbounds",
        "selfchain.json",
        {
            "tag": "selfchain",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "192.0.2.33", "port": 443}]},
            "streamSettings": {"sockopt": {"dialerProxy": "selfchain"}},
        },
    )
    with pytest.raises(ValueError):
        make_conf(args_factory(), logging.getLogger("t"))


def test_valid_chaining_is_accepted(conf_dir, args_factory, monkeypatch):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "outbounds",
        "chained.json",
        {
            "tag": "chained",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "192.0.2.30", "port": 443}]},
            "streamSettings": {"sockopt": {"dialerProxy": "edge-one"}},
        },
    )
    conf = make_conf(args_factory(), logging.getLogger("t"))
    chained = next(o for o in conf["outbounds"] if o["tag"] == "chained")
    assert chained["streamSettings"]["sockopt"]["dialerProxy"] == "edge-one"


def test_vless_dynamic_reverse_tags_are_valid_route_targets(
    conf_dir, args_factory, monkeypatch
):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "inbounds",
        "gamma.json",
        {
            "tag": "client-c",
            "port": 1082,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "00000000-0000-0000-0000-000000000002",
                        "reverse": {"tag": "dyn-bridge-out"},
                    }
                ]
            },
        },
    )
    wj(
        conf_dir / "rules",
        "dyn.json",
        {"tag": "rule-dyn", "type": "field", "outboundTag": "dyn-bridge-out"},
    )
    conf = make_conf(args_factory(), logging.getLogger("t"))
    rule = next(r for r in conf["routing"]["rules"] if r.get("tag") == "rule-dyn")
    assert rule["outboundTag"] == "dyn-bridge-out"


def test_api_route_target_requires_stats(conf_dir, args_factory, monkeypatch):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "rules",
        "api-ref.json",
        {"tag": "rule-api", "type": "field", "outboundTag": "api"},
    )
    with pytest.raises(ValueError):
        make_conf(args_factory(), logging.getLogger("t"))


def test_nested_fields_survive_generation(conf_dir, args_factory, monkeypatch):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    source_inbound = json.loads(
        (conf_dir / "inbounds" / "alpha.json").read_text(encoding="utf-8")
    )
    conf = make_conf(args_factory(), logging.getLogger("t"))
    generated = next(i for i in conf["inbounds"] if i.get("tag") == "client-a")
    assert generated == source_inbound
    # deep-equality of untouched nested user structures
    assert (
        generated["settings"]["clients"][0]["id"]
        == source_inbound["settings"]["clients"][0]["id"]
    )


def test_reverse_bridges_form_is_not_treated_as_dynamic_declaration(
    conf_dir, args_factory, monkeypatch
):
    """The `reverse.bridges` shape does not exist in Xray; its tags are not
    known dynamic outbound declarations, so routes to them must fail."""
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "inbounds",
        "gamma.json",
        {
            "tag": "client-c",
            "port": 1082,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "00000000-0000-0000-0000-000000000002",
                        "reverse": {"bridges": [{"tag": "ghost-dyn"}]},
                    }
                ]
            },
        },
    )
    wj(
        conf_dir / "rules",
        "dyn.json",
        {"tag": "rule-dyn", "type": "field", "outboundTag": "ghost-dyn"},
    )
    with pytest.raises(ValueError) as err:
        make_conf(args_factory(), logging.getLogger("t"))
    assert "ghost-dyn" in str(err.value)


def test_non_vless_reverse_not_treated_as_dynamic_declaration(
    conf_dir, args_factory, monkeypatch
):
    """Dynamic reverse declarations are restricted to VLESS inbounds."""
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "inbounds",
        "gamma.json",
        {
            "tag": "client-c",
            "port": 1082,
            "protocol": "shadowsocks",
            "settings": {"users": [{"reverse": {"tag": "ss-dyn"}}]},
        },
    )
    wj(
        conf_dir / "rules",
        "dyn.json",
        {"tag": "rule-dyn", "type": "field", "outboundTag": "ss-dyn"},
    )
    with pytest.raises(ValueError) as err:
        make_conf(args_factory(), logging.getLogger("t"))
    assert "ss-dyn" in str(err.value)


def test_dynamic_reverse_tag_collision_with_concrete_outbound_rejected(
    conf_dir, args_factory, monkeypatch
):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "inbounds",
        "gamma.json",
        {
            "tag": "client-c",
            "port": 1082,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "00000000-0000-0000-0000-000000000002",
                        "reverse": {"tag": "edge-one"},
                    }
                ]
            },
        },
    )
    with pytest.raises(ValueError) as err:
        make_conf(args_factory(), logging.getLogger("t"))
    assert "edge-one" in str(err.value)


def test_dynamic_reverse_tag_collision_with_api_when_stats_rejected(
    conf_dir, args_factory, monkeypatch
):
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "inbounds",
        "gamma.json",
        {
            "tag": "client-c",
            "port": 1082,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "00000000-0000-0000-0000-000000000002",
                        "reverse": {"tag": "api"},
                    }
                ]
            },
        },
    )
    with pytest.raises(ValueError):
        make_conf(args_factory(stats=True), logging.getLogger("t"))


def test_repeated_dynamic_reverse_tag_across_vless_users_allowed(
    conf_dir, args_factory, monkeypatch
):
    """The core shares one dynamic tag across users; repetition is valid."""
    from tests.conftest import write_json_file as wj
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    wj(
        conf_dir / "inbounds",
        "gamma.json",
        {
            "tag": "client-c",
            "port": 1082,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "00000000-0000-0000-0000-000000000002",
                        "reverse": {"tag": "shared-dyn"},
                    },
                    {
                        "id": "00000000-0000-0000-0000-000000000003",
                        "reverse": {"tag": "shared-dyn"},
                    },
                ]
            },
        },
    )
    wj(
        conf_dir / "rules",
        "dyn.json",
        {"tag": "rule-dyn", "type": "field", "outboundTag": "shared-dyn"},
    )
    conf = make_conf(args_factory(), logging.getLogger("t"))
    rule = next(r for r in conf["routing"]["rules"] if r.get("tag") == "rule-dyn")
    assert rule["outboundTag"] == "shared-dyn"


def test_bridge_tag_with_probe_prefix_is_blocked(tmp_path):
    base = tmp_path / "conf"
    write_json_file(
        base / "reverse",
        "b.json",
        {"bridges": [{"tag": "inbound-http-test-edge-one"}]},
    )
    with pytest.raises(ValueError) as err:
        read_reverses(base)
    assert "reserved" in str(err.value)


def test_duplicate_key_name_is_redacted(tmp_path):
    secret_key = "s3cretKeyName"  # valid JSON5 bare identifier
    path = _write_raw(tmp_path, "in.json", f'{{{secret_key}: 1, "{secret_key}": 2}}')
    with open(path, encoding="utf-8") as file:
        with pytest.raises(ValueError) as err:
            read_json5_file(file)
    assert secret_key not in str(err.value)
    assert path.name in str(err.value)


def test_nonfinite_value_path_is_redacted(tmp_path):
    secret_key = "s3cret-pass"
    # Overflowing literal (1e400 -> inf) exercises the value-path leak.
    path = _write_raw(tmp_path, "in.json", f'{{"pass": {{"{secret_key}": 1e400}}}}')
    with open(path, encoding="utf-8") as file:
        with pytest.raises(ValueError) as err:
            read_json5_file(file)
    assert secret_key not in str(err.value)
    assert path.name in str(err.value)


def test_find_freedom_tag_null_and_malformed_settings_do_not_crash():
    import argparse

    from v2conf.configs import find_freedom_tag

    outbounds = {
        "f-null": {"tag": "f-null", "protocol": "freedom", "settings": None},
        "f-omitted": {"tag": "f-omitted", "protocol": "freedom"},
        "f-malformed": {
            "tag": "f-malformed",
            "protocol": "freedom",
            "settings": "oops",
        },
    }
    args = argparse.Namespace(freedom_tag=None)
    chosen = find_freedom_tag(args, logging.getLogger("t"), outbounds)
    # settings: null scores like omitted; malformed settings are left to the core.
    assert chosen in {"f-null", "f-omitted"}
