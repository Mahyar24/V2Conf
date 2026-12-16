"""C3 regressions: routing rule precedence, designation, and isolation."""

import logging

from tests.conftest import write_json_file

PREFIX = "inbound-http-test-"


def _probe_rule_targets(conf: dict) -> set:
    """outboundTags of generated probe rules (inboundTag is a list)."""
    targets = set()
    for rule in conf["routing"]["rules"]:
        inbound = rule.get("inboundTag")
        if isinstance(inbound, list) and inbound and str(inbound[0]).startswith(PREFIX):
            targets.add(rule["outboundTag"])
    return targets


def _generated_fallbacks(rules: list, tag: str) -> list:
    """Generated (non-probe) rules routing to `tag`."""
    result = []
    for rule in rules:
        if rule.get("outboundTag") != tag:
            continue
        inbound = rule.get("inboundTag")
        if isinstance(inbound, list) and inbound and str(inbound[0]).startswith(PREFIX):
            continue
        result.append(rule)
    return result


def _logger():
    return logging.getLogger("v2conf-tests-precedence")


def test_generated_rules_come_before_user_rules(conf_dir, args_factory, monkeypatch):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf = make_conf(args_factory(), _logger())
    rules = conf["routing"]["rules"]
    user_tags = [r.get("tag") for r in rules if r.get("tag")]
    first_user_index = rules.index(
        next(r for r in rules if r.get("tag") == "rule-local")
    )
    probe_rules = [
        r for r in rules[:first_user_index] if PREFIX in str(r.get("inboundTag"))
    ]
    assert probe_rules, "probe rules must precede user rules"
    assert user_tags == ["rule-local"]


def test_api_rule_is_first_when_stats_enabled(conf_dir, args_factory, monkeypatch):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf = make_conf(args_factory(stats=True), _logger())
    rules = conf["routing"]["rules"]
    assert rules[0] == {"inboundTag": ["api"], "outboundTag": "api", "type": "field"}
    # internal traffic rules still precede user rules
    first_user_index = next(
        i for i, r in enumerate(rules) if r.get("tag") == "rule-local"
    )
    assert all(
        PREFIX in str(r.get("inboundTag")) or r.get("outboundTag") == "api"
        for r in rules[:first_user_index]
    )


def test_domestic_rule_follows_user_rules_and_stays_unscoped(
    conf_dir, args_factory, monkeypatch
):
    """First-match order: probe rules, user rules, then the domestic rule.
    The domestic rule is NOT narrowed to ordinary user inbounds: hard-priority
    probe/API rules already isolate internals, and previous geo priority
    applied to reverse-bridge traffic too."""
    from v2conf.configs import make_conf

    monkeypatch.setattr(
        "v2conf.exclude.get_ips", lambda code, logger: ["198.51.100.0/24"]
    )
    conf = make_conf(args_factory(no_geoip=True), _logger())
    rules = conf["routing"]["rules"]
    domestic = next(
        r
        for r in rules
        if isinstance(r.get("ip"), list)
        and any(str(ip).startswith("198.51.100.0/24") for ip in r["ip"])
    )
    first_user_index = next(
        i for i, r in enumerate(rules) if r.get("tag") == "rule-local"
    )
    assert rules.index(domestic) > first_user_index
    # unscoped: bridge/DNS and other flows keep the previous geo priority
    assert "inboundTag" not in domestic


def test_domestic_rule_still_covers_reverse_bridge_traffic(
    conf_dir, args_factory, monkeypatch
):
    """With a reverse bridge present, the global domestic rule still applies
    to bridge traffic (no narrowing to user inbounds); no geo resolution is
    forced here - structure is asserted only."""
    from v2conf.configs import make_conf

    monkeypatch.setattr(
        "v2conf.exclude.get_ips", lambda code, logger: ["198.51.100.0/24"]
    )
    write_json_file(
        conf_dir / "reverse",
        "bridge.json",
        {"bridges": [{"tag": "bridge-out"}]},
    )
    conf = make_conf(args_factory(no_geoip=True), _logger())
    assert conf["reverse"]["bridges"] == [{"tag": "bridge-out"}]
    domestic = next(
        r
        for r in conf["routing"]["rules"]
        if isinstance(r.get("ip"), list) and r.get("outboundTag") == "direct"
    )
    assert "inboundTag" not in domestic
    # probe rules still precede it so internal traffic is isolated
    probe_indices = [
        i
        for i, r in enumerate(conf["routing"]["rules"])
        if isinstance(r.get("inboundTag"), list)
        and r["inboundTag"]
        and str(r["inboundTag"][0]).startswith(PREFIX)
    ]
    assert probe_indices
    assert min(probe_indices) < conf["routing"]["rules"].index(domestic)


def test_fallback_rule_is_last_and_covers_undesignated_inbounds(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf = make_conf(args_factory(), _logger(), outbound_tag="edge-two")
    rules = conf["routing"]["rules"]
    fallback = rules[-1]
    assert fallback["outboundTag"] == "edge-two"
    # rule-local has a domain filter, so client-a/client-b are NOT designated
    assert sorted(fallback["inboundTag"]) == ["client-a", "client-b"]


def test_unconditional_user_rule_shadows_fallback_for_its_inbounds(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    write_json_file(
        conf_dir / "rules",
        "pin-a.json",
        {
            "tag": "rule-pin-a",
            "type": "field",
            "inboundTag": ["client-a"],
            "outboundTag": "edge-one",
        },
    )
    conf = make_conf(args_factory(), _logger(), outbound_tag="edge-two")
    rules = conf["routing"]["rules"]
    # fallback now only covers client-b
    assert _generated_fallbacks(rules, "edge-two") == [
        {"inboundTag": ["client-b"], "outboundTag": "edge-two", "type": "field"}
    ]


def test_fallback_omitted_when_all_inbounds_unconditionally_designated(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    write_json_file(
        conf_dir / "rules",
        "pin-all.json",
        {
            "tag": "rule-pin-all",
            "type": "field",
            "inboundTag": ["client-a", "client-b"],
            "outboundTag": "edge-one",
        },
    )
    conf = make_conf(args_factory(), _logger(), outbound_tag="edge-two")
    rules = conf["routing"]["rules"]
    # no generated fallback to edge-two; user rule remains
    assert _generated_fallbacks(rules, "edge-two") == []


def test_csv_inbound_tag_string_designates_inbounds(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    write_json_file(
        conf_dir / "rules",
        "csv-pin.json",
        {
            "tag": "rule-csv",
            "type": "field",
            "inboundTag": "client-a,client-b",
            "outboundTag": "edge-one",
        },
    )
    conf = make_conf(args_factory(), _logger(), outbound_tag="edge-two")
    rules = conf["routing"]["rules"]
    assert _generated_fallbacks(rules, "edge-two") == []


def test_no_generated_rule_has_empty_inbound_tag(conf_dir, args_factory, monkeypatch):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf = make_conf(args_factory(stats=True), _logger(), outbound_tag="edge-one")
    for rule in conf["routing"]["rules"]:
        if "inboundTag" in rule:
            assert rule["inboundTag"], f"empty inboundTag in rule: {rule}"


def test_probe_prefix_isolates_hyphenated_tags(conf_dir, args_factory, monkeypatch):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    write_json_file(
        conf_dir / "outbounds",
        "a-edge.json",
        {
            "tag": "a-edge",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "192.0.2.40", "port": 443}]},
        },
    )
    conf = make_conf(args_factory(), _logger())
    probes = {i["tag"] for i in conf["inbounds"] if i["tag"].startswith(PREFIX)}
    assert PREFIX + "a-edge" in probes
    assert "a-edge" in _probe_rule_targets(conf)
    # the probe rule for a-edge must target exactly a-edge (not "edge")
    rule = next(
        r
        for r in conf["routing"]["rules"]
        if r.get("inboundTag") == [PREFIX + "a-edge"]
    )
    assert rule["outboundTag"] == "a-edge"


def test_direct_and_blocked_user_rules_keep_their_targets(
    conf_dir, args_factory, monkeypatch
):
    from v2conf.configs import make_conf

    monkeypatch.setattr("v2conf.exclude.get_ips", lambda code, logger: [])
    conf = make_conf(args_factory(), _logger(), outbound_tag="edge-one")
    by_tag = {r.get("tag"): r for r in conf["routing"]["rules"] if r.get("tag")}
    assert by_tag["rule-local"]["outboundTag"] == "block"
    assert by_tag["rule-local"]["domain"] == ["geosite:category-ads-all"]
