#! /usr/bin/env python3.9

"""
This module is used for reading and writing configuration files.

GitHub: https://github.com/Mahyar24/V2Conf
Mahyar@Mahyar24.com, Sun Nov 13 2022
"""

import argparse
import io
import json
import logging
import math
import random
import re
import secrets
import socket
from pathlib import Path
from typing import Any, Iterator, Optional, Union

import json5

from .exclude import make_ip_rule

PROBE_INBOUND_PREFIX = "inbound-http-test-"

# Position-bearing JSON5 parse errors look like "<string>:<line> ... column <col>";
# only the position is surfaced, never the offending input text.
_POSITION_PATTERN = re.compile(r"<string>:(\d+).*?column (\d+)")


class _UnsafeValueError(ValueError):
    """Internal marker whose message is safe to surface to users."""


def _reject_constant(constant: str):
    raise _UnsafeValueError(f"non-finite number {constant!r} is not allowed")


def _reject_non_finite(value) -> None:
    # Key names and value paths are redacted: they can carry secrets.
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _UnsafeValueError("non-finite number is not allowed")
    elif isinstance(value, dict):
        for item in value.values():
            _reject_non_finite(item)
    elif isinstance(value, list):
        for item in value:
            _reject_non_finite(item)


def _syntax_error_message(label: str, err: ValueError) -> str:
    message = str(err)
    match = _POSITION_PATTERN.search(message)
    if match:
        return (
            f"{label}: invalid JSON5 at line {match.group(1)}, column {match.group(2)}"
        )
    if message.startswith("Duplicate key"):
        # Duplicate key names are redacted (can carry secrets); position is
        # not available for this error class.
        return f"{label}: duplicate object key"
    return f"{label}: invalid JSON5 content"


def read_json5_file(file: io.TextIOWrapper) -> dict:
    """
    Reading JSON5 files as a JSON object. Duplicate object keys and
    non-finite numbers (including overflow) are rejected; errors carry the
    file name and a parse position, never the full input text.
    """
    name = getattr(file, "name", None)
    label = str(name) if name else "<input>"
    try:
        data = json5.load(
            file, allow_duplicate_keys=False, parse_constant=_reject_constant
        )
    except _UnsafeValueError as err:
        raise ValueError(f"{label}: {err}") from None
    except ValueError as err:
        raise ValueError(_syntax_error_message(label, err)) from None
    if not isinstance(data, dict):
        raise ValueError(f"{label}: expected a JSON object, got {type(data).__name__}")
    try:
        _reject_non_finite(data)
    except _UnsafeValueError as err:
        raise ValueError(f"{label}: {err}") from None
    return data


def _load_config(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as file:
        return read_json5_file(file)


def _require_tag(data: dict, path: Path) -> str:
    """
    Legacy per-file `tag` requirement: missing tags keep the friendly
    KeyError semantics; present tags must be non-blank strings.
    """
    try:
        tag = data["tag"]
    except KeyError as err:
        raise KeyError(f"Tag not found in {path.name!r}") from err
    if not isinstance(tag, str) or not tag.strip():
        raise ValueError(f"{path.name!r}: 'tag' must be a non-blank string")
    return tag


def _require_protocol(data: dict, path: Path, kind: str) -> str:
    protocol = data.get("protocol")
    if not isinstance(protocol, str) or not protocol.strip():
        raise ValueError(f"{path.name!r}: {kind} 'protocol' is required")
    return protocol


def find_n_unused_port(num: int, banned_ports: Optional[set[int]] = None) -> list[int]:
    """
    Find n unique unused TCP ports and return them as a list.
    Candidate sockets are held until the allocation ends so the operating
    system cannot hand the same port out twice within one allocation;
    banned ports are never returned and failures roll back cleanly.
    """
    if num < 0:
        raise ValueError("Number of ports must not be negative")
    banned = banned_ports or set()
    sockets: list[socket.socket] = []
    ports: set[int] = set()
    max_attempts = num * 100 + 100
    attempts = 0
    try:
        while len(ports) < num and attempts < max_attempts:
            attempts += 1
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind(("127.0.0.1", 0))
            except OSError:
                sock.close()
                continue
            sockets.append(sock)
            port = sock.getsockname()[1]
            if port not in banned:
                ports.add(port)
        if len(ports) < num:
            raise RuntimeError(f"Could not find {num} unused ports")
    finally:
        for sock in sockets:
            sock.close()

    return list(ports)


def make_http_inbounds(
    outbound_tags: list[str], banned_ports: set[int], logger: logging.Logger
) -> list[dict]:
    """
    For every outbound, create an HTTP inbound for examining the performance.
    Banning used ports in inbounds. Probe credentials live under
    `settings.accounts`, the location current cores actually read.
    """
    http_inbounds = []

    ports = find_n_unused_port(len(outbound_tags), banned_ports)

    for port, outbound_tag in zip(ports, outbound_tags):
        http_inbounds.append(
            {
                "port": port,
                "listen": "127.0.0.1",
                "protocol": "http",
                "settings": {
                    "accounts": [
                        {
                            "user": secrets.token_urlsafe(16),
                            "pass": secrets.token_urlsafe(16),
                        }
                    ]
                },
                "tag": f"{PROBE_INBOUND_PREFIX}{outbound_tag}",
            }
        )
        logger.info(f"HTTP proxy created '127.0.0.1:{port}' for {outbound_tag!r}")

    return http_inbounds


def _parse_known_ports(port) -> set[int]:
    """
    Extract known numeric TCP port numbers from an inbound `port` field.
    Integer, numeric-string, comma-separated and range forms are understood;
    env/no-port forms (e.g. '$PORT', unix sockets) yield nothing and the
    original value is never rewritten.
    """
    if port is None or isinstance(port, bool):
        return set()
    if isinstance(port, int):
        return {port} if 0 < port <= 65535 else set()
    if not isinstance(port, str):
        return set()
    ports: set[int] = set()
    for part in port.split(","):
        part = part.strip()
        if re.fullmatch(r"\d+-\d+", part):
            low, high = (int(value) for value in part.split("-"))
            if 0 < low <= high <= 65535:
                ports.update(range(low, high + 1))
        elif part.isdigit():
            value = int(part)
            if 0 < value <= 65535:
                ports.add(value)
    return ports


def _used_inbound_ports(inbounds: dict[str, dict]) -> set[int]:
    used: set[int] = set()
    for inbound in inbounds.values():
        used |= _parse_known_ports(inbound.get("port"))
    return used


def read_inbounds(path: Path) -> dict[str, dict]:
    """
    Reading inbounds from the path.
    """
    inbounds_path = path / "inbounds"

    if not inbounds_path.is_dir():
        raise ValueError("Inbounds directory not found!")

    inbounds: dict[str, dict] = {}
    for config in inbounds_path.glob("*.json"):
        data = _load_config(config)
        tag = _require_tag(data, config)

        if tag.startswith(PROBE_INBOUND_PREFIX):
            raise ValueError(
                f"'inbound-http-test-*' is reserved for internal use. "
                f"Change the tag in {config.name!r}"
            )

        if tag in inbounds:
            raise ValueError(
                f"Duplicated tags; {tag!r} already exist! Change the tag in {config.name!r}"
            )

        _require_protocol(data, config, "inbound")
        inbounds[tag] = data

    if len(inbounds) < 1:
        raise ValueError("No inbound config found!")

    return inbounds


def read_outbounds(path: Path) -> dict[str, dict]:
    """
    Reading outbounds from the path. At least one freedom outbound is required.
    """
    outbounds_path = path / "outbounds"

    if not outbounds_path.is_dir():
        raise ValueError("Outbounds directory not found!")

    outbounds: dict[str, dict] = {}
    check_freedom = False
    for config in outbounds_path.glob("*.json"):
        data = _load_config(config)
        tag = _require_tag(data, config)

        if tag in outbounds:
            raise ValueError(
                f"Duplicated tags; {tag!r} already exist! Change the tag in {config.name!r}"
            )

        protocol = _require_protocol(data, config, "outbound")
        if protocol.lower() == "freedom":
            check_freedom = True
        outbounds[tag] = data

    if not check_freedom:
        raise ValueError("Freedom outbound not found!")

    return outbounds


def read_rules(path: Path) -> dict[str, dict]:
    """
    Reading rules from the path. Per-file `tag` is still required by the
    legacy V2Conf API; rule fields are never rewritten.
    """
    rules_path = path / "rules"

    if not rules_path.is_dir():
        raise ValueError("Rules directory not found!")

    rules: dict[str, dict] = {}
    for config in rules_path.glob("*.json"):
        data = _load_config(config)
        tag = _require_tag(data, config)

        if tag in rules:
            raise ValueError(
                f"Duplicated tags; {tag!r} already exist! Change the tag in {config.name!r}"
            )

        rules[tag] = data

    return rules


def _reverse_entry_tag(entry, source_name: str, kind: str) -> str:
    if not isinstance(entry, dict):
        raise ValueError(f"{source_name!r}: reverse {kind} entries must be objects")
    try:
        tag = entry["tag"]
    except KeyError as err:
        raise KeyError(f"Tag not found in {source_name!r}") from err
    if not isinstance(tag, str) or not tag.strip():
        raise ValueError(
            f"{source_name!r}: reverse {kind} 'tag' must be a non-blank string"
        )
    return tag


def read_reverses(path: Path) -> tuple[dict[str, list[dict]], list[str]]:
    """
    Reading reverse configs from the path. Portals belong to the outbound
    namespace, bridges to the inbound namespace; cross-namespace name sharing
    is not automatically invalid.
    """
    reverse_path = path / "reverse"

    portals: list[dict] = []
    bridges: list[dict] = []
    portal_tags: list[str] = []
    bridge_tags: list[str] = []

    reverse_conf: dict[str, list[dict]] = {}

    if not reverse_path.is_dir():
        return reverse_conf, []

    for config in reverse_path.glob("*.json"):
        data = _load_config(config)

        data_portals = data.get("portals", [])
        data_bridges = data.get("bridges", [])
        if not isinstance(data_portals, list) or not isinstance(data_bridges, list):
            raise ValueError(f"{config.name!r}: 'portals' and 'bridges' must be arrays")

        if not data_portals and not data_bridges:
            raise ValueError(f"No portals or bridges found in {config.name!r}")

        portals.extend(data_portals)
        bridges.extend(data_bridges)

        for portal in data_portals:
            tag = _reverse_entry_tag(portal, config.name, "portal")
            if tag in portal_tags:
                raise ValueError(
                    f"Duplicated portal tags; {tag!r} already exist!"
                    f" Change the tag in {config.name!r}"
                )
            portal_tags.append(tag)

        for bridge in data_bridges:
            tag = _reverse_entry_tag(bridge, config.name, "bridge")
            if tag.startswith(PROBE_INBOUND_PREFIX):
                raise ValueError(
                    f"'inbound-http-test-*' is reserved for internal use. "
                    f"Change the bridge tag in {config.name!r}"
                )
            if tag in bridge_tags:
                raise ValueError(
                    f"Duplicated bridge tags; {tag!r} already exist!"
                    f" Change the tag in {config.name!r}"
                )
            bridge_tags.append(tag)

    if portals:
        reverse_conf["portals"] = portals
    if bridges:
        reverse_conf["bridges"] = bridges

    return reverse_conf, portal_tags


def _freedom_guess_score(outbound: dict) -> int:
    # `settings: null` scores like omitted settings; malformed settings are
    # left to the core's diagnosis instead of calling len() here.
    settings = outbound.get("settings")
    if settings is None:
        return -1
    if isinstance(settings, dict):
        return len(settings)
    return 0


def find_freedom_tag(
    args: argparse.Namespace, logger: logging.Logger, outbounds: dict[str, dict]
) -> str:
    """
    Find the tag of the freedom outbound. Protocol IDs are matched
    case-insensitively.
    """
    freedom_outbounds = {
        k: v
        for k, v in outbounds.items()
        if str(v.get("protocol", "")).lower() == "freedom"
    }

    if args.freedom_tag:
        # Check if the freedom tag is valid.
        if args.freedom_tag in freedom_outbounds.keys():
            return args.freedom_tag
        raise ValueError(
            f"{args.freedom_tag!r} is not found in freedom protocols outbounds!"
        )

    # Guessing the correct freedom tag.
    # We suppose the right one is the one without `settings` field -
    # or with minimum keys in the `settings` field.
    freedom_tag = min(
        freedom_outbounds,
        key=lambda k: _freedom_guess_score(freedom_outbounds[k]),
    )
    logger.warning(
        f"No freedom tag specified, guessing the correct one to be {freedom_tag!r}"
    )
    return freedom_tag


def _dynamic_reverse_tags(inbounds: dict[str, dict]) -> set[str]:
    """
    VLESS inbound users may declare `reverse: {"tag": ...}` (the form Xray
    reads); the tag registers a dynamic outbound at runtime and route targets
    may reference it. Restricted to VLESS inbounds and the known
    `settings.clients`/`settings.users` locations. The same tag repeated
    across users is allowed because the core shares it.
    """
    tags: set[str] = set()
    for inbound in inbounds.values():
        if str(inbound.get("protocol", "")).lower() != "vless":
            continue
        settings = inbound.get("settings")
        if not isinstance(settings, dict):
            continue
        for users_key in ("clients", "users"):
            users = settings.get(users_key)
            if isinstance(users, dict):
                users = [users]
            if not isinstance(users, list):
                continue
            for user in users:
                if not isinstance(user, dict):
                    continue
                reverse = user.get("reverse")
                if not isinstance(reverse, dict):
                    continue
                tag = reverse.get("tag")
                if isinstance(tag, str) and tag.strip():
                    tags.add(tag)
    return tags


def _chain_targets(outbound: dict) -> list[str]:
    """
    Known chaining locations: `streamSettings.sockopt.dialerProxy` and the
    legacy `proxySettings.tag`. Arbitrary fields are not walked.
    """
    targets: list[str] = []
    stream_settings = outbound.get("streamSettings")
    if isinstance(stream_settings, dict):
        sockopt = stream_settings.get("sockopt")
        if isinstance(sockopt, dict):
            dialer_proxy = sockopt.get("dialerProxy")
            if isinstance(dialer_proxy, str) and dialer_proxy.strip():
                targets.append(dialer_proxy)
    proxy_settings = outbound.get("proxySettings")
    if isinstance(proxy_settings, dict):
        tag = proxy_settings.get("tag")
        if isinstance(tag, str) and tag.strip():
            targets.append(tag)
    return targets


def _validate_outbound_references(
    outbounds: dict[str, dict], known_tags: set[str]
) -> None:
    """
    Validate known chaining targets against the outbound namespace and reject
    self/cycles with a clear error (directed DFS).
    """
    graph: dict[str, list[str]] = {}
    for tag, outbound in outbounds.items():
        for target in _chain_targets(outbound):
            if target not in known_tags:
                raise ValueError(
                    f"Outbound {tag!r} chains to unknown outbound tag {target!r}"
                )
            graph.setdefault(tag, []).append(target)

    white, gray, black = 0, 1, 2
    color: dict[str, int] = {}
    for start in graph:
        if color.get(start, white) != white:
            continue
        color[start] = gray
        stack: list[tuple[str, Iterator[str]]] = []
        stack.append((start, iter(graph.get(start, []))))
        while stack:
            node, children = stack[-1]
            advanced = False
            for child in children:
                child_color = color.get(child, white)
                if child_color == white:
                    color[child] = gray
                    stack.append((child, iter(graph.get(child, []))))
                    advanced = True
                    break
                if child_color == gray:
                    raise ValueError(
                        f"Outbound chaining cycle detected at {child!r}; "
                        "chained outbounds must not loop back into themselves"
                    )
            if not advanced:
                color[node] = black
                stack.pop()


def _inbound_tag_parts(value) -> Optional[list[str]]:
    """
    Normalize a rule `inboundTag` for analysis only (string, CSV string or
    list of strings). Raw rule fields are never mutated.
    """
    if isinstance(value, str):
        return [part for part in value.split(",") if part]
    if isinstance(value, list):
        if all(isinstance(part, str) and part for part in value):
            return list(value)
        return None
    return None


def _validate_user_rules(rules: dict[str, dict], known_outbound_tags: set[str]) -> None:
    for rule_tag, rule in rules.items():
        if "balancerTag" in rule and "outboundTag" in rule:
            raise ValueError(
                f"Rule {rule_tag!r} sets both 'outboundTag' and 'balancerTag'; "
                "pick exactly one target"
            )
        if "balancerTag" in rule:
            raise ValueError(
                f"Rule {rule_tag!r} references balancer {rule['balancerTag']!r}, "
                "but no balancers are configured in the current V2Conf layout; "
                "use 'outboundTag' instead"
            )
        if "outboundTag" in rule:
            target = rule["outboundTag"]
            if not isinstance(target, str) or not target.strip():
                raise ValueError(
                    f"Rule {rule_tag!r}: 'outboundTag' must be a non-blank string"
                )
            if target not in known_outbound_tags:
                raise ValueError(
                    f"Rule {rule_tag!r} routes to unknown outbound tag {target!r}"
                )
        if "inboundTag" in rule and _inbound_tag_parts(rule["inboundTag"]) is None:
            raise ValueError(
                f"Rule {rule_tag!r}: 'inboundTag' must be a string or a list of strings"
            )


def _designated_inbounds(rules: list[dict]) -> set[str]:
    """
    Inbounds fully covered by unconditional user rules (only inboundTag,
    outboundTag and type). A rule carrying any other filter key, unknown keys
    included, does NOT designate its inbounds: unmatched traffic on those
    inbounds must still reach the selected outbound. The legacy per-file
    `tag` identifier is not a core filter field and does not disqualify.
    """
    designated: set[str] = set()
    for rule in rules:
        if rule.get("type") != "field":
            continue
        if "outboundTag" not in rule or "inboundTag" not in rule:
            continue
        if set(rule) - {"type", "inboundTag", "outboundTag", "tag"}:
            continue
        parts = _inbound_tag_parts(rule["inboundTag"])
        if parts is None:
            continue
        designated.update(parts)
    return designated


def _make_rules_from_snapshot(
    user_rules: list[dict],
    logger: logging.Logger,
    *,
    geoip: bool,
    county_code: str,
    http_inbounds: list[dict],
    inbound_tags: list[str],
    freedom_outbound_tag: str,
    outbound: str,
) -> list[dict]:
    """
    Build the routing rules from a user-rule snapshot. Order: generated probe
    rules, user rules (discovery order, unmutated), the domestic exclusion
    rule when non-empty, then the selected fallback.
    """
    logger.info(f"Read {len(user_rules)} rules")

    # Rules for routing http probes to their corresponding outbounds.
    # They come first so internal traffic never hits user or geo rules.
    rules: list[dict] = []
    for http_inbound in http_inbounds:
        probe_tag = http_inbound["tag"]
        rules.append(
            {
                "inboundTag": [probe_tag],
                "outboundTag": probe_tag.removeprefix(PROBE_INBOUND_PREFIX),
                "type": "field",
            }
        )

    rules.extend(user_rules)

    # Rules for excluding domestic IPs.
    if geoip:
        ip_rule: dict[str, Union[str, list[str]]] = {
            "type": "field",
            "outboundTag": freedom_outbound_tag,
            "ip": [f"geoip:{county_code.lower()}"],
        }
        logger.info(f"'geoip:{county_code.lower()}' going to {freedom_outbound_tag!r}")
    else:
        ip_rule = make_ip_rule(county_code, freedom_outbound_tag, logger)
        logger.info(f"Excluding {len(ip_rule['ip'])} IPs for {county_code!r}")

    # If downloading IPs from the internet failed, we must not
    # create a rule with empty list; otherwise v2ray will crash.
    # The rule stays global: hard-priority probe/API rules already isolate
    # internal traffic, and the previous geo priority applied to
    # reverse-bridge traffic too.
    if ip_rule["ip"]:
        rules.append(ip_rule)

    # Fallback for inbounds not matched unconditionally by a user rule.
    designated_inbounds = _designated_inbounds(user_rules)
    if designated_inbounds:
        logger.warning(f"Already designated inbounds: {sorted(designated_inbounds)}")
    remaining_inbounds = [tag for tag in inbound_tags if tag not in designated_inbounds]
    if remaining_inbounds:
        logger.info(f"Using {outbound!r} as main outbound")
        rules.append(
            {
                "inboundTag": remaining_inbounds,
                "outboundTag": outbound,
                "type": "field",
            }
        )

    return rules


def make_rules(
    path: Path,
    logger: logging.Logger,
    *,
    geoip: bool,
    county_code: str,
    http_inbounds: list[dict],
    inbound_tags: list[str],
    freedom_outbound_tag: str,
    outbound: str,
) -> list[dict]:
    """
    Make rules for the configuration file.
    Order: generated probe rules, user rules (discovery order, unmutated),
    the domestic exclusion rule when non-empty, then the selected fallback.
    """
    user_rules = list(read_rules(path).values())
    return _make_rules_from_snapshot(
        user_rules,
        logger,
        geoip=geoip,
        county_code=county_code,
        http_inbounds=http_inbounds,
        inbound_tags=inbound_tags,
        freedom_outbound_tag=freedom_outbound_tag,
        outbound=outbound,
    )


def _make_conf_with_tag(
    args: argparse.Namespace,
    logger: logging.Logger,
    outbound_tag: Optional[str] = None,
) -> tuple[dict, str]:
    """
    Build the configuration and report the outbound actually selected for it.
    Cold start picks a random non-backup candidate when no explicit tag is
    given; an explicit tag is honored even when it is a backup.
    """
    inbounds = read_inbounds(args.path_conf_dir)
    logger.info(f"Read {len(inbounds)} inbounds")
    inbounds_used_ports = _used_inbound_ports(inbounds)

    outbounds = read_outbounds(args.path_conf_dir)
    reverses_conf, portal_tags = read_reverses(args.path_conf_dir)

    if reverses_conf:
        # Adding logger info for reverses, but maybe portals or bridges keys are non-existent.
        num_portals = len(reverses_conf.get("portals", []))
        num_bridges = len(reverses_conf.get("bridges", []))
        logger.info(
            f"Read reverses, {num_bridges} bridges and {num_portals} portals found"
        )

    # Namespace collision checks: portals are outbound-namespace, bridges are
    # inbound-namespace, and `api` belongs to both when stats are enabled.
    bridge_tags = {entry["tag"] for entry in reverses_conf.get("bridges", [])}
    bridge_duplicates = bridge_tags & set(inbounds)
    if bridge_duplicates:
        raise ValueError(
            f"Duplicated inbound tags found (reverse bridges): {sorted(bridge_duplicates)!r}"
        )

    dynamic_tags = _dynamic_reverse_tags(inbounds)
    concrete_outbound_tags = set(outbounds) | set(portal_tags)
    dynamic_collisions = dynamic_tags & (
        concrete_outbound_tags | ({"api"} if args.stats else set())
    )
    if dynamic_collisions:
        raise ValueError(
            "VLESS dynamic reverse tags collide with concrete outbound tags: "
            f"{sorted(dynamic_collisions)!r}"
        )
    known_outbound_tags = concrete_outbound_tags | dynamic_tags

    if args.stats:
        known_outbound_tags.add("api")
        reserved_hits = (
            set(inbounds) | set(outbounds) | set(portal_tags) | bridge_tags
        ) & {"api"}
        if reserved_hits:
            raise ValueError("Tag 'api' is reserved for the stats API; rename it")

    if args.stats and args.stats_port in inbounds_used_ports:
        raise ValueError(
            f"Stats port {args.stats_port!r} already used by another inbound!"
        )

    _validate_outbound_references(outbounds, known_outbound_tags)
    # Read user rules once into a snapshot shared by validation and building.
    user_rules = read_rules(args.path_conf_dir)
    _validate_user_rules(user_rules, known_outbound_tags)

    # We should only make http inbounds for the outbounds that are not freedom or blackhole.
    # Protocol IDs are matched case-insensitively.
    vpn_outbounds = [
        k
        for k, v in outbounds.items()
        if str(v["protocol"]).lower() not in ("freedom", "blackhole")
    ]
    # Check to see if any portal tags collide with evaluated outbounds.
    if portal_tags:
        duplicates = sorted(set(portal_tags) & set(outbounds))
        if duplicates:
            raise ValueError(f"Duplicated outbound tags found: {duplicates!r}")
        vpn_outbounds.extend(portal_tags)

    if args.backup_outbounds:
        for backup in args.backup_outbounds:
            if backup not in vpn_outbounds:
                raise ValueError(
                    f"{backup!r} is not found in vpn outbounds! "
                    "Please specify a valid backup outbound tag."
                )

    # Explicit non-backup membership, not count subtraction: duplicated
    # backup arguments must not create phantom shortages, and a single
    # primary must work (including after M2 isolation).
    primary_candidates = [
        tag for tag in vpn_outbounds if tag not in args.backup_outbounds
    ]
    if not primary_candidates:
        raise ValueError("At least one non-backup (primary) outbound is required!")

    if outbound_tag is not None and outbound_tag not in vpn_outbounds:
        raise ValueError(
            f"{outbound_tag!r} is not found in vpn outbounds! "
            "Please specify a valid outbound tag."
        )

    # If nothing is specified for `outbound_tag`, route all traffic
    # to a random non-backup vpn outbound. (Cold start), Otherwise, route
    # all traffic to the specified (best) outbound.
    if outbound_tag is None:
        outbound_tag = random.choice(primary_candidates)
        logger.info(
            f"Cold start, routing all traffic to a random vpn outbound {outbound_tag!r}"
        )

    logger.info(
        f"Read {len(outbounds)} outbounds, {len(vpn_outbounds)} vpn outbounds,"
        f" {len(args.backup_outbounds)} backup outbounds"
    )

    freedom = find_freedom_tag(args, logger, outbounds)

    banned_ports = inbounds_used_ports | ({args.stats_port} if args.stats else set())
    http_inbounds = make_http_inbounds(vpn_outbounds, banned_ports, logger)

    rules = _make_rules_from_snapshot(
        list(user_rules.values()),
        logger,
        geoip=not args.no_geoip,
        county_code=args.country_code,
        http_inbounds=http_inbounds,
        inbound_tags=list(inbounds.keys()),
        freedom_outbound_tag=freedom,
        outbound=outbound_tag,
    )

    conf: dict[str, Any] = {
        "log": {"loglevel": args.log_level},
        "inbounds": list(inbounds.values()) + http_inbounds,
        "outbounds": list(outbounds.values()),
        # 'UseIPv4' is not an effective routing strategy; emit 'AsIs' explicitly.
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
    if reverses_conf:
        conf = conf | {"reverse": reverses_conf}

    if args.stats:
        conf["stats"] = {}
        stats_users_cond = args.users_only or (not args.sys_only)
        stats_sys_cond = args.sys_only or (not args.users_only)
        conf["policy"] = {
            "levels": {
                "0": {
                    "statsUserUplink": stats_users_cond,
                    "statsUserDownlink": stats_users_cond,
                }
            },
            "system": {
                "statsInboundUplink": stats_sys_cond,
                "statsInboundDownlink": stats_sys_cond,
                "statsOutboundUplink": stats_sys_cond,
                "statsOutboundDownlink": stats_sys_cond,
            },
        }
        conf["api"] = {
            "services": ["HandlerService", "LoggerService", "StatsService"],
            "tag": "api",
        }
        conf["inbounds"].append(
            {
                "listen": "127.0.0.1",
                "port": args.stats_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
                "tag": "api",
                "sniffing": None,
            },
        )
        # The API rule goes first: internal traffic must never hit user or geo rules.
        conf["routing"]["rules"].insert(
            0, {"inboundTag": ["api"], "outboundTag": "api", "type": "field"}
        )

    return conf, outbound_tag


def make_conf(
    args: argparse.Namespace,
    logger: logging.Logger,
    outbound_tag: Optional[str] = None,
) -> dict:
    """
    Make a new configuration file. Side-effect free with respect to the
    active configuration file; returns the generated config.
    """
    conf, _chosen_tag = _make_conf_with_tag(args, logger, outbound_tag)
    return conf


def write_conf(path: Path, conf: dict) -> None:
    """
    Rewrite the configuration file.
    """
    with open(path, "w", encoding="utf-8") as file:
        json.dump(conf, file, indent=4)
