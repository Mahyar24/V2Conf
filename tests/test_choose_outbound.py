"""choose_outbound regressions: liveness beats rank, defaults, backups."""

import argparse
import logging


def _logger():
    return logging.getLogger("v2conf-tests-choose")


def _args(**overrides):
    namespace = argparse.Namespace(
        num_of_tries=2,
        use_default_when_all_down=False,
        default_outbound=None,
        backup_outbounds=(),
    )
    for key, value in overrides.items():
        setattr(namespace, key, value)
    return namespace


def test_all_down_with_flag_returns_explicit_default():
    from v2conf.__main__ import choose_outbound

    latest = {"a": (2, float("nan")), "b": (2, float("nan"))}
    chosen = choose_outbound(
        ["a", "b"],
        [latest],
        _args(use_default_when_all_down=True, default_outbound="b"),
        _logger(),
    )
    assert chosen == "b"


def test_all_down_without_flag_returns_first_ranked():
    from v2conf.__main__ import choose_outbound

    latest = {"a": (2, float("nan")), "b": (2, float("nan"))}
    chosen = choose_outbound(["b", "a"], [latest], _args(), _logger())
    assert chosen == "b"


def test_failed_route_cannot_win_over_live_option_despite_higher_rank():
    from v2conf.__main__ import choose_outbound

    # 'dead' ranks first (e.g. by EMA/penalty) but its latest attempt fully failed.
    latest = {"dead": (2, float("nan")), "live": (1, 5.0)}
    chosen = choose_outbound(["dead", "live"], [latest], _args(), _logger())
    assert chosen == "live"


def test_recovery_after_all_down():
    from v2conf.__main__ import choose_outbound

    recovered = {"a": (2, float("nan")), "b": (0, 3.0)}
    chosen = choose_outbound(["a", "b"], [recovered], _args(), _logger())
    assert chosen == "b"


def test_backup_used_only_when_all_primaries_down():
    from v2conf.__main__ import choose_outbound

    # Primary 'p1' down, backup 'bk' alive: backup wins.
    latest = {"p1": (2, float("nan")), "bk": (0, 3.0)}
    chosen = choose_outbound(
        ["p1", "bk"], [latest], _args(backup_outbounds=("bk",)), _logger()
    )
    assert chosen == "bk"

    # Primary 'p2' alive and backup alive: best-ranked live primary wins even if backup is 'faster'.
    latest = {"p1": (2, float("nan")), "p2": (1, 9.0), "bk": (0, 1.0)}
    chosen = choose_outbound(
        ["bk", "p2", "p1"], [latest], _args(backup_outbounds=("bk",)), _logger()
    )
    assert chosen == "p2"


def test_backup_ranked_first_but_all_primaries_down_picks_best_backup():
    from v2conf.__main__ import choose_outbound

    latest = {"p1": (2, float("nan")), "bk1": (1, 4.0), "bk2": (0, 2.0)}
    chosen = choose_outbound(
        ["bk2", "bk1", "p1"],
        [latest],
        _args(backup_outbounds=("bk1", "bk2")),
        _logger(),
    )
    assert chosen == "bk2"


def test_hyphenated_tags_are_handled():
    from v2conf.__main__ import choose_outbound

    latest = {"edge-one": (2, float("nan")), "edge-two": (0, 3.0)}
    chosen = choose_outbound(["edge-one", "edge-two"], [latest], _args(), _logger())
    assert chosen == "edge-two"
