"""Installed distributions must satisfy the declared security floors.

The floors mirror pyproject.toml and exist so installs into existing
environments cannot silently keep versions with known advisories (aiohttp
3.12.14, requests 2.32.4, certifi 2025.7.14, idna 3.10, urllib3 2.5.0).
Comparison is component-wise on the leading numeric parts of the version.
"""

from importlib.metadata import version

import pytest

# (distribution, inclusive minimum, exclusive maximum or None)
SECURITY_FLOORS = (
    ("aiohttp", (3, 14, 5), None),
    ("requests", (2, 34, 2), None),
    ("certifi", (2026, 10, 18), None),
    ("idna", (3, 15), (4,)),
    ("urllib3", (2, 8, 0), (3,)),
)


def _version_tuple(value: str) -> tuple[int, ...]:
    """Leading numeric components of a dotted version, for floor comparison."""
    components = []
    for part in value.split("."):
        digits = ""
        for char in part:
            if not char.isdigit():
                break
            digits += char
        if not digits:
            break
        components.append(int(digits))
    return tuple(components)


@pytest.mark.parametrize(("name", "floor", "ceiling"), SECURITY_FLOORS)
def test_installed_version_meets_declared_security_floor(
    name: str, floor: tuple[int, ...], ceiling: tuple[int, ...] | None
) -> None:
    installed = _version_tuple(version(name))
    assert installed >= floor, f"{name} {installed} is below the declared floor {floor}"
    if ceiling is not None:
        assert installed < ceiling, (
            f"{name} {installed} is not below the ceiling {ceiling}"
        )
