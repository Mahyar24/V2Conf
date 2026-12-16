#! /usr/bin/env python3.9

"""
This module helps you find leased IP addresses of a country and make sure that when
users are trying to connect to a website in that country, they will be connected directly.

GitHub: https://github.com/Mahyar24/V2Conf
Mahyar@Mahyar24.com, Sun Nov 13 2022
"""

import ipaddress
import logging
from typing import Union

import requests


def get_ips(country_code: str, logger: logging.Logger) -> list[str]:
    """
    Get leased IPv4 prefixes of a country from RIPE Stat.
    Based on country codes (ISO 3166-1 alpha-2).
    Returns [] when the data is unavailable so the caller can deliberately
    omit the domestic rule; valid prefix values are never changed and invalid
    entries are skipped with a warning.
    """
    link = (
        f"https://stat.ripe.net/data/country-resource-list/data.json"
        f"?resource={country_code}&v4_format=prefix"
    )
    for _ in range(5):
        try:
            with requests.get(link, timeout=20) as resp:
                resp.raise_for_status()
                payload = resp.json()
        except ValueError:
            # Invalid JSON body (a 2xx response that is not JSON at all).
            logger.error(f"{link!r} did not respond with valid JSON")
            return []
        except requests.exceptions.RequestException:
            continue

        try:
            resources = payload["data"]["resources"]["ipv4"]
        except (KeyError, TypeError):
            # If API had a problem, but it responded with 2** code.
            logger.error(f"{link!r} doesn't respond on planned schema")
            return []

        if not isinstance(resources, list):
            logger.error(f"{link!r} doesn't respond on planned schema")
            return []

        prefixes: list[str] = []
        for entry in resources:
            try:
                ipaddress.ip_network(str(entry), strict=False)
            except ValueError:
                logger.warning(f"Skipping invalid IPv4 prefix {entry!r} from RIPE")
                continue
            prefixes.append(entry)

        if not prefixes:
            logger.error(
                f"RIPE returned no valid IPv4 prefixes for {country_code!r}; "
                "omitting the domestic rule"
            )
        return prefixes

    logger.error(f"Failed to connect to {link!r}")
    return []


def make_ip_rule(
    country_code: str, freedom_tag: str, logger: logging.Logger
) -> dict[str, Union[str, list[str]]]:
    """
    Make a rule to exclude IP addresses of a country.
    """
    return {
        "type": "field",
        "ip": get_ips(country_code, logger),
        "outboundTag": freedom_tag,
    }
