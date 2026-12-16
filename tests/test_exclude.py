"""L1 regressions: RIPE IP listing without network access."""

import logging

import requests

from v2conf.exclude import get_ips, make_ip_rule


class FakeResponse:
    def __init__(self, payload, status=200, raise_json=False):
        self._payload = payload
        self.status_code = status
        self._raise_json = raise_json
        self.closed = False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"status {self.status_code}")

    def json(self):
        if self._raise_json:
            raise ValueError("not json")
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True
        return False

    def close(self):
        self.closed = True


def _logger():
    return logging.getLogger("v2conf-tests-ripe")


def _patch_requests(monkeypatch, responses):
    """responses: list of FakeResponse or exceptions raised per attempt."""
    calls = {"count": 0, "closed": 0}
    seen = []

    def fake_get(url, timeout=None):
        seen.append(url)
        item = responses[min(calls["count"], len(responses) - 1)]
        calls["count"] += 1
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr("v2conf.exclude.requests.get", fake_get)
    return seen, calls


def test_get_ips_returns_validated_prefixes_unchanged(monkeypatch):
    payload = {"data": {"resources": {"ipv4": ["198.51.100.0/24", "203.0.113.0/24"]}}}
    seen, calls = _patch_requests(monkeypatch, [FakeResponse(payload)])
    result = get_ips("IR", _logger())
    assert result == ["198.51.100.0/24", "203.0.113.0/24"]
    assert calls["count"] == 1
    assert "resource=IR" in seen[0]


def test_get_ips_skips_invalid_cidrs_without_changing_valid_ones(monkeypatch, caplog):
    payload = {
        "data": {
            "resources": {"ipv4": ["198.51.100.0/24", "not-a-prefix", "999.0.0.0/8"]}
        }
    }
    seen, calls = _patch_requests(monkeypatch, [FakeResponse(payload)])
    with caplog.at_level(logging.WARNING):
        result = get_ips("IR", _logger())
    assert result == ["198.51.100.0/24"]
    assert any("not-a-prefix" in record.getMessage() for record in caplog.records)


def test_get_ips_bounded_retries_then_empty(monkeypatch):
    seen, calls = _patch_requests(
        monkeypatch, [requests.exceptions.ConnectionError("down")]
    )
    result = get_ips("IR", _logger())
    assert result == []
    assert calls["count"] == 5  # bounded retry policy preserved


def test_get_ips_bad_schema_returns_empty(monkeypatch):
    seen, calls = _patch_requests(monkeypatch, [FakeResponse({"data": {}})])
    result = get_ips("IR", _logger())
    assert result == []
    assert calls["count"] == 1


def test_get_ips_invalid_json_returns_empty(monkeypatch):
    seen, calls = _patch_requests(monkeypatch, [FakeResponse(None, raise_json=True)])
    result = get_ips("IR", _logger())
    assert result == []
    assert calls["count"] == 1


def test_get_ips_empty_list_logs_omission(monkeypatch, caplog):
    payload = {"data": {"resources": {"ipv4": []}}}
    seen, calls = _patch_requests(monkeypatch, [FakeResponse(payload)])
    with caplog.at_level(logging.ERROR):
        result = get_ips("IR", _logger())
    assert result == []
    assert any("omit" in record.getMessage().lower() for record in caplog.records)


def test_make_ip_rule_uses_validated_prefixes(monkeypatch):
    payload = {"data": {"resources": {"ipv4": ["198.51.100.0/24"]}}}
    _patch_requests(monkeypatch, [FakeResponse(payload)])
    rule = make_ip_rule("IR", "direct", _logger())
    assert rule["ip"] == ["198.51.100.0/24"]
    assert rule["outboundTag"] == "direct"
    assert rule["type"] == "field"
