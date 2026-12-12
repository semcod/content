"""Who may read the vault, and what trace that leaves."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from content import server, views


@pytest.fixture()
def http(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "AUDIT_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(server, "AUDIT_MAX_BYTES", 4 * 1024 * 1024)
    monkeypatch.setattr(server, "ALLOW_LAN", False)
    monkeypatch.setattr(server, "TOKEN", "")
    monkeypatch.setattr(server, "_CACHE", {})
    monkeypatch.setattr(views, "run", lambda name, **kw: {
        "ok": True, "name": name, "durationMs": 1, "json": {"view": name}, "stdout": ""})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield "http://127.0.0.1:%d" % httpd.server_address[1]
    httpd.shutdown()


def _get(url: str, headers: dict | None = None) -> tuple[int, dict | str]:
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def test_loopback_reads_without_a_token():
    allowed, code, reason = server.decide_access("127.0.0.1", None, allow_lan=False, token="")
    assert (allowed, code, reason) == (True, None, "loopback")


def test_a_lan_client_needs_the_switch_and_the_token():
    assert server.decide_access("192.168.1.9", None, allow_lan=False, token="s3cret")[1] == "CONTENT-ACCESS-001"
    # the switch alone is not enough: without a token the vault would be public on the LAN
    assert server.decide_access("192.168.1.9", None, allow_lan=True, token="")[1] == "CONTENT-ACCESS-002"
    assert server.decide_access("192.168.1.9", "", allow_lan=True, token="s3cret")[1] == "CONTENT-ACCESS-003"
    assert server.decide_access("192.168.1.9", "wrong", allow_lan=True, token="s3cret")[1] == "CONTENT-ACCESS-003"
    allowed, code, reason = server.decide_access("192.168.1.9", "s3cret", allow_lan=True, token="s3cret")
    assert (allowed, code, reason) == (True, None, "lan+token")


def test_a_public_address_is_never_accepted():
    assert server.decide_access("8.8.8.8", "s3cret", allow_lan=True, token="s3cret")[1] == "CONTENT-ACCESS-001"


def test_the_catalog_publishes_the_access_policy_and_sensitive_views(http):
    status, body = _get(http + "/api/commands")
    assert status == 200, body
    payload = json.loads(body)
    assert payload["access"]["header"] == "X-Content-Token"
    assert payload["access"]["tokenRequired"] is True
    sensitive = {item["name"] for item in payload["commands"] if item["sensitive"]}
    assert {"secrets", "tokens", "grants"} <= sensitive
    assert "ops" not in sensitive


def test_reading_a_view_leaves_an_audit_record(http, tmp_path):
    status, body = _get(http + "/api/run/ops")
    assert status == 200, body
    entries = server.audit_tail(10)
    assert entries, "a view read must be recorded"
    last = entries[-1]
    assert last["kind"] == "view" and last["view"] == "ops"
    assert last["client"] == "127.0.0.1" and last["access"] == "loopback"
    assert last["status"] == 200 and last["sensitive"] is False


def test_a_sensitive_view_is_marked_in_the_audit(http):
    status, _ = _get(http + "/api/run/secrets")
    assert status == 200
    assert server.audit_tail(5)[-1]["sensitive"] is True


def test_the_audit_route_returns_the_tail(http):
    _get(http + "/api/run/ops")
    status, body = _get(http + "/api/audit?limit=5")
    assert status == 200, body
    payload = json.loads(body)
    assert payload["schema"] == "wellmanifest.content/audit/v1"
    assert payload["items"] and payload["items"][-1]["view"] == "ops"


def test_a_refused_request_is_recorded_and_answers_with_a_governed_code(http, monkeypatch, tmp_path):
    monkeypatch.setattr(server, "decide_access",
                        lambda ip, header, **kw: (False, "CONTENT-ACCESS-003", "brak lub zły nagłówek X-Content-Token"))
    status, body = _get(http + "/api/run/secrets")
    assert status == 403, body
    payload = json.loads(body)
    assert payload["ok"] is False and payload["code"] == "CONTENT-ACCESS-003"
    entry = server.audit_tail(5)[-1]
    assert entry["kind"] == "denied" and entry["client"] == "127.0.0.1"


def test_the_audit_log_rotates_instead_of_growing_forever(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(server, "AUDIT_PATH", path)
    monkeypatch.setattr(server, "AUDIT_MAX_BYTES", 200)
    for index in range(20):
        server.audit({"kind": "view", "view": "ops", "n": index})
    assert path.exists()
    assert (tmp_path / "audit.jsonl.1").exists()
    assert path.stat().st_size <= 400