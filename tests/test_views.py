"""The allowlist is the security boundary: unknown names never reach a shell."""

from __future__ import annotations

import json

from content import views


def test_catalog_lists_every_view_with_its_argv():
    catalog = views.catalog()
    assert catalog["schema"] == "wellmanifest.content/catalog/v1"
    names = {item["name"] for item in catalog["commands"]}
    assert {"ops", "secrets", "audit", "stale", "ssh", "hw-info"} <= names
    for item in catalog["commands"]:
        assert isinstance(item["argv"], list) and item["argv"]
        assert item["kind"] in {"json", "text"}
        # a view is an argv list, never a shell string
        assert all(" " not in part for part in item["argv"]), item


def test_unknown_view_is_refused_before_anything_runs():
    result = views.run("put")
    assert result["ok"] is False
    assert result["code"] == "CONTENT-UNKNOWN-001"
    assert "nieznana komenda" in result["error"]


def test_missing_cli_is_reported_not_guessed(monkeypatch):
    monkeypatch.setattr(views, "CLI", "/nonexistent/lockerless-binary")
    result = views.run("ops")
    assert result["ok"] is False
    assert result["code"] == "CONTENT-CLI-001"


def test_timeout_is_reported(monkeypatch):
    monkeypatch.setattr(views, "COMMANDS", {"slow": (["5"], "sen", "text")})
    monkeypatch.setattr(views, "CLI", "sleep")  # a real sleep, so the timeout fires
    result = views.run("slow", timeout=0.2)
    assert result["ok"] is False
    assert result["code"] == "CONTENT-TIMEOUT-001"


def test_json_view_is_parsed_and_text_view_is_not(monkeypatch):
    import subprocess

    class Done:
        returncode = 0
        stdout = b'{"ok": true, "secrets": []}'
        stderr = b""

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Done())
    monkeypatch.setattr(views.shutil, "which", lambda name: "/usr/bin/lockerless")
    parsed = views.run("secrets")
    assert parsed["json"] == {"ok": True, "secrets": []}
    assert parsed["stdout"] is None

    class Text(Done):
        stdout = b"TYP NAZWA\nhost minis\n"

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Text())
    text = views.run("ssh-table")
    assert text["json"] is None
    assert text["stdout"].startswith("TYP NAZWA")


def test_output_is_capped(monkeypatch):
    import subprocess

    class Big:
        returncode = 0
        stdout = b"x" * (views.MAX_BYTES + 5000)
        stderr = b""

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Big())
    monkeypatch.setattr(views.shutil, "which", lambda name: "/usr/bin/lockerless")
    result = views.run("ssh-table")
    assert "obcięte" in result["stdout"]
    assert len(result["stdout"]) < views.MAX_BYTES + 200
