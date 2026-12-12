"""Allowlisted lockerless commands, nothing else.

The vault CLI is powerful: it can read, write and share secrets. This module
therefore never accepts a shell string — every published view is a **fixed argv
list** defined here, with its own timeout and an output cap. Adding a command is
a code change and a test, not a query parameter.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time

CLI = os.environ.get("CONTENT_LOCKERLESS", "lockerless")
TIMEOUT = float(os.environ.get("CONTENT_TIMEOUT", "25"))
MAX_BYTES = int(os.environ.get("CONTENT_MAX_BYTES", "262144"))

#: name -> (argv after the binary, human title, kind)
COMMANDS: dict[str, tuple[list[str], str, str]] = {
    "ops": (["ops"], "Operacje kontraktu (URI, MCP, DSL)", "json"),
    "secrets": (["list"], "Wpisy w skarbcu (nazwy, pola, właściciel)", "json"),
    "audit": (["audit"], "Dziennik audytu", "json"),
    "stale": (["stale"], "Wpisy nieużywane dłużej niż próg", "json"),
    "grants": (["grants"], "Uprawnienia dane i otrzymane", "json"),
    "tokens": (["tokens"], "Tokeny i ich wiek", "json"),
    "ssh": (["ssh", "ls"], "Hosty i klucze SSH", "json"),
    "ssh-table": (["ssh", "ls", "--table"], "Hosty i klucze SSH (tabela)", "text"),
    "hw-info": (["hw", "info"], "Klucz sprzętowy — informacje", "json"),
    "hw-mode": (["hw", "mode"], "Tryb zapisu (chmura / klucz)", "json"),
    "hw-list": (["hw", "list"], "Sloty na kluczu sprzętowym", "text"),
}


#: views whose content names secrets, grants or keys; the page marks them and the
#: audit log records that a sensitive view was read
SENSITIVE = {"secrets", "tokens", "grants", "ssh", "ssh-table", "audit"}


def catalog() -> dict:
    """What this service publishes, and whether the CLI is reachable."""
    binary = shutil.which(CLI) or (CLI if os.path.isabs(CLI) and os.path.exists(CLI) else None)
    return {
        "schema": "wellmanifest.content/catalog/v1",
        "cli": {"command": CLI, "resolved": binary, "available": bool(binary)},
        "commands": [{"name": name, "title": title, "kind": kind, "argv": argv,
                      "sensitive": name in SENSITIVE}
                     for name, (argv, title, kind) in COMMANDS.items()],
    }


def _decode(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace")
    if len(raw) > MAX_BYTES:
        text = text[:MAX_BYTES] + "\n… (obcięte, limit %d B)" % MAX_BYTES
    return text


def run(name: str, *, timeout: float | None = None) -> dict:
    """Run one allowlisted view. Unknown names are refused, never guessed."""
    entry = COMMANDS.get(name)
    if entry is None:
        return {"ok": False, "code": "CONTENT-UNKNOWN-001", "name": name,
                "error": "nieznana komenda; dostępne: %s" % ", ".join(sorted(COMMANDS))}
    argv, title, kind = entry
    binary = shutil.which(CLI) or (CLI if os.path.isabs(CLI) and os.path.exists(CLI) else None)
    if not binary:
        return {"ok": False, "code": "CONTENT-CLI-001", "name": name,
                "error": "brak CLI lockerless (%s) — ustaw CONTENT_LOCKERLESS" % CLI}
    started = time.time()
    try:
        done = subprocess.run([binary, *argv], capture_output=True,
                              timeout=timeout or TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "CONTENT-TIMEOUT-001", "name": name,
                "error": "przekroczono limit %.0f s" % (timeout or TIMEOUT),
                "durationMs": round((time.time() - started) * 1000)}
    except OSError as error:
        return {"ok": False, "code": "CONTENT-CLI-001", "name": name, "error": str(error)}
    stdout = _decode(done.stdout or b"")
    stderr = _decode(done.stderr or b"")
    parsed = None
    if kind == "json":
        try:
            parsed = json.loads(stdout)
        except ValueError:
            parsed = None
    return {
        "schema": "wellmanifest.content/view/v1",
        "ok": done.returncode == 0,
        "name": name,
        "title": title,
        "kind": kind,
        "argv": argv,
        "returncode": done.returncode,
        "durationMs": round((time.time() - started) * 1000),
        "json": parsed,
        "stdout": None if parsed is not None else stdout,
        "stderr": stderr or None,
    }
