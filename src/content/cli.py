"""Command line: list the published views, or print one."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, views


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="content", description="Skarbiec lockerless jako treść")
    parser.add_argument("--version", action="version", version="content " + __version__)
    sub = parser.add_subparsers(dest="command")

    serve = sub.add_parser("serve", help="strona i API (domyślnie 127.0.0.1:18882)")
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)

    sub.add_parser("list", help="dostępne widoki")

    show = sub.add_parser("run", help="uruchom jeden widok")
    show.add_argument("name")
    show.add_argument("--json", action="store_true", help="surowy JSON odpowiedzi")

    args = parser.parse_args(argv)
    if args.command in (None, "serve"):
        from .server import serve as serve_server

        serve_server(getattr(args, "host", None), getattr(args, "port", None))
        return 0
    if args.command == "list":
        catalog = views.catalog()
        print("CLI: %s (%s)" % (catalog["cli"]["resolved"] or "brak", "ok" if catalog["cli"]["available"] else "niedostępny"))
        print("%-12s %-6s %s" % ("WIDOK", "TYP", "TREŚĆ"))
        for item in catalog["commands"]:
            print("%-12s %-6s %s" % (item["name"], item["kind"], item["title"]))
        return 0
    result = views.run(args.name)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result.get("ok") else 1
    if not result.get("ok"):
        print(result.get("error"), file=sys.stderr)
        return 1
    print(json.dumps(result["json"], ensure_ascii=False, indent=2) if result.get("json") is not None
          else (result.get("stdout") or ""))
    return 0
