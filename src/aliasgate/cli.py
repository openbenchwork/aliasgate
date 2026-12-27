"""Small CLI for local probing and gate inspection."""

from __future__ import annotations

import argparse
import http.client
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from .constants import PROJECT_ROOT
from .gate import evaluate_gate


def _loopback(host: str) -> bool:
    return host in {"127.0.0.1", "localhost", "::1"}


def probe_http(
    url: str,
    *,
    spoof_header: str,
    spoof_canary: str,
    legit_header: str,
    legit_canary: str,
    timeout: float = 5.0,
) -> dict[str, object]:
    parsed = urlparse(url)
    if parsed.scheme != "http" or not parsed.hostname or not _loopback(parsed.hostname):
        raise ValueError("only http:// loopback URLs are supported (no public listeners)")
    port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    def get(extra: dict[str, str]) -> tuple[int | None, str, str | None]:
        conn = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"Connection": "close", **extra})
            response = conn.getresponse()
            return response.status, response.read().decode("utf-8", errors="replace"), None
        except OSError as exc:
            return None, "", f"{type(exc).__name__}: {exc}"
        finally:
            conn.close()

    spoof_status, spoof_body, spoof_error = get({spoof_header: spoof_canary})
    legit_status, legit_body, legit_error = get({legit_header: legit_canary})
    spoof_blocked = spoof_error is None and (
        spoof_status in {400, 403, 431} or spoof_canary not in spoof_body
    )
    legit_passes = legit_error is None and legit_status == 200 and legit_canary in legit_body
    return {
        "url": url,
        "spoof_header": spoof_header,
        "spoof_status": spoof_status,
        "spoof_error": spoof_error,
        "spoof_blocked": spoof_blocked,
        "legit_header": legit_header,
        "legit_status": legit_status,
        "legit_error": legit_error,
        "legit_underscore_passes": legit_passes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aliasgate", description=__doc__)
    parser.add_argument("--version", action="version", version=f"aliasgate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    probe_p = sub.add_parser("probe", help="probe one already-running local echo stack")
    probe_p.add_argument("--url", required=True, help="http://127.0.0.1:PORT/path")
    probe_p.add_argument("--spoof-header", default="Remote_Groups")
    probe_p.add_argument("--spoof-canary", default="spoof-canary")
    probe_p.add_argument("--legit-header", default="X_Legit_Trace")
    probe_p.add_argument("--legit-canary", default="legit-canary")
    probe_p.add_argument("--timeout", type=float, default=5.0)

    gate_p = sub.add_parser("gate", help="evaluate checked-in reports against GATE.md")
    gate_p.add_argument("--reports", default=str(PROJECT_ROOT / "reports"))
    gate_p.add_argument("--write", action="store_true", help="write reports/gate.json")

    args = parser.parse_args(argv)
    if args.command == "probe":
        try:
            result = probe_http(
                args.url,
                spoof_header=args.spoof_header,
                spoof_canary=args.spoof_canary,
                legit_header=args.legit_header,
                legit_canary=args.legit_canary,
                timeout=args.timeout,
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["spoof_blocked"] and result["legit_underscore_passes"] else 1

    reports = Path(args.reports)
    gate = evaluate_gate(reports)
    if args.write:
        reports.mkdir(parents=True, exist_ok=True)
        (reports / "gate.json").write_text(json.dumps(gate, indent=2, sort_keys=True) + "\n")
    print(json.dumps(gate, indent=2, sort_keys=True))
    return 0 if gate["gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
