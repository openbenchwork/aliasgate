#!/usr/bin/env python3
"""Run pinned Caddy and FrankenPHP advisory reproductions and write evidence."""

from __future__ import annotations

import json
import sys

from aliasgate.advisories import run_all_advisories
from aliasgate.authserver import AuthServer
from aliasgate.constants import PROJECT_ROOT, WORK_DIR
from aliasgate.docker import cleanup_prefix, docker_available

REPORTS = PROJECT_ROOT / "reports"


def main() -> int:
    if not docker_available():
        print("docker is required for advisory reproduction", file=sys.stderr)
        return 2
    cleanup_prefix("aliasgate-")
    with AuthServer() as auth:
        report = run_all_advisories(auth_port=auth.port, work_root=WORK_DIR)
    cleanup_prefix("aliasgate-")
    path = REPORTS / "advisories.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(
        json.dumps(
            {
                "advisories_reproduced": report["advisories_reproduced"],
                "reproduced": [
                    {"advisory": a["advisory"], "reproduced": a["reproduced"]}
                    for a in report["advisories"]
                ],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
