#!/usr/bin/env python3
"""Run the additional-candidate reproduction twice and write evidence."""

from __future__ import annotations

import json
import sys

from aliasgate.authserver import AuthServer
from aliasgate.candidate import run_candidate_two_runs
from aliasgate.constants import PROJECT_ROOT, WORK_DIR
from aliasgate.docker import cleanup_prefix, docker_available

REPORTS = PROJECT_ROOT / "reports"


def main() -> int:
    if not docker_available():
        print("docker is required for candidate reproduction", file=sys.stderr)
        return 2
    cleanup_prefix("aliasgate-")
    with AuthServer() as auth:
        report = run_candidate_two_runs(auth_port=auth.port, work_root=WORK_DIR)
    cleanup_prefix("aliasgate-")
    path = REPORTS / "candidate.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(
        json.dumps(
            {
                "additional_candidates": report["additional_candidates"],
                "reproduced_2_of_2": report["candidates"][0]["reproduced_2_of_2"],
                "runs": [
                    {
                        "run": run["run"],
                        "bypass_observed": run["bypass_observed"],
                        "control_blocked": run["control_blocked"],
                    }
                    for run in report["candidates"][0]["runs"]
                ],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
