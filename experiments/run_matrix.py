#!/usr/bin/env python3
"""Run the full local matrix twice and write deterministic evidence reports."""

from __future__ import annotations

import json
import sys

from aliasgate.authserver import AuthServer
from aliasgate.constants import PROJECT_ROOT, WORK_DIR
from aliasgate.docker import cleanup_prefix, docker_available
from aliasgate.matrix import collect_pinned_versions, run_matrix_once, summarize_runs

REPORTS = PROJECT_ROOT / "reports"


def write_json(path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def main() -> int:
    if not docker_available():
        print("docker is required for the matrix", file=sys.stderr)
        return 2
    cleanup_prefix("aliasgate-")
    pinned = collect_pinned_versions()
    with AuthServer() as auth:
        run1 = run_matrix_once(
            1,
            network_name="aliasgate-net-run1",
            auth_port=auth.port,
            work_root=WORK_DIR,
        )
        run2 = run_matrix_once(
            2,
            network_name="aliasgate-net-run2",
            auth_port=auth.port,
            work_root=WORK_DIR,
        )
    summary = summarize_runs(run1, run2, pinned)
    write_json(REPORTS / "matrix_run1.json", run1)
    write_json(REPORTS / "matrix_run2.json", run2)
    write_json(REPORTS / "matrix_summary.json", summary)
    print(
        json.dumps(
            {
                "case_count": summary["case_count"],
                "proxies": summary["proxy_implementations"],
                "backends": summary["backend_implementations"],
                "deterministic_cases": summary["deterministic_cases"],
                "nondeterministic_cases": summary["nondeterministic_cases"],
                "probe_ok_cases": summary["probe_ok_cases"],
                "baseline_ok_cases": summary["baseline_ok_cases"],
                "cleanup_verified": summary["cleanup_verified"],
                "stack_error_count": len(summary["stack_errors"]),
            },
            indent=2,
        )
    )
    if summary["stack_errors"]:
        for err in summary["stack_errors"][:10]:
            print(
                f"STACK ERROR {err['proxy_spec_id']} / {err['backend']}: "
                f"{err['error_type']}: {err['message'][:1000]}",
                file=sys.stderr,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
