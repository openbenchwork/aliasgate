#!/usr/bin/env python3
"""Evaluate the pre-registered gate from checked-in reports and write reports/gate.json."""

from __future__ import annotations

import json

from aliasgate.constants import PROJECT_ROOT
from aliasgate.gate import evaluate_gate

REPORTS = PROJECT_ROOT / "reports"


def main() -> int:
    gate = evaluate_gate(REPORTS)
    path = REPORTS / "gate.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(gate, indent=2, sort_keys=True) + "\n")
    summary = {
        "all_success_passed": gate["all_success_passed"],
        "kill_triggered": gate["kill_triggered"],
        "gate_passed": gate["gate_passed"],
        "criteria": [
            {
                "id": item["id"],
                "passed": item["passed"],
                "observed": item["observed"],
            }
            for item in gate["criteria"]
        ],
        "kill_criteria": gate["kill_criteria"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if gate["gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
