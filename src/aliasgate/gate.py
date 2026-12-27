"""Automated gate evaluation from checked-in reports (recomputed from raw evidence)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .matrix import VERDICT_KEYS


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _verdict(case: dict[str, Any]) -> dict[str, Any]:
    return {key: case.get(key) for key in VERDICT_KEYS}


def matrix_metrics(run1: dict[str, Any] | None, run2: dict[str, Any] | None) -> dict[str, Any]:
    cases1 = (run1 or {}).get("cases", {}) or {}
    cases2 = (run2 or {}).get("cases", {}) or {}
    all_ids = sorted(set(cases1) | set(cases2))
    common_ids = sorted(set(cases1) & set(cases2))
    nondeterministic: list[str] = []
    for case_id in all_ids:
        if case_id not in cases1 or case_id not in cases2:
            nondeterministic.append(case_id)
        elif _verdict(cases1[case_id]) != _verdict(cases2[case_id]):
            nondeterministic.append(case_id)
    deterministic_cases = len(all_ids) - len(nondeterministic)
    fraction = (len(nondeterministic) / len(all_ids)) if all_ids else 0.0
    proxy_implementations = sorted(
        {
            case.get("proxy")
            for case in cases1.values()
            if isinstance(case, dict) and case.get("proxy")
        }
    )
    backend_implementations = sorted(
        {
            case.get("backend")
            for case in cases1.values()
            if isinstance(case, dict) and case.get("backend")
        }
    )
    probes_ok = sum(
        1
        for cid in common_ids
        if cases1[cid].get("probe_ok") is True and cases2[cid].get("probe_ok") is True
    )
    baselines_ok = sum(
        1
        for cid in common_ids
        if cases1[cid].get("baseline_ok") is True and cases2[cid].get("baseline_ok") is True
    )
    runnable_proxies = sorted(
        {
            cases1[cid].get("proxy")
            for cid in common_ids
            if cases1[cid].get("probe_ok") is True
            and cases2[cid].get("probe_ok") is True
            and cases1[cid].get("baseline_ok") is True
            and cases2[cid].get("baseline_ok") is True
            and cases1[cid].get("proxy")
        }
    )
    cleanup_verified = bool(
        (run1 or {}).get("cleanup_verified") is True and (run2 or {}).get("cleanup_verified") is True
    )
    all_verdicts_repeat = bool(all_ids) and len(common_ids) == len(all_ids) and not nondeterministic
    return {
        "case_count": len(all_ids),
        "common_case_count": len(common_ids),
        "proxy_implementations": proxy_implementations,
        "proxy_implementation_count": len(proxy_implementations),
        "backend_implementations": backend_implementations,
        "backend_implementation_count": len(backend_implementations),
        "deterministic_cases": deterministic_cases,
        "nondeterministic_cases": len(nondeterministic),
        "nondeterministic_fraction": fraction,
        "nondeterministic_case_ids": nondeterministic,
        "all_verdicts_repeat": all_verdicts_repeat,
        "probe_ok_cases": probes_ok,
        "baseline_ok_cases": baselines_ok,
        "runnable_proxy_implementations": runnable_proxies,
        "runnable_proxy_implementation_count": len(runnable_proxies),
        "cleanup_verified": cleanup_verified,
    }


def advisory_metrics(advisories_report: dict[str, Any] | None) -> dict[str, Any]:
    cited = {"Caddy", "GoDoxy", "FrankenPHP"}
    entries = (advisories_report or {}).get("advisories", []) or []
    reproduced: list[str] = []
    details: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        advisory = entry.get("advisory")
        bad = entry.get("bad") or {}
        fixed = entry.get("fixed") or {}
        canary = entry.get("spoof_canary")
        ok = bool(
            advisory in cited
            and bad.get("baseline_ok") is True
            and fixed.get("baseline_ok") is True
            and canary is not None
            and bad.get("observed_spoof") == canary
            and fixed.get("observed_spoof") is None
            and bad.get("sha256")
            and fixed.get("sha256")
            and bad.get("sha256") != fixed.get("sha256")
            and bad.get("version") != fixed.get("version")
        )
        if ok and advisory:
            reproduced.append(str(advisory))
        details.append(
            {
                "id": entry.get("id"),
                "advisory": advisory,
                "bad_version": bad.get("version"),
                "fixed_version": fixed.get("version"),
                "bad_observed_spoof": bad.get("observed_spoof"),
                "fixed_observed_spoof": fixed.get("observed_spoof"),
                "reproduced": ok,
            }
        )
    unique = sorted(set(reproduced))
    return {
        "advisories_reproduced": len(unique),
        "reproduced_advisories": unique,
        "details": details,
    }


def candidate_metrics(candidate_report: dict[str, Any] | None) -> dict[str, Any]:
    candidates = (candidate_report or {}).get("candidates", []) or []
    valid_ids: list[str] = []
    details: list[dict[str, Any]] = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        canary = candidate.get("spoof_canary")
        runs = candidate.get("runs", []) or []
        reproduced = bool(
            len(runs) >= 2
            and canary is not None
            and isinstance(candidate.get("minimized_config"), str)
            and candidate["minimized_config"].strip()
            and isinstance(candidate.get("bounded_search"), str)
            and candidate["bounded_search"].strip()
            and isinstance(candidate.get("beyond_cited_examples"), str)
            and candidate["beyond_cited_examples"].strip()
            and isinstance(candidate.get("status"), str)
            and candidate["status"].startswith("candidate")
            and all(
                run.get("baseline_ok") is True
                and run.get("bypass_observed") == canary
                and run.get("control_blocked") is True
                and run.get("control_baseline_ok") is True
                and run.get("exact_mixed_observed") is None
                and run.get("underscore_alias_observed") is None
                for run in runs[:2]
            )
        )
        if reproduced:
            valid_ids.append(str(candidate.get("id")))
        details.append(
            {
                "id": candidate.get("id"),
                "status": candidate.get("status"),
                "runs": len(runs),
                "reproduced_2_of_2": reproduced,
            }
        )
    return {"additional_candidates": len(valid_ids), "candidate_ids": valid_ids, "details": details}


def evaluate_gate(reports_dir: Path) -> dict[str, Any]:
    run1 = _read_json(reports_dir / "matrix_run1.json")
    run2 = _read_json(reports_dir / "matrix_run2.json")
    advisories = _read_json(reports_dir / "advisories.json")
    candidate = _read_json(reports_dir / "candidate.json")

    mm = matrix_metrics(run1, run2)
    am = advisory_metrics(advisories)
    cm = candidate_metrics(candidate)

    s1_passed = bool(
        mm["case_count"] >= 10
        and mm["proxy_implementation_count"] >= 3
        and mm["backend_implementation_count"] >= 2
        and mm["all_verdicts_repeat"]
    )
    s2_passed = am["advisories_reproduced"] >= 2
    s3_passed = cm["additional_candidates"] >= 1

    criteria = [
        {
            "id": "S1",
            "description": (
                "Real local proxy->backend harness with harmless canary values runs >=10 cases "
                "across >=3 proxy implementations and >=2 backends; every verdict repeats identically across 2 runs."
            ),
            "threshold": ">=10 cases, >=3 proxies, >=2 backends, 0 nondeterministic verdicts",
            "observed": mm,
            "passed": s1_passed,
        },
        {
            "id": "S2",
            "description": (
                "Reproduces bad-vs-fixed behaviour for at least 2 of the 3 cited advisories "
                "(Caddy, GoDoxy, FrankenPHP) using pinned real versions."
            ),
            "threshold": ">=2 of {Caddy, GoDoxy, FrankenPHP}",
            "observed": am,
            "passed": s2_passed,
        },
        {
            "id": "S3",
            "description": (
                "Finds >=1 additional concrete header-alias bypass/variant beyond the cited advisory "
                "examples, locally reproducible 2/2 runs, minimized/documented as candidate with bounded-search caveat."
            ),
            "threshold": ">=1 additional candidate reproduced in both of 2 runs, minimized + bounded-search documented",
            "observed": cm,
            "passed": s3_passed,
        },
    ]

    kill_criteria = [
        {
            "id": "K1",
            "description": "0 additional behaviours beyond cited advisories.",
            "observed": {"additional_candidates": cm["additional_candidates"]},
            "triggered": cm["additional_candidates"] == 0,
        },
        {
            "id": "K2",
            "description": "More than 10% of cases nondeterministic.",
            "observed": {
                "nondeterministic_cases": mm["nondeterministic_cases"],
                "case_count": mm["case_count"],
                "nondeterministic_fraction": mm["nondeterministic_fraction"],
            },
            "triggered": mm["nondeterministic_fraction"] > 0.10,
        },
        {
            "id": "K3",
            "description": "Fewer than 3 real proxy implementations runnable.",
            "observed": {
                "runnable_proxy_implementations": mm["runnable_proxy_implementations"],
                "count": mm["runnable_proxy_implementation_count"],
            },
            "triggered": mm["runnable_proxy_implementation_count"] < 3,
        },
    ]

    all_success_passed = all(item["passed"] for item in criteria)
    kill_triggered = any(item["triggered"] for item in kill_criteria)
    gate_passed = bool(all_success_passed and not kill_triggered)
    return {
        "source_reports": [
            "reports/matrix_run1.json",
            "reports/matrix_run2.json",
            "reports/matrix_summary.json",
            "reports/advisories.json",
            "reports/candidate.json",
        ],
        "criteria": criteria,
        "kill_criteria": kill_criteria,
        "all_success_passed": all_success_passed,
        "kill_triggered": kill_triggered,
        "gate_passed": gate_passed,
    }
