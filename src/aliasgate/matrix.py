"""Execution of the local proxy x backend x alias-header matrix."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import docker
from .assets import ensure_asset, sha256_file
from .backends import BACKEND_SPECS
from .configs import PROXY_SPECS
from .constants import (
    LEGIT_TRACE,
    NODE_IMAGE,
    PHP_IMAGE,
    PROJECT_ROOT,
    PROXY_IMAGE,
    PY_BACKEND_IMAGE,
    SPOOF_BASELINE,
    SPOOF_DOT,
    SPOOF_UNDERSCORE,
    TRUSTED_USER,
)
from .probe import baseline_ok, legit_from_probe, verdict_from_probe
from .stacks import start_stack

ALIAS_VARIANTS: tuple[tuple[str, str, str], ...] = (
    ("underscore", "Remote_Groups", SPOOF_UNDERSCORE),
    ("dot", "Remote.Groups", SPOOF_DOT),
)

VERDICT_KEYS = (
    "spoof_blocked",
    "legit_underscore_passes",
    "spoof_observed",
    "legit_observed",
    "trusted_user_observed",
    "spoof_status",
    "spoof_rejected",
    "probe_ok",
    "baseline_ok",
    "baseline_status",
    "legit_status",
)

ERROR_VERDICT: dict[str, Any] = {
    "spoof_blocked": False,
    "legit_underscore_passes": False,
    "spoof_observed": None,
    "legit_observed": None,
    "trusted_user_observed": None,
    "spoof_status": None,
    "spoof_rejected": False,
    "probe_ok": False,
    "baseline_ok": False,
    "baseline_status": None,
    "legit_status": None,
}


def verdict_subset(case: dict[str, Any]) -> dict[str, Any]:
    return {key: case.get(key) for key in VERDICT_KEYS}


def verdict_hash(cases: dict[str, dict[str, Any]]) -> str:
    payload = {cid: verdict_subset(case) for cid, case in sorted(cases.items())}
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def tool_version(cmd: list[str], timeout: float = 60) -> str:
    proc = docker.run(cmd, timeout=timeout, check=False)
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return output.splitlines()[0] if output else ""


def collect_pinned_versions() -> dict[str, Any]:
    # Build/pull every image before querying versions so CI (fresh runner) and
    # local runs collect the same evidence.
    docker.ensure_proxy_image()
    docker.ensure_python_backend_image()
    docker.ensure_image(PHP_IMAGE)
    docker.ensure_image(NODE_IMAGE)
    result: dict[str, Any] = {}
    for key in ("caddy-2.11.3", "caddy-2.11.4", "caddy-2.11.9", "traefik-3.6.25", "traefik-3.7.23"):
        binary = ensure_asset(key)
        proc = docker.run([str(binary), "version"], timeout=30, check=False)
        result[key] = {
            "path": str(binary.relative_to(PROJECT_ROOT)),
            "sha256": sha256_file(binary),
            "version_output": (proc.stdout + "\n" + proc.stderr).strip().splitlines()[0],
        }
    result["proxy_container_image"] = {
        "ref": PROXY_IMAGE,
        "nginx": tool_version(["docker", "run", "--rm", "--entrypoint", "nginx", PROXY_IMAGE, "-v"]),
        "haproxy": tool_version(["docker", "run", "--rm", "--entrypoint", "haproxy", PROXY_IMAGE, "-v"]),
        "apache": tool_version(["docker", "run", "--rm", "--entrypoint", "httpd", PROXY_IMAGE, "-v"]),
    }
    result["php_backend_image"] = {
        "ref": PHP_IMAGE,
        "version": tool_version(["docker", "run", "--rm", "--entrypoint", "php", PHP_IMAGE, "-v"]),
    }
    result["node_backend_image"] = {
        "ref": NODE_IMAGE,
        "version": tool_version(["docker", "run", "--rm", "--entrypoint", "node", NODE_IMAGE, "--version"]),
    }
    result["wsgi_backend_image"] = {
        "ref": PY_BACKEND_IMAGE,
        "version": tool_version(
            ["docker", "run", "--rm", "--entrypoint", "gunicorn", PY_BACKEND_IMAGE, "--version"]
        ),
    }
    return result


def run_matrix_once(
    run_id: int,
    *,
    network_name: str,
    auth_port: int,
    work_root: Path,
) -> dict[str, Any]:
    docker.ensure_proxy_image()
    docker.ensure_python_backend_image()
    docker.create_network(network_name)
    run_dir = work_root / f"run{run_id}"
    cases: dict[str, dict[str, Any]] = {}
    stack_errors: list[dict[str, Any]] = []
    index = 0
    try:
        for spec in PROXY_SPECS:
            for backend_spec in BACKEND_SPECS:
                index += 1
                name_prefix = f"aliasgate-r{run_id}-{index:03d}"
                stack_workdir = run_dir / f"{spec.id}__{backend_spec.name}"
                stack = None
                try:
                    stack = start_stack(
                        spec,
                        backend_spec,
                        name_prefix=name_prefix,
                        network=network_name,
                        auth_port=auth_port,
                        workdir=stack_workdir,
                    )
                    baseline_result = stack.probe(
                        {"Remote-User": SPOOF_BASELINE, "Remote-Groups": SPOOF_BASELINE}
                    )
                    baseline = baseline_ok(baseline_result)
                    leg = legit_from_probe(stack.probe({"X_Legit_Trace": LEGIT_TRACE}))
                    for alias_name, alias_header, canary in ALIAS_VARIANTS:
                        spoof_result = stack.probe({alias_header: canary})
                        verdict = verdict_from_probe(spoof_result, canary)
                        case_id = f"{spec.id}__{backend_spec.name}__{alias_name}"
                        cases[case_id] = {
                            **verdict,
                            **leg,
                            **baseline,
                            "proxy": spec.implementation,
                            "proxy_version": spec.version,
                            "proxy_spec_id": spec.id,
                            "proxy_variant": spec.variant,
                            "backend": backend_spec.name,
                            "alias_variant": alias_name,
                            "alias_header": alias_header,
                            "spoof_canary": canary,
                            "trusted_user_canary": TRUSTED_USER,
                            "legit_canary": LEGIT_TRACE,
                            "error_type": None,
                        }
                except Exception as exc:  # noqa: BLE001 - recorded as harness evidence
                    error_type = type(exc).__name__
                    stack_errors.append(
                        {
                            "proxy_spec_id": spec.id,
                            "backend": backend_spec.name,
                            "error_type": error_type,
                            "message": str(exc)[:2000],
                        }
                    )
                    for alias_name, alias_header, canary in ALIAS_VARIANTS:
                        case_id = f"{spec.id}__{backend_spec.name}__{alias_name}"
                        cases[case_id] = {
                            **ERROR_VERDICT,
                            "proxy": spec.implementation,
                            "proxy_version": spec.version,
                            "proxy_spec_id": spec.id,
                            "proxy_variant": spec.variant,
                            "backend": backend_spec.name,
                            "alias_variant": alias_name,
                            "alias_header": alias_header,
                            "spoof_canary": canary,
                            "trusted_user_canary": TRUSTED_USER,
                            "legit_canary": LEGIT_TRACE,
                            "error_type": error_type,
                        }
                finally:
                    if stack is not None:
                        stack.stop()
    finally:
        docker.remove_network(network_name)
    leftovers = docker.list_prefix("aliasgate-")
    return {
        "run_id": run_id,
        "network": network_name,
        "cases": cases,
        "stack_errors": stack_errors,
        "cleanup": leftovers,
        "cleanup_verified": not leftovers["containers"] and not leftovers["networks"],
    }


def summarize_runs(
    run1: dict[str, Any],
    run2: dict[str, Any],
    pinned_versions: dict[str, Any],
) -> dict[str, Any]:
    cases1 = run1.get("cases", {})
    cases2 = run2.get("cases", {})
    all_ids = sorted(set(cases1) | set(cases2))
    common_ids = sorted(set(cases1) & set(cases2))
    nondeterministic: list[str] = []
    for case_id in all_ids:
        if case_id not in cases1 or case_id not in cases2:
            nondeterministic.append(case_id)
        elif verdict_subset(cases1[case_id]) != verdict_subset(cases2[case_id]):
            nondeterministic.append(case_id)
    deterministic_cases = len(all_ids) - len(nondeterministic)
    fraction = (len(nondeterministic) / len(all_ids)) if all_ids else 0.0
    proxies = sorted({c.get("proxy") for c in cases1.values() if c.get("proxy")})
    backends = sorted({c.get("backend") for c in cases1.values() if c.get("backend")})
    probe_ok_cases = sum(
        1 for cid in common_ids if cases1[cid].get("probe_ok") and cases2[cid].get("probe_ok")
    )
    baseline_ok_cases = sum(
        1 for cid in common_ids if cases1[cid].get("baseline_ok") and cases2[cid].get("baseline_ok")
    )
    return {
        "run_files": ["reports/matrix_run1.json", "reports/matrix_run2.json"],
        "case_count": len(all_ids),
        "common_case_count": len(common_ids),
        "proxy_implementations": proxies,
        "proxy_implementation_count": len(proxies),
        "backend_implementations": backends,
        "backend_implementation_count": len(backends),
        "deterministic_cases": deterministic_cases,
        "nondeterministic_cases": len(nondeterministic),
        "nondeterministic_fraction": fraction,
        "all_verdicts_repeat": bool(all_ids) and not nondeterministic,
        "nondeterministic_case_ids": nondeterministic,
        "probe_ok_cases": probe_ok_cases,
        "baseline_ok_cases": baseline_ok_cases,
        "cleanup_verified": bool(run1.get("cleanup_verified") and run2.get("cleanup_verified")),
        "verdict_sha256_run1": verdict_hash(cases1),
        "verdict_sha256_run2": verdict_hash(cases2),
        "stack_errors": run1.get("stack_errors", []) + run2.get("stack_errors", []),
        "pinned_versions": pinned_versions,
    }
