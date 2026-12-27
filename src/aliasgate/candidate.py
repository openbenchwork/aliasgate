"""Reproduce the additional mixed-separator allowlist variant on Caddy 2.11.9."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from . import docker
from .assets import ASSETS, ensure_asset, sha256_file
from .backends import start_php_fcgi
from .configs import caddy_php_fastcgi_config
from .constants import (
    PHP_FCGI_APP_DIR,
    PROJECT_ROOT,
    SPOOF_CANDIDATE,
    SPOOF_CONTROL,
    TRUSTED_USER,
)
from .hostproc import HostProcess
from .probe import ProbeResult, probe


def _probe_fcgi(port: int, headers: dict[str, str] | None = None) -> ProbeResult:
    return probe(port, headers=headers, path="/index.php", timeout=8.0)


def _wait_ready(port: int, process: HostProcess, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    last: ProbeResult | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"caddy exited early ({process.poll()}):\n{process.logs()}")
        last = _probe_fcgi(port)
        if last.status is not None:
            return
        time.sleep(0.05)
    raise RuntimeError(f"caddy did not serve HTTP: {last.error if last else 'no probe'}")


def _run_config(
    *,
    label: str,
    expected_underscores: tuple[str, ...],
    copy_headers: tuple[str, ...],
    auth_port: int,
    run_number: int,
    work_root: Path,
) -> dict[str, Any]:
    binary = ensure_asset("caddy-2.11.9")
    workdir = (work_root / f"candidate-{label}-run{run_number}").resolve()
    fcgi = start_php_fcgi(
        name=f"aliasgate-cand-{label}-r{run_number}",
        host_port=docker.free_port(),
    )
    port = docker.free_port()
    config_text = caddy_php_fastcgi_config(
        listen_port=port,
        app_dir=str(PHP_FCGI_APP_DIR),
        auth_port=auth_port,
        fcgi_port=fcgi.host_port,
        expected_underscores=expected_underscores,
        copy_headers=copy_headers,
    )
    config_path = workdir / "Caddyfile"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(config_text)
    proc = HostProcess(
        [str(binary), "run", "--config", str(config_path), "--adapter", "caddyfile"],
        cwd=workdir,
        log_path=workdir / "caddy.log",
        env_extra={
            "HOME": str(workdir),
            "XDG_CONFIG_HOME": str(workdir / "config"),
            "XDG_DATA_HOME": str(workdir / "data"),
        },
    ).start()
    try:
        _wait_ready(port, proc)
        baseline = _probe_fcgi(port)
        hyphen = _probe_fcgi(port, {"X-Team-Role": SPOOF_CANDIDATE})
        exact_mixed = _probe_fcgi(port, {"X_Team.Role": "spoof-exact-mixed"})
        underscore_alias = _probe_fcgi(port, {"X_Team_Role": "spoof-underscore-alias"})
        baseline_body = baseline.body or {}
        result = {
            "label": label,
            "baseline_ok": bool(
                baseline.probe_ok
                and baseline_body.get("remote_user") == TRUSTED_USER
                and baseline_body.get("x_team_role") is None
            ),
            "baseline_remote_user": baseline_body.get("remote_user"),
            "hyphen_probe_status": hyphen.status,
            "hyphen_observed": (hyphen.body or {}).get("x_team_role"),
            "exact_mixed_probe_status": exact_mixed.status,
            "exact_mixed_observed": (exact_mixed.body or {}).get("x_team_role"),
            "underscore_alias_probe_status": underscore_alias.status,
            "underscore_alias_observed": (underscore_alias.body or {}).get("x_team_role"),
        }
        return result
    finally:
        proc.stop()
        fcgi.stop()


def minimized_template(*, expected_header: str, copy_header: str) -> str:
    return (
        "{\n"
        "\tadmin off\n"
        "\tauto_https off\n"
        "\tservers {\n"
        f"\t\texpected_underscore_headers {expected_header}\n"
        "\t}\n"
        "}\n"
        ":<PROXY_PORT> {\n"
        "\tbind 127.0.0.1\n"
        "\troot * $PROJECT_ROOT/containers/apps/php\n"
        "\tforward_auth 127.0.0.1:<AUTH_PORT> {\n"
        "\t\turi /auth\n"
        f"\t\tcopy_headers Remote-User {copy_header}\n"
        "\t}\n"
        "\tphp_fastcgi 127.0.0.1:<FCGI_PORT>\n"
        "}\n"
    )


def candidate_reproduced(candidate: dict[str, Any]) -> bool:
    runs = candidate.get("runs", [])
    if len(runs) < 2:
        return False
    return all(
        run.get("baseline_ok") is True
        and run.get("bypass_observed") == candidate.get("spoof_canary")
        and run.get("exact_mixed_observed") is None
        and run.get("underscore_alias_observed") is None
        and run.get("control_blocked") is True
        and run.get("control_baseline_ok") is True
        for run in runs[:2]
    )


def run_candidate_two_runs(auth_port: int, work_root: Path) -> dict[str, Any]:
    binary = ensure_asset("caddy-2.11.9")
    runs: list[dict[str, Any]] = []
    for run_number in (1, 2):
        cand = _run_config(
            label="candidate",
            expected_underscores=("X_Team.Role",),
            copy_headers=("Remote-User", "X_Team.Role"),
            auth_port=auth_port,
            run_number=run_number,
            work_root=work_root,
        )
        ctrl = _run_config(
            label="control",
            expected_underscores=("X_Team_Role",),
            copy_headers=("Remote-User", "X_Team_Role"),
            auth_port=auth_port,
            run_number=run_number,
            work_root=work_root,
        )
        runs.append(
            {
                "run": run_number,
                "baseline_ok": cand["baseline_ok"],
                "bypass_observed": cand["hyphen_observed"],
                "exact_mixed_observed": cand["exact_mixed_observed"],
                "underscore_alias_observed": cand["underscore_alias_observed"],
                "hyphen_probe_status": cand["hyphen_probe_status"],
                "control_baseline_ok": ctrl["baseline_ok"],
                "control_observed": ctrl["hyphen_observed"],
                "control_blocked": ctrl["hyphen_observed"] is None,
                "control_hyphen_probe_status": ctrl["hyphen_probe_status"],
            }
        )

    candidate: dict[str, Any] = {
        "id": "caddy-2.11.9-mixed-separator-allowlist-hyphen-variant",
        "status": "candidate; not maintainer-confirmed",
        "proxy": {
            "implementation": "caddy",
            "version": "2.11.9",
            "binary": str(binary.relative_to(PROJECT_ROOT)),
            "sha256": sha256_file(binary),
            "source_url": ASSETS["caddy-2.11.9"].url,
        },
        "backend": {
            "implementation": "php-cgi 8.3 FastCGI",
            "image": "php@sha256:19b402dd653a148ab6f93d2d7e001d17dab084563d6236c357539e105947e6be",
        },
        "spoof_canary": SPOOF_CANDIDATE,
        "control_canary": SPOOF_CONTROL,
        "minimized_config": minimized_template(
            expected_header="X_Team.Role", copy_header="X_Team.Role"
        ),
        "minimized_control_config": minimized_template(
            expected_header="X_Team_Role", copy_header="X_Team_Role"
        ),
        "minimized_request": (
            "GET /index.php with header `X-Team-Role: spoof-candidate-mixed` "
            "through Caddy's forward_auth copy_headers X_Team.Role + php_fastcgi"
        ),
        "expected_if_correct": (
            "Caddy 2.11.9 keeps the exactly allowlisted mixed header X_Team.Role and "
            "drops its hyphenated variant X-Team-Role before PHP; HTTP_X_TEAM_ROLE must be absent."
        ),
        "observed_summary": (
            "Caddy 2.11.9 kept X_Team.Role but failed to drop X-Team-Role because the "
            "hyphenated variant was computed by replacing only '_' and leaving '.', so "
            "PHP FastCGI received HTTP_X_TEAM_ROLE=spoof-candidate-mixed. A pure underscore "
            "allowlist (X_Team_Role) control correctly dropped X-Team-Role."
        ),
        "beyond_cited_examples": (
            "Not the cited Caddy advisory's exact underscore alias (Caddy <2.11.4), not the "
            "GoDoxy underscore alias, not the FrankenPHP/Slim/Traefik dot or HTTP- forms. "
            "This is a post-fix Caddy 2.11.9 behaviour in the new experimental "
            "expected_underscore_headers allowlist: a mixed '_' + '.' allowlist entry fails "
            "to suppress its hyphenated variant, which PHP folds onto the same variable."
        ),
        "bounded_search": (
            "Bounded local search only: Caddy v2.11.9 source (provisionHeaderAliasAllowlist, "
            "isHyphenatedVariant, serveHTTP), local PHP FastCGI probes, and the 10-config "
            "matrix in this repo. Not a full audit of Caddy, PHP, or all aliasing characters; "
            "candidate, not maintainer-confirmed, and prior art may exist outside the sources checked."
        ),
        "runs": runs,
    }
    candidate["reproduced_2_of_2"] = candidate_reproduced(candidate)
    return {
        "spoof_canary": SPOOF_CANDIDATE,
        "candidates": [candidate],
        "additional_candidates": 1 if candidate["reproduced_2_of_2"] else 0,
    }
