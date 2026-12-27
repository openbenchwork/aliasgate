"""Reproduce cited advisory bad-vs-fixed behaviour with pinned real versions."""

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
    SPOOF_ADVISORY_CADDY,
    SPOOF_ADVISORY_FP_DOT,
    SPOOF_ADVISORY_FP_UNDER,
)
from .hostproc import HostProcess
from .probe import ProbeResult, probe


def _version_output(cmd: list[str]) -> str:
    proc = docker.run(cmd, timeout=30, check=False)
    text = (proc.stdout + "\n" + proc.stderr).strip()
    return text.splitlines()[0] if text else ""


def _probe_fcgi(port: int, headers: dict[str, str] | None = None) -> ProbeResult:
    return probe(port, headers=headers, path="/index.php", timeout=8.0)


def _wait_probe(
    port: int,
    *,
    path: str = "/",
    timeout: float = 15.0,
    process: HostProcess | None = None,
) -> ProbeResult:
    deadline = time.monotonic() + timeout
    last = ProbeResult(None, None, None, "not started", False)
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"proxy exited early ({process.poll()}):\n{process.logs()}")
        last = probe(port, path=path, timeout=2.0)
        if last.status is not None:
            return last
        time.sleep(0.05)
    raise RuntimeError(f"proxy did not serve HTTP: {last.error}")


def run_caddy_advisory_case(
    version: str,
    *,
    auth_port: int,
    run_dir: Path,
) -> dict[str, Any]:
    key = f"caddy-{version}"
    binary = ensure_asset(key)
    workdir = (run_dir / key).resolve()
    fcgi = start_php_fcgi(
        name=f"aliasgate-adv-caddy-{version.replace('.', '')}",
        host_port=docker.free_port(),
    )
    port = docker.free_port()
    config_path = workdir / "Caddyfile"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(
        caddy_php_fastcgi_config(
            listen_port=port,
            app_dir=str(PHP_FCGI_APP_DIR),
            auth_port=auth_port,
            fcgi_port=fcgi.host_port,
        )
    )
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
        _wait_probe(port, path="/index.php", process=proc)
        baseline = _probe_fcgi(port)
        spoof = _probe_fcgi(port, {"Remote_Groups": SPOOF_ADVISORY_CADDY})
        baseline_body = baseline.body or {}
        spoof_body = spoof.body or {}
        baseline_ok = bool(
            baseline.probe_ok
            and baseline_body.get("remote_user") == "trusted-alice"
            and baseline_body.get("remote_groups") in (None, "")
        )
        return {
            "version": version,
            "binary": str(binary.relative_to(PROJECT_ROOT)),
            "sha256": sha256_file(binary),
            "source_url": ASSETS[key].url,
            "version_output": _version_output([str(binary), "version"]),
            "spoof_header": "Remote_Groups",
            "spoof_canary": SPOOF_ADVISORY_CADDY,
            "observed_spoof": spoof_body.get("remote_groups"),
            "baseline_ok": baseline_ok,
            "baseline_remote_user": baseline_body.get("remote_user"),
            "baseline_remote_groups": baseline_body.get("remote_groups"),
            "probe_status": spoof.status,
            "probe_ok": spoof.probe_ok,
        }
    finally:
        proc.stop()
        fcgi.stop()


def run_frankenphp_advisory_case(version: str, *, run_dir: Path) -> dict[str, Any]:
    key = f"frankenphp-{version}"
    binary = ensure_asset(key)
    workdir = (run_dir / key).resolve()
    port = docker.free_port()
    proc = HostProcess(
        [
            str(binary),
            "php-server",
            "--listen",
            f"127.0.0.1:{port}",
            "--root",
            str(PHP_FCGI_APP_DIR),
        ],
        cwd=workdir,
        log_path=workdir / "frankenphp.log",
        env_extra={
            "HOME": str(workdir),
            "XDG_CONFIG_HOME": str(workdir / "config"),
            "XDG_DATA_HOME": str(workdir / "data"),
        },
    ).start()
    try:
        _wait_probe(port, process=proc)
        baseline = probe(port)
        dot = probe(port, headers={"X.Authenticated.User": SPOOF_ADVISORY_FP_DOT})
        under = probe(port, headers={"X_Authenticated_User": SPOOF_ADVISORY_FP_UNDER})
        baseline_body = baseline.body or {}
        dot_body = dot.body or {}
        under_body = under.body or {}
        baseline_ok = bool(
            baseline.probe_ok and baseline_body.get("x_authenticated_user") is None
        )
        return {
            "version": version,
            "binary": str(binary.relative_to(PROJECT_ROOT)),
            "sha256": sha256_file(binary),
            "source_url": ASSETS[key].url,
            "version_output": _version_output([str(binary), "version"]),
            "spoof_header": "X.Authenticated.User",
            "spoof_canary": SPOOF_ADVISORY_FP_DOT,
            "observed_spoof": dot_body.get("x_authenticated_user"),
            "underscore_header": "X_Authenticated_User",
            "underscore_canary": SPOOF_ADVISORY_FP_UNDER,
            "observed_underscore": under_body.get("x_authenticated_user"),
            "baseline_ok": baseline_ok,
            "baseline_x_authenticated_user": baseline_body.get("x_authenticated_user"),
            "probe_status": dot.status,
            "probe_ok": dot.probe_ok,
        }
    finally:
        proc.stop()


def advisory_reproduced(entry: dict[str, Any]) -> bool:
    bad = entry["bad"]
    fixed = entry["fixed"]
    canary = entry["spoof_canary"]
    return bool(
        bad.get("baseline_ok")
        and fixed.get("baseline_ok")
        and bad.get("observed_spoof") == canary
        and fixed.get("observed_spoof") is None
        and bad.get("sha256")
        and fixed.get("sha256")
        and bad.get("sha256") != fixed.get("sha256")
        and bad.get("version") != fixed.get("version")
    )


def run_all_advisories(auth_port: int, work_root: Path) -> dict[str, Any]:
    run_dir = work_root / "advisories"
    caddy_bad = run_caddy_advisory_case("2.11.3", auth_port=auth_port, run_dir=run_dir)
    caddy_fixed = run_caddy_advisory_case("2.11.4", auth_port=auth_port, run_dir=run_dir)
    caddy = {
        "id": "Caddy-CVE-2026-52845",
        "advisory": "Caddy",
        "title": "FastCGI header normalization bypass in forward_auth copy_headers",
        "url": "https://github.com/caddyserver/caddy/security/advisories/GHSA-f59h-q822-g45g",
        "spoof_canary": SPOOF_ADVISORY_CADDY,
        "bad": caddy_bad,
        "fixed": caddy_fixed,
    }
    caddy["reproduced"] = advisory_reproduced(caddy)

    fp_bad = run_frankenphp_advisory_case("1.12.4", run_dir=run_dir)
    fp_fixed = run_frankenphp_advisory_case("1.13.0", run_dir=run_dir)
    franken = {
        "id": "FrankenPHP-GHSA-qcrp-8483-f2f2",
        "advisory": "FrankenPHP",
        "title": "Authentication bypass by spoofing via dot-form header name aliasing",
        "url": "https://github.com/php/frankenphp/security/advisories/GHSA-qcrp-8483-f2f2",
        "spoof_canary": SPOOF_ADVISORY_FP_DOT,
        "bad": fp_bad,
        "fixed": fp_fixed,
    }
    franken["reproduced"] = advisory_reproduced(franken)

    advisories = [caddy, franken]
    return {
        "cited_advisories": ["Caddy", "GoDoxy", "FrankenPHP"],
        "notes": (
            "FrankenPHP bad case uses v1.12.4, inside the advisory's affected range <= 1.12.7, "
            "because the current v1.12.7 GitHub release binary reports Caddy v2.11.7 and did "
            "not reproduce the dot alias in Caddy server mode in a local check."
        ),
        "advisories": advisories,
        "advisories_reproduced": sum(1 for item in advisories if item["reproduced"]),
    }
