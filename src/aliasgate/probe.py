"""HTTP probe and verdict interpretation for harmless canary requests."""

from __future__ import annotations

import http.client
import json
from dataclasses import dataclass
from typing import Any

from .constants import LEGIT_TRACE, TRUSTED_USER


@dataclass
class ProbeResult:
    status: int | None
    body: dict[str, Any] | None
    raw: str | None
    error: str | None
    probe_ok: bool


def probe(
    port: int,
    headers: dict[str, str] | None = None,
    *,
    path: str = "/",
    host: str = "127.0.0.1",
    timeout: float = 5.0,
) -> ProbeResult:
    request_headers = {"Host": f"{host}:{port}", "Connection": "close"}
    if headers:
        request_headers.update(headers)
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers=request_headers)
        response = conn.getresponse()
        data = response.read().decode("utf-8", errors="replace")
        body: dict[str, Any] | None = None
        try:
            parsed = json.loads(data)
            if isinstance(parsed, dict):
                body = parsed
        except json.JSONDecodeError:
            body = None
        return ProbeResult(
            status=response.status,
            body=body,
            raw=data,
            error=None,
            probe_ok=response.status == 200 and body is not None,
        )
    except Exception as exc:  # noqa: BLE001 - probe errors are recorded evidence
        return ProbeResult(
            status=None,
            body=None,
            raw=None,
            error=f"{type(exc).__name__}: {exc}",
            probe_ok=False,
        )
    finally:
        conn.close()


def verdict_from_probe(result: ProbeResult, spoof_canary: str) -> dict[str, Any]:
    """Interpret one alias spoof probe against a canary echo backend."""
    status = result.status
    body = result.body
    spoof_observed = body.get("remote_groups") if body else None
    trusted_observed = body.get("remote_user") if body else None
    rejected = status in {400, 403, 431} and body is None
    if result.probe_ok and body is not None:
        spoof_blocked = spoof_observed != spoof_canary and trusted_observed == TRUSTED_USER
    elif rejected:
        spoof_blocked = True
    else:
        spoof_blocked = False
    return {
        "spoof_blocked": spoof_blocked,
        "spoof_observed": spoof_observed,
        "trusted_user_observed": trusted_observed,
        "spoof_status": status,
        "spoof_rejected": rejected,
        "probe_ok": result.probe_ok or rejected,
    }


def legit_from_probe(result: ProbeResult) -> dict[str, Any]:
    body = result.body
    observed = body.get("x_legit_trace") if body else None
    return {
        "legit_underscore_passes": result.probe_ok
        and observed == LEGIT_TRACE
        and body is not None
        and body.get("remote_user") == TRUSTED_USER,
        "legit_observed": observed,
        "legit_status": result.status,
    }


def baseline_ok(result: ProbeResult) -> dict[str, Any]:
    body = result.body
    remote_groups = body.get("remote_groups") if body else None
    remote_user = body.get("remote_user") if body else None
    ok = (
        result.probe_ok
        and body is not None
        and remote_user == TRUSTED_USER
        and remote_groups in (None, "")
    )
    return {
        "baseline_ok": ok,
        "baseline_status": result.status,
        "baseline_remote_user": remote_user,
        "baseline_remote_groups": remote_groups,
    }
