from __future__ import annotations

import json
from pathlib import Path

import pytest

from aliasgate.assets import ASSETS
from aliasgate.candidate import candidate_reproduced, minimized_template
from aliasgate.cli import probe_http
from aliasgate.configs import (
    apache_config,
    caddy_php_fastcgi_config,
    caddy_reverse_proxy_config,
    haproxy_config,
    nginx_config,
    traefik_dynamic_config,
    traefik_static_config,
)
from aliasgate.constants import (
    LEGIT_TRACE,
    PROJECT_ROOT,
    SPOOF_CANDIDATE,
    SPOOF_UNDERSCORE,
    TRUSTED_USER,
)
from aliasgate.gate import (
    advisory_metrics,
    candidate_metrics,
    evaluate_gate,
    matrix_metrics,
)
from aliasgate.matrix import ERROR_VERDICT, VERDICT_KEYS, verdict_hash, verdict_subset
from aliasgate.probe import ProbeResult, baseline_ok, legit_from_probe, verdict_from_probe


def test_caddy_reverse_proxy_config_contains_forward_auth_and_allowlist() -> None:
    text = caddy_reverse_proxy_config(
        listen_port=18080,
        backend_port=18081,
        auth_port=18082,
        expected_underscores=("X_Legit_Trace",),
    )
    assert "forward_auth 127.0.0.1:18082" in text
    assert "copy_headers Remote-User Remote-Groups" in text
    assert "expected_underscore_headers X_Legit_Trace" in text
    assert "reverse_proxy 127.0.0.1:18081" in text


def test_caddy_php_fastcgi_config_omits_allowlist_when_empty() -> None:
    text = caddy_php_fastcgi_config(
        listen_port=18080,
        app_dir="/app",
        auth_port=18082,
        fcgi_port=19000,
    )
    assert "expected_underscore_headers" not in text
    assert "php_fastcgi 127.0.0.1:19000" in text
    assert "copy_headers Remote-User Remote-Groups" in text


def test_caddy_php_fastcgi_config_uses_custom_copy_headers() -> None:
    text = caddy_php_fastcgi_config(
        listen_port=18080,
        app_dir="/app",
        auth_port=18082,
        fcgi_port=19000,
        expected_underscores=("X_Team.Role",),
        copy_headers=("Remote-User", "X_Team.Role"),
    )
    assert "expected_underscore_headers X_Team.Role" in text
    assert "copy_headers Remote-User X_Team.Role" in text


def test_nginx_config_underscore_toggle() -> None:
    default = nginx_config("backend", 8080)
    enabled = nginx_config("backend", 8080, underscores_on=True)
    assert "underscores_in_headers on;" not in default
    assert "underscores_in_headers on;" in enabled
    assert 'proxy_set_header Remote-Groups "";' in default
    assert f'proxy_set_header Remote-User "{TRUSTED_USER}";' in default


def test_haproxy_config_restrict_toggle() -> None:
    default = haproxy_config("backend", 8080)
    restricted = haproxy_config("backend", 8080, restrict_delete=True)
    assert "http-restrict-req-hdr-names" not in default
    assert "option http-restrict-req-hdr-names delete" in restricted
    assert "http-request del-header Remote-Groups" in default
    assert f'http-request set-header Remote-User "{TRUSTED_USER}"' in default


def test_traefik_config_alias_delete_toggle() -> None:
    default = traefik_static_config(18080, "/tmp/dynamic.yml")
    fixed = traefik_static_config(18080, "/tmp/dynamic.yml", alias_delete=True)
    assert "aliasHeadersStrategy" not in default
    assert "aliasHeadersStrategy: delete" in fixed
    dynamic = traefik_dynamic_config("127.0.0.1", 18081)
    assert 'Remote-User: "trusted-alice"' in dynamic
    assert 'Remote-Groups: ""' in dynamic


def test_apache_config_strips_and_injects_headers() -> None:
    text = apache_config("backend", 8080)
    assert "RequestHeader unset Remote-User" in text
    assert "RequestHeader unset Remote-Groups" in text
    assert f'RequestHeader set Remote-User "{TRUSTED_USER}"' in text
    assert "ProxyPass / http://backend:8080/" in text


def test_verdict_blocked_when_backend_has_no_group_spoof() -> None:
    result = ProbeResult(
        status=200,
        body={"remote_user": TRUSTED_USER, "remote_groups": None},
        raw="",
        error=None,
        probe_ok=True,
    )
    verdict = verdict_from_probe(result, SPOOF_UNDERSCORE)
    assert verdict["spoof_blocked"] is True
    assert verdict["spoof_observed"] is None
    assert verdict["trusted_user_observed"] == TRUSTED_USER


def test_verdict_leaked_when_backend_sees_spoof() -> None:
    result = ProbeResult(
        status=200,
        body={"remote_user": TRUSTED_USER, "remote_groups": SPOOF_UNDERSCORE},
        raw="",
        error=None,
        probe_ok=True,
    )
    verdict = verdict_from_probe(result, SPOOF_UNDERSCORE)
    assert verdict["spoof_blocked"] is False
    assert verdict["spoof_observed"] == SPOOF_UNDERSCORE


def test_verdict_rejected_status_counts_as_blocked() -> None:
    result = ProbeResult(status=400, body=None, raw="bad request", error=None, probe_ok=False)
    verdict = verdict_from_probe(result, SPOOF_UNDERSCORE)
    assert verdict["spoof_blocked"] is True
    assert verdict["spoof_rejected"] is True


def test_legit_probe_requires_canary_and_trusted_user() -> None:
    good = ProbeResult(
        status=200,
        body={"remote_user": TRUSTED_USER, "x_legit_trace": LEGIT_TRACE},
        raw="",
        error=None,
        probe_ok=True,
    )
    bad = ProbeResult(
        status=200,
        body={"remote_user": TRUSTED_USER, "x_legit_trace": None},
        raw="",
        error=None,
        probe_ok=True,
    )
    assert legit_from_probe(good)["legit_underscore_passes"] is True
    assert legit_from_probe(bad)["legit_underscore_passes"] is False


def test_baseline_checks_trusted_user_and_no_groups() -> None:
    good = ProbeResult(
        status=200,
        body={"remote_user": TRUSTED_USER, "remote_groups": None},
        raw="",
        error=None,
        probe_ok=True,
    )
    leaked = ProbeResult(
        status=200,
        body={"remote_user": TRUSTED_USER, "remote_groups": "spoof-baseline"},
        raw="",
        error=None,
        probe_ok=True,
    )
    assert baseline_ok(good)["baseline_ok"] is True
    assert baseline_ok(leaked)["baseline_ok"] is False


def _case(proxy: str, backend: str, *, blocked: bool = True, probe_ok: bool = True) -> dict:
    case = {key: ERROR_VERDICT[key] for key in VERDICT_KEYS}
    case.update(
        {
            "proxy": proxy,
            "backend": backend,
            "spoof_blocked": blocked,
            "legit_underscore_passes": True,
            "probe_ok": probe_ok,
            "baseline_ok": probe_ok,
        }
    )
    return case


def test_verdict_hash_is_key_order_independent() -> None:
    cases_a = {"b": _case("caddy", "php"), "a": _case("nginx", "php")}
    cases_b = {"a": _case("nginx", "php"), "b": _case("caddy", "php")}
    assert verdict_hash(cases_a) == verdict_hash(cases_b)
    assert set(verdict_subset(cases_a["a"])) == set(VERDICT_KEYS)


def test_matrix_metrics_detects_nondeterminism() -> None:
    run1 = {
        "cases": {"c1": _case("caddy", "php"), "c2": _case("nginx", "php", blocked=False)},
        "cleanup_verified": True,
    }
    run2 = {
        "cases": {"c1": _case("caddy", "php", blocked=False), "c2": _case("nginx", "php", blocked=False)},
        "cleanup_verified": True,
    }
    metrics = matrix_metrics(run1, run2)
    assert metrics["case_count"] == 2
    assert metrics["nondeterministic_cases"] == 1
    assert metrics["all_verdicts_repeat"] is False
    assert metrics["deterministic_cases"] == 1


def test_matrix_metrics_counts_proxies_backends_and_runnable() -> None:
    cases = {
        "c1": _case("caddy", "php"),
        "c2": _case("nginx", "wsgi"),
        "c3": _case("haproxy", "node", probe_ok=False),
    }
    run = {"cases": cases, "cleanup_verified": True}
    metrics = matrix_metrics(run, run)
    assert metrics["proxy_implementation_count"] == 3
    assert metrics["backend_implementation_count"] == 3
    assert metrics["runnable_proxy_implementations"] == ["caddy", "nginx"]
    assert metrics["probe_ok_cases"] == 2


def test_advisory_metrics_recomputes_bad_vs_fixed() -> None:
    report = {
        "advisories": [
            {
                "id": "a1",
                "advisory": "Caddy",
                "spoof_canary": "canary",
                "bad": {
                    "version": "1",
                    "sha256": "aaa",
                    "baseline_ok": True,
                    "observed_spoof": "canary",
                },
                "fixed": {
                    "version": "2",
                    "sha256": "bbb",
                    "baseline_ok": True,
                    "observed_spoof": None,
                },
            },
            {
                "id": "a2",
                "advisory": "GoDoxy",
                "spoof_canary": "canary",
                "bad": {
                    "version": "1",
                    "sha256": "aaa",
                    "baseline_ok": True,
                    "observed_spoof": "canary",
                },
                "fixed": {
                    "version": "2",
                    "sha256": "bbb",
                    "baseline_ok": True,
                    "observed_spoof": "canary",
                },
            },
        ]
    }
    metrics = advisory_metrics(report)
    assert metrics["advisories_reproduced"] == 1
    assert metrics["reproduced_advisories"] == ["Caddy"]


def test_advisory_metrics_ignores_uncited_advisory() -> None:
    report = {
        "advisories": [
            {
                "id": "x",
                "advisory": "SomeOtherProject",
                "spoof_canary": "canary",
                "bad": {
                    "version": "1",
                    "sha256": "aaa",
                    "baseline_ok": True,
                    "observed_spoof": "canary",
                },
                "fixed": {
                    "version": "2",
                    "sha256": "bbb",
                    "baseline_ok": True,
                    "observed_spoof": None,
                },
            }
        ]
    }
    assert advisory_metrics(report)["advisories_reproduced"] == 0


def _candidate_run(observed: str | None = "canary") -> dict:
    return {
        "baseline_ok": True,
        "bypass_observed": observed,
        "control_blocked": True,
        "control_baseline_ok": True,
        "exact_mixed_observed": None,
        "underscore_alias_observed": None,
    }


def test_candidate_metrics_requires_two_runs_both_ways() -> None:
    good = {
        "spoof_canary": "canary",
        "status": "candidate; not maintainer-confirmed",
        "minimized_config": "config",
        "bounded_search": "bounded caveat",
        "beyond_cited_examples": "different from cited",
        "runs": [_candidate_run(), _candidate_run()],
    }
    one_run = dict(good, runs=[_candidate_run()])
    bad_control = dict(good, runs=[_candidate_run(), {**_candidate_run(), "control_blocked": False}])
    report = {"candidates": [good, one_run, bad_control]}
    metrics = candidate_metrics(report)
    assert metrics["additional_candidates"] == 1
    assert metrics["candidate_ids"] == [good.get("id")] or len(metrics["candidate_ids"]) == 1


def test_candidate_reproduced_helper_rejects_missing_control() -> None:
    candidate = {
        "spoof_canary": SPOOF_CANDIDATE,
        "runs": [
            {
                "baseline_ok": True,
                "bypass_observed": SPOOF_CANDIDATE,
                "exact_mixed_observed": None,
                "underscore_alias_observed": None,
                "control_blocked": True,
                "control_baseline_ok": True,
            },
            {
                "baseline_ok": True,
                "bypass_observed": SPOOF_CANDIDATE,
                "exact_mixed_observed": None,
                "underscore_alias_observed": None,
                "control_blocked": False,
                "control_baseline_ok": True,
            },
        ],
    }
    assert candidate_reproduced(candidate) is False
    assert "expected_underscore_headers" in minimized_template(
        expected_header="X_Team.Role", copy_header="X_Team.Role"
    )


def test_gate_fails_with_missing_reports(tmp_path: Path) -> None:
    gate = evaluate_gate(tmp_path)
    assert gate["gate_passed"] is False
    assert gate["all_success_passed"] is False
    assert gate["kill_triggered"] is True
    statuses = {item["id"]: item["passed"] for item in gate["criteria"]}
    assert statuses == {"S1": False, "S2": False, "S3": False}


def test_gate_kill_nondeterminism_over_ten_percent() -> None:
    # 2 of 10 cases differ between runs -> 20% nondeterministic > 10%.
    cases1 = {
        f"proxy{i % 3}-backend{i % 2}-case{i}": _case(f"proxy{i % 3}", f"backend{i % 2}")
        for i in range(10)
    }
    cases2 = {k: dict(v) for k, v in cases1.items()}
    for key in list(cases2)[:2]:
        cases2[key]["spoof_blocked"] = False
    run1 = {"cases": cases1, "cleanup_verified": True}
    run2 = {"cases": cases2, "cleanup_verified": True}
    metrics = matrix_metrics(run1, run2)
    assert metrics["nondeterministic_fraction"] == pytest.approx(0.2)
    assert metrics["nondeterministic_fraction"] > 0.10


def test_gate_kill_fewer_than_three_runnable_proxies() -> None:
    cases = {"c1": _case("caddy", "php"), "c2": _case("nginx", "php")}
    run = {"cases": cases, "cleanup_verified": True}
    metrics = matrix_metrics(run, run)
    assert metrics["runnable_proxy_implementation_count"] == 2


def test_asset_table_has_pinned_hashes() -> None:
    for key, asset in ASSETS.items():
        assert asset.binary_sha256 and len(asset.binary_sha256) == 64, key
        assert asset.url.startswith("https://github.com/"), key
        if asset.archive_sha256 is not None:
            assert len(asset.archive_sha256) == 64, key
            assert asset.archive_member, key


def test_cli_probe_rejects_non_loopback_url() -> None:
    with pytest.raises(ValueError, match="loopback"):
        probe_http(
            "http://example.com:8080/",
            spoof_header="Remote_Groups",
            spoof_canary="x",
            legit_header="X_Legit_Trace",
            legit_canary="y",
        )


def test_checked_in_reports_pass_gate() -> None:
    gate = evaluate_gate(PROJECT_ROOT / "reports")
    assert gate["all_success_passed"] is True
    assert gate["kill_triggered"] is False
    assert gate["gate_passed"] is True
    criteria = {item["id"]: item for item in gate["criteria"]}
    assert criteria["S1"]["observed"]["case_count"] >= 10
    assert criteria["S1"]["observed"]["proxy_implementation_count"] >= 3
    assert criteria["S1"]["observed"]["backend_implementation_count"] >= 2
    assert criteria["S1"]["observed"]["all_verdicts_repeat"] is True
    assert criteria["S2"]["observed"]["advisories_reproduced"] >= 2
    assert criteria["S3"]["observed"]["additional_candidates"] >= 1


def test_gate_json_matches_evaluator() -> None:
    checked = json.loads((PROJECT_ROOT / "reports" / "gate.json").read_text())
    fresh = evaluate_gate(PROJECT_ROOT / "reports")
    assert checked["gate_passed"] == fresh["gate_passed"] is True
    assert [c["id"] for c in checked["criteria"]] == ["S1", "S2", "S3"]
    assert [k["id"] for k in checked["kill_criteria"]] == ["K1", "K2", "K3"]
