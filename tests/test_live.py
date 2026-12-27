from __future__ import annotations

from pathlib import Path

import pytest

from aliasgate import docker
from aliasgate.advisories import run_caddy_advisory_case
from aliasgate.authserver import AuthServer
from aliasgate.backends import BACKEND_SPECS
from aliasgate.candidate import run_candidate_two_runs
from aliasgate.configs import PROXY_SPECS
from aliasgate.constants import (
    LEGIT_TRACE,
    SPOOF_DOT,
    SPOOF_UNDERSCORE,
    WORK_DIR,
)
from aliasgate.probe import baseline_ok, legit_from_probe, verdict_from_probe
from aliasgate.stacks import start_stack

pytestmark = pytest.mark.live


def _spec(spec_id: str):
    return next(spec for spec in PROXY_SPECS if spec.id == spec_id)


def _backend(name: str):
    return next(spec for spec in BACKEND_SPECS if spec.name == name)


def test_live_caddy_2119_balanced_blocks_aliases_and_passes_legit() -> None:
    assert docker.docker_available()
    docker.cleanup_prefix("aliasgate-")
    network = "aliasgate-live-caddy"
    docker.create_network(network)
    stack = None
    try:
        with AuthServer() as auth:
            stack = start_stack(
                _spec("caddy-2.11.9-balanced"),
                _backend("php"),
                name_prefix="aliasgate-live-caddy",
                network=network,
                auth_port=auth.port,
                workdir=WORK_DIR / "pytest-caddy",
            )
            baseline = baseline_ok(stack.probe())
            under = verdict_from_probe(stack.probe({"Remote_Groups": SPOOF_UNDERSCORE}), SPOOF_UNDERSCORE)
            dot = verdict_from_probe(stack.probe({"Remote.Groups": SPOOF_DOT}), SPOOF_DOT)
            legit = legit_from_probe(stack.probe({"X_Legit_Trace": LEGIT_TRACE}))
        assert baseline["baseline_ok"] is True
        assert under["spoof_blocked"] is True
        assert dot["spoof_blocked"] is True
        assert legit["legit_underscore_passes"] is True
    finally:
        if stack is not None:
            stack.stop()
        docker.remove_network(network)
        docker.cleanup_prefix("aliasgate-")


def test_live_haproxy_default_leaks_aliases_with_php_backend() -> None:
    assert docker.docker_available()
    docker.cleanup_prefix("aliasgate-")
    network = "aliasgate-live-haproxy"
    docker.create_network(network)
    stack = None
    try:
        with AuthServer() as auth:
            stack = start_stack(
                _spec("haproxy-3.2.31-default"),
                _backend("php"),
                name_prefix="aliasgate-live-haproxy",
                network=network,
                auth_port=auth.port,
                workdir=WORK_DIR / "pytest-haproxy",
            )
            under = verdict_from_probe(stack.probe({"Remote_Groups": SPOOF_UNDERSCORE}), SPOOF_UNDERSCORE)
            dot = verdict_from_probe(stack.probe({"Remote.Groups": SPOOF_DOT}), SPOOF_DOT)
            legit = legit_from_probe(stack.probe({"X_Legit_Trace": LEGIT_TRACE}))
        assert under["spoof_observed"] == SPOOF_UNDERSCORE
        assert dot["spoof_observed"] == SPOOF_DOT
        assert legit["legit_underscore_passes"] is True
    finally:
        if stack is not None:
            stack.stop()
        docker.remove_network(network)
        docker.cleanup_prefix("aliasgate-")


def test_live_caddy_2113_underscore_alias_with_wsgi_backend() -> None:
    assert docker.docker_available()
    docker.cleanup_prefix("aliasgate-")
    network = "aliasgate-live-wsgi"
    docker.create_network(network)
    stack = None
    try:
        with AuthServer() as auth:
            stack = start_stack(
                _spec("caddy-2.11.3-default"),
                _backend("wsgi"),
                name_prefix="aliasgate-live-wsgi",
                network=network,
                auth_port=auth.port,
                workdir=WORK_DIR / "pytest-wsgi",
            )
            under = verdict_from_probe(stack.probe({"Remote_Groups": SPOOF_UNDERSCORE}), SPOOF_UNDERSCORE)
            dot = verdict_from_probe(stack.probe({"Remote.Groups": SPOOF_DOT}), SPOOF_DOT)
            legit = legit_from_probe(stack.probe({"X_Legit_Trace": LEGIT_TRACE}))
        assert under["spoof_observed"] == SPOOF_UNDERSCORE
        assert dot["spoof_observed"] is None
        assert legit["legit_underscore_passes"] is True
    finally:
        if stack is not None:
            stack.stop()
        docker.remove_network(network)
        docker.cleanup_prefix("aliasgate-")


def test_live_candidate_reproduces_twice() -> None:
    assert docker.docker_available()
    docker.cleanup_prefix("aliasgate-")
    try:
        with AuthServer() as auth:
            report = run_candidate_two_runs(auth.port, WORK_DIR / "pytest-candidate")
        assert report["additional_candidates"] == 1
        candidate = report["candidates"][0]
        assert candidate["reproduced_2_of_2"] is True
        assert [run["bypass_observed"] for run in candidate["runs"]] == [
            "spoof-candidate-mixed",
            "spoof-candidate-mixed",
        ]
    finally:
        docker.cleanup_prefix("aliasgate-")


def test_live_caddy_advisory_bad_vs_fixed() -> None:
    assert docker.docker_available()
    docker.cleanup_prefix("aliasgate-")
    try:
        with AuthServer() as auth:
            bad = run_caddy_advisory_case(
                "2.11.3", auth_port=auth.port, run_dir=Path(WORK_DIR / "pytest-advisory")
            )
            fixed = run_caddy_advisory_case(
                "2.11.4", auth_port=auth.port, run_dir=Path(WORK_DIR / "pytest-advisory")
            )
        assert bad["observed_spoof"] == bad["spoof_canary"]
        assert fixed["observed_spoof"] is None
        assert bad["baseline_ok"] is True
        assert fixed["baseline_ok"] is True
    finally:
        docker.cleanup_prefix("aliasgate-")
