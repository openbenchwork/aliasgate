"""Start and stop real local proxy -> backend stacks (loopback only)."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from . import docker
from .assets import ensure_asset
from .backends import BackendSpec, RunningBackend, start_backend
from .configs import (
    ProxySpec,
    apache_config,
    caddy_reverse_proxy_config,
    haproxy_config,
    nginx_config,
    traefik_dynamic_config,
    traefik_static_config,
)
from .constants import PROXY_IMAGE
from .probe import ProbeResult, probe


class StackStartError(RuntimeError):
    pass


@dataclass
class RunningStack:
    spec: ProxySpec
    backend: RunningBackend
    proxy_port: int
    workdir: Path
    process: subprocess.Popen[bytes] | None = None
    container: docker.Container | None = None
    log_path: Path | None = None

    def probe(self, headers: dict[str, str] | None = None) -> ProbeResult:
        return probe(self.proxy_port, headers=headers)

    def logs(self) -> str:
        if self.container is not None:
            return self.container.logs()
        if self.log_path and self.log_path.exists():
            return self.log_path.read_text(errors="replace")[-4000:]
        return ""

    def stop(self) -> None:
        try:
            if self.container is not None:
                self.container.stop()
            if self.process is not None:
                if self.process.poll() is None:
                    try:
                        os.killpg(self.process.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    try:
                        self.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(self.process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        self.process.wait(timeout=5)
        finally:
            self.backend.stop()


def _start_host_process(
    cmd: list[str],
    *,
    workdir: Path,
    env_extra: dict[str, str],
    log_name: str,
) -> tuple[subprocess.Popen[bytes], Path]:
    workdir.mkdir(parents=True, exist_ok=True)
    log_path = workdir / log_name
    env = os.environ.copy()
    env.update(env_extra)
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            cmd,
            cwd=str(workdir),
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    return process, log_path


def start_stack(
    spec: ProxySpec,
    backend_spec: BackendSpec,
    *,
    name_prefix: str,
    network: str,
    auth_port: int,
    workdir: Path,
    timeout: float = 12.0,
) -> RunningStack:
    docker.ensure_proxy_image()
    workdir = workdir.resolve()

    backend = start_backend(
        backend_spec,
        name=f"{name_prefix}-be",
        network=network,
        host_port=docker.free_port(),
    )
    stack = RunningStack(
        spec=spec,
        backend=backend,
        proxy_port=0,
        workdir=workdir,
    )
    try:
        workdir.mkdir(parents=True, exist_ok=True)
        if spec.kind == "caddy":
            backend_port = backend.host_port
            proxy_port = docker.free_port()
            stack.proxy_port = proxy_port
            config_path = workdir / "Caddyfile"
            config_path.write_text(
                caddy_reverse_proxy_config(
                    listen_port=proxy_port,
                    backend_port=backend_port,
                    auth_port=auth_port,
                    expected_underscores=spec.expected_underscores,
                )
            )
            binary = ensure_asset(spec.asset_key or "")
            stack.process, stack.log_path = _start_host_process(
                [str(binary), "run", "--config", str(config_path), "--adapter", "caddyfile"],
                workdir=workdir,
                env_extra={
                    "HOME": str(workdir),
                    "XDG_CONFIG_HOME": str(workdir / "caddy-config"),
                    "XDG_DATA_HOME": str(workdir / "caddy-data"),
                },
                log_name="caddy.log",
            )
        elif spec.kind == "traefik":
            backend_port = backend.host_port
            proxy_port = docker.free_port()
            stack.proxy_port = proxy_port
            dynamic_path = workdir / "dynamic.yml"
            dynamic_path.write_text(traefik_dynamic_config("127.0.0.1", backend_port))
            static_path = workdir / "traefik.yml"
            static_path.write_text(
                traefik_static_config(
                    listen_port=proxy_port,
                    dynamic_path=str(dynamic_path),
                    alias_delete=spec.alias_delete,
                )
            )
            binary = ensure_asset(spec.asset_key or "")
            stack.process, stack.log_path = _start_host_process(
                [str(binary), "--configFile", str(static_path)],
                workdir=workdir,
                env_extra={"HOME": str(workdir)},
                log_name="traefik.log",
            )
        else:
            proxy_port = docker.free_port()
            stack.proxy_port = proxy_port
            config_file = workdir / {
                "nginx": "nginx.conf",
                "haproxy": "haproxy.cfg",
                "apache": "httpd.conf",
            }[spec.kind]
            if spec.kind == "nginx":
                config_file.write_text(
                    nginx_config(
                        backend.name,
                        backend_spec.container_port,
                        underscores_on=spec.underscores_on,
                    )
                )
            elif spec.kind == "haproxy":
                config_file.write_text(
                    haproxy_config(
                        backend.name,
                        backend_spec.container_port,
                        restrict_delete=spec.restrict_delete,
                    )
                )
            else:
                config_file.write_text(apache_config(backend.name, backend_spec.container_port))
            cmd = {
                "nginx": ["nginx", "-c", "/etc/aliasgate/nginx.conf"],
                "haproxy": ["haproxy", "-db", "-f", "/etc/aliasgate/haproxy.cfg"],
                "apache": ["httpd", "-f", "/etc/aliasgate/httpd.conf", "-DFOREGROUND"],
            }[spec.kind]
            container = docker.Container(
                name=f"{name_prefix}-px",
                image=PROXY_IMAGE,
                cmd=cmd,
                network=network,
                ports=[(proxy_port, 8080)],
                volumes=[(workdir, "/etc/aliasgate", "ro")],
            )
            container.start()
            stack.container = container

        deadline = time.monotonic() + timeout
        ready = False
        while time.monotonic() < deadline:
            if stack.process is not None and stack.process.poll() is not None:
                raise StackStartError(
                    f"proxy {spec.id} exited early ({stack.process.returncode}):\n{stack.logs()}"
                )
            if stack.container is not None and not stack.container.running():
                raise StackStartError(f"proxy {spec.id} container exited:\n{stack.logs()}")
            if docker.wait_tcp("127.0.0.1", stack.proxy_port, timeout=0.2):
                first = stack.probe()
                if first.status == 200 and first.body and first.body.get("backend"):
                    ready = True
                    break
            time.sleep(0.05)
        if not ready:
            raise StackStartError(f"proxy {spec.id} did not serve HTTP:\n{stack.logs()}")
        return stack
    except Exception:
        stack.stop()
        raise
