"""Real canary echo backends (PHP, WSGI, Node) running locally."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from . import docker
from .constants import APPS_DIR, NODE_IMAGE, PHP_FCGI_APP_DIR, PHP_IMAGE, PY_BACKEND_IMAGE
from .probe import probe


@dataclass(frozen=True)
class BackendSpec:
    name: str
    image: str
    container_port: int
    cmd: tuple[str, ...]
    app_dir: Path
    version: str


BACKEND_SPECS: tuple[BackendSpec, ...] = (
    BackendSpec(
        name="php",
        image=PHP_IMAGE,
        container_port=8080,
        cmd=("php", "-S", "0.0.0.0:8080", "/app/index.php"),
        app_dir=APPS_DIR / "php",
        version="PHP 8.3.38 (php:8.3-cli)",
    ),
    BackendSpec(
        name="wsgi",
        image=PY_BACKEND_IMAGE,
        container_port=8080,
        cmd=(
            "gunicorn",
            "--bind",
            "0.0.0.0:8080",
            "--workers",
            "1",
            "--header-map",
            "dangerous",
            "--access-logfile",
            "-",
            "--error-logfile",
            "-",
            "app:app",
        ),
        app_dir=APPS_DIR / "wsgi",
        version="gunicorn 23.0.0 on Python 3.12 (--header-map=dangerous)",
    ),
    BackendSpec(
        name="node",
        image=NODE_IMAGE,
        container_port=8080,
        cmd=("node", "/app/server.js"),
        app_dir=APPS_DIR / "node",
        version="Node 24 (node:24-bookworm)",
    ),
)


class BackendStartError(RuntimeError):
    pass


class RunningBackend:
    def __init__(self, spec: BackendSpec, container: docker.Container, host_port: int) -> None:
        self.spec = spec
        self.container = container
        self.host_port = host_port

    @property
    def name(self) -> str:
        return self.container.name

    def probe(self) -> bool:
        result = probe(self.host_port, timeout=2.0)
        return bool(result.probe_ok and result.body and result.body.get("backend") == self.spec.name)

    def stop(self) -> None:
        self.container.stop()

    def logs(self) -> str:
        return self.container.logs()


def start_backend(
    spec: BackendSpec,
    *,
    name: str,
    network: str,
    host_port: int,
    timeout: float = 15.0,
) -> RunningBackend:
    docker.ensure_image(spec.image)
    if spec.image == PY_BACKEND_IMAGE:
        docker.ensure_python_backend_image()
    container = docker.Container(
        name=name,
        image=spec.image,
        cmd=list(spec.cmd),
        network=network,
        ports=[(host_port, spec.container_port)],
        volumes=[(spec.app_dir, "/app", "ro")],
    )
    container.start()
    backend = RunningBackend(spec, container, host_port)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if container.running() and backend.probe():
            return backend
        time.sleep(0.1)
    logs = container.logs()
    container.stop()
    raise BackendStartError(f"backend {spec.name} ({name}) did not become ready:\n{logs}")


class RunningPhpFcgi:
    def __init__(self, container: docker.Container, host_port: int, mount_path: str) -> None:
        self.container = container
        self.host_port = host_port
        self.mount_path = mount_path

    def stop(self) -> None:
        self.container.stop()

    def logs(self) -> str:
        return self.container.logs()


def start_php_fcgi(name: str, host_port: int, timeout: float = 15.0) -> RunningPhpFcgi:
    """Start real PHP 8.3 FastCGI (php-cgi) with the app mounted at the same path."""
    docker.ensure_image(PHP_IMAGE)
    mount_path = str(PHP_FCGI_APP_DIR)
    container = docker.Container(
        name=name,
        image=PHP_IMAGE,
        cmd=["php-cgi", "-b", "0.0.0.0:9000"],
        ports=[(host_port, 9000)],
        volumes=[(PHP_FCGI_APP_DIR, mount_path, "ro")],
    )
    container.start()
    if not docker.wait_tcp("127.0.0.1", host_port, timeout=timeout):
        logs = container.logs()
        container.stop()
        raise BackendStartError(f"php-cgi ({name}) did not become ready:\n{logs}")
    return RunningPhpFcgi(container, host_port, mount_path)
