"""Docker helpers for real local proxy and backend containers."""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from .constants import ALPINE_IMAGE, PROJECT_ROOT, PROXY_IMAGE, PY_BACKEND_IMAGE, PYTHON_IMAGE


class DockerError(RuntimeError):
    pass


def run(
    args: list[str],
    *,
    timeout: float = 120,
    check: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        args,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise DockerError(
            f"command failed ({proc.returncode}): {' '.join(args)}\n"
            f"stdout: {proc.stdout[-2000:]}\nstderr: {proc.stderr[-2000:]}"
        )
    return proc


def docker_available() -> bool:
    try:
        return run(["docker", "info"], timeout=20, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def image_exists(ref: str) -> bool:
    return run(["docker", "image", "inspect", ref], timeout=30, check=False).returncode == 0


def ensure_image(ref: str) -> None:
    if image_exists(ref):
        return
    run(["docker", "pull", ref], timeout=600)


def ensure_proxy_image() -> None:
    ensure_image(ALPINE_IMAGE)
    if not image_exists(PROXY_IMAGE):
        run(
            [
                "docker",
                "build",
                "-t",
                PROXY_IMAGE,
                "-f",
                str(PROJECT_ROOT / "containers" / "proxy" / "Dockerfile"),
                str(PROJECT_ROOT / "containers" / "proxy"),
            ],
            timeout=600,
        )


def ensure_python_backend_image() -> None:
    ensure_image(PYTHON_IMAGE)
    if not image_exists(PY_BACKEND_IMAGE):
        run(
            [
                "docker",
                "build",
                "-t",
                PY_BACKEND_IMAGE,
                "-f",
                str(PROJECT_ROOT / "containers" / "backend-python" / "Dockerfile"),
                str(PROJECT_ROOT / "containers" / "backend-python"),
            ],
            timeout=600,
        )


def image_id(ref: str) -> str:
    proc = run(["docker", "image", "inspect", ref, "--format", "{{.Id}}"], timeout=30)
    return proc.stdout.strip()


def image_digests(ref: str) -> list[str]:
    proc = run(["docker", "image", "inspect", ref, "--format", "{{json .RepoDigests}}"], timeout=30)
    try:
        value = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    return list(value) if isinstance(value, list) else []


def create_network(name: str) -> None:
    run(["docker", "network", "create", name], timeout=60)


def remove_network(name: str) -> None:
    run(["docker", "network", "rm", name], timeout=60, check=False)


def cleanup_prefix(prefix: str = "aliasgate-") -> dict[str, list[str]]:
    """Remove containers and networks whose names start with prefix."""
    removed_containers: list[str] = []
    removed_networks: list[str] = []
    ps = run(
        ["docker", "ps", "-aq", "--filter", f"name=^{prefix}"],
        timeout=30,
        check=False,
    )
    ids = [line.strip() for line in ps.stdout.splitlines() if line.strip()]
    for cid in ids:
        run(["docker", "rm", "-f", cid], timeout=60, check=False)
        removed_containers.append(cid)
    nets = run(
        ["docker", "network", "ls", "-q", "--filter", f"name=^{prefix}"],
        timeout=30,
        check=False,
    )
    for net in [line.strip() for line in nets.stdout.splitlines() if line.strip()]:
        run(["docker", "network", "rm", net], timeout=60, check=False)
        removed_networks.append(net)
    return {"containers": removed_containers, "networks": removed_networks}


def list_prefix(prefix: str = "aliasgate-") -> dict[str, list[str]]:
    containers = run(
        ["docker", "ps", "-a", "--format", "{{.Names}}", "--filter", f"name=^{prefix}"],
        timeout=30,
        check=False,
    )
    networks = run(
        ["docker", "network", "ls", "--format", "{{.Name}}", "--filter", f"name=^{prefix}"],
        timeout=30,
        check=False,
    )
    return {
        "containers": [x for x in containers.stdout.splitlines() if x.strip()],
        "networks": [x for x in networks.stdout.splitlines() if x.strip()],
    }


@dataclass
class Container:
    name: str
    image: str
    cmd: list[str] = field(default_factory=list)
    network: str | None = None
    ports: list[tuple[int, int]] = field(default_factory=list)  # (host_port, container_port)
    volumes: list[tuple[Path, str, str]] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)

    def start(self) -> None:
        run(["docker", "rm", "-f", self.name], timeout=30, check=False)
        args = ["docker", "run", "-d", "--name", self.name]
        if self.network:
            args += ["--network", self.network]
        for host_port, container_port in self.ports:
            args += ["-p", f"127.0.0.1:{host_port}:{container_port}"]
        for src, dst, mode in self.volumes:
            args += ["-v", f"{src}:{dst}:{mode}"]
        for key, value in self.env.items():
            args += ["-e", f"{key}={value}"]
        args.append(self.image)
        args += self.cmd
        run(args, timeout=60)

    def logs(self, tail: int = 80) -> str:
        proc = run(["docker", "logs", "--tail", str(tail), self.name], timeout=30, check=False)
        return (proc.stdout + "\n" + proc.stderr).strip()

    def running(self) -> bool:
        proc = run(
            ["docker", "inspect", "-f", "{{.State.Running}}", self.name],
            timeout=30,
            check=False,
        )
        return proc.returncode == 0 and proc.stdout.strip() == "true"

    def stop(self) -> None:
        run(["docker", "rm", "-f", self.name], timeout=60, check=False)


def wait_tcp(host: str, port: int, timeout: float = 10.0) -> bool:
    import socket

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
