"""Pinned upstream release binaries, downloaded into ignored .runtime/bin."""

from __future__ import annotations

import hashlib
import shutil
import tarfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from .constants import BIN_DIR


@dataclass(frozen=True)
class Asset:
    key: str
    url: str
    archive_sha256: str | None
    binary_name: str
    binary_sha256: str
    archive_member: str | None = None


ASSETS: dict[str, Asset] = {
    "caddy-2.11.3": Asset(
        key="caddy-2.11.3",
        url="https://github.com/caddyserver/caddy/releases/download/v2.11.3/caddy_2.11.3_linux_amd64.tar.gz",
        archive_sha256="3894577b14657feab3624d782f64175050211e52a228a6f57b4f24f4b0d970f3",
        binary_name="caddy-2.11.3/caddy",
        binary_sha256="f16be85d67d7a8369c7255a8514204112bb63a58490bba7d458b38818a75fb94",
        archive_member="caddy",
    ),
    "caddy-2.11.4": Asset(
        key="caddy-2.11.4",
        url="https://github.com/caddyserver/caddy/releases/download/v2.11.4/caddy_2.11.4_linux_amd64.tar.gz",
        archive_sha256="527fbf917c39189a1e3b31d34fa955601680b2d5c8055d2a87b8b9588dec7bb9",
        binary_name="caddy-2.11.4/caddy",
        binary_sha256="b7105518e3ed1c0761f232e44fc09345535533c9cb0abf0e12809416c7ac64d9",
        archive_member="caddy",
    ),
    "caddy-2.11.9": Asset(
        key="caddy-2.11.9",
        url="https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz",
        archive_sha256="5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb",
        binary_name="caddy-2.11.9/caddy",
        binary_sha256="a563843e11cbce39c557bd429ebb787d56f49d51d9bbb3292cd9b36b37a60cdf",
        archive_member="caddy",
    ),
    "traefik-3.6.25": Asset(
        key="traefik-3.6.25",
        url="https://github.com/traefik/traefik/releases/download/v3.6.25/traefik_v3.6.25_linux_amd64.tar.gz",
        archive_sha256="32c003ad49f22f9e65b6d63cf60589bc8a4e8217abfd1661ebf5cb227b642c53",
        binary_name="traefik-3.6.25/traefik",
        binary_sha256="b3fbb7853887c68b23e6c9c418026bed6ed9eab743e5bd3a76c358472bd55b38",
        archive_member="traefik",
    ),
    "traefik-3.7.23": Asset(
        key="traefik-3.7.23",
        url="https://github.com/traefik/traefik/releases/download/v3.7.23/traefik_v3.7.23_linux_amd64.tar.gz",
        archive_sha256="7e3200cbf6fc30b86cdd8eedac46f23dc042d32668c9f2688f6a27dd03a5c1e3",
        binary_name="traefik-3.7.23/traefik",
        binary_sha256="ec8d89479550466e1653f95c442eb541407f0da8d13c7bb2069082991ece4dcd",
        archive_member="traefik",
    ),
    "frankenphp-1.12.4": Asset(
        key="frankenphp-1.12.4",
        url="https://github.com/php/frankenphp/releases/download/v1.12.4/frankenphp-linux-x86_64",
        archive_sha256=None,
        binary_name="frankenphp-1.12.4",
        binary_sha256="b39c7511483c99faf0d857cc0789b39cc23023038260b31d4b40dd4ae18795dc",
    ),
    "frankenphp-1.12.7": Asset(
        key="frankenphp-1.12.7",
        url="https://github.com/php/frankenphp/releases/download/v1.12.7/frankenphp-linux-x86_64",
        archive_sha256=None,
        binary_name="frankenphp-1.12.7",
        binary_sha256="82c2bb1576c8e472d28e8c03e2bed37dccb626e231c382330e677d7d165979ae",
    ),
    "frankenphp-1.13.0": Asset(
        key="frankenphp-1.13.0",
        url="https://github.com/php/frankenphp/releases/download/v1.13.0/frankenphp-linux-x86_64",
        archive_sha256=None,
        binary_name="frankenphp-1.13.0",
        binary_sha256="486673e20c014bfc4c9d27d5d3e78929f811c2834534f8117a56ab14de09e656",
    ),
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    last_error: Exception | None = None
    for _ in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "aliasgate/0.1"})
            with urllib.request.urlopen(req, timeout=120) as response, tmp.open("wb") as out:
                shutil.copyfileobj(response, out, length=1024 * 1024)
            tmp.replace(dest)
            return
        except Exception as exc:  # pragma: no cover - network path
            last_error = exc
            tmp.unlink(missing_ok=True)
    raise RuntimeError(f"failed to download {url}: {last_error}")


def ensure_asset(key: str) -> Path:
    asset = ASSETS[key]
    target = BIN_DIR / asset.binary_name
    if target.exists() and sha256_file(target) == asset.binary_sha256:
        return target

    if asset.archive_sha256 is None:
        _download(asset.url, target)
        target.chmod(0o755)
        actual = sha256_file(target)
        if actual != asset.binary_sha256:
            target.unlink(missing_ok=True)
            raise RuntimeError(
                f"{key}: binary sha256 mismatch: expected {asset.binary_sha256}, got {actual}"
            )
    else:
        archive_path = BIN_DIR / f"{key}.tar.gz"
        if not (archive_path.exists() and sha256_file(archive_path) == asset.archive_sha256):
            _download(asset.url, archive_path)
        actual_archive = sha256_file(archive_path)
        if actual_archive != asset.archive_sha256:
            raise RuntimeError(
                f"{key}: archive sha256 mismatch: expected {asset.archive_sha256}, got {actual_archive}"
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive_path, "r:gz") as tar:
            member = tar.getmember(asset.archive_member or "")
            extracted = tar.extractfile(member)
            if extracted is None:
                raise RuntimeError(f"{key}: archive member missing")
            with target.open("wb") as out:
                shutil.copyfileobj(extracted, out)
        target.chmod(0o755)
        actual_binary = sha256_file(target)
        if actual_binary != asset.binary_sha256:
            target.unlink(missing_ok=True)
            raise RuntimeError(
                f"{key}: binary sha256 mismatch: expected {asset.binary_sha256}, got {actual_binary}"
            )
    return target
