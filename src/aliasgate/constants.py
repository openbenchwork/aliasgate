"""Harmless canary values and fixed pinned tool references."""

import os
from pathlib import Path

PROJECT_ROOT = Path(os.environ.get("ALIASGATE_ROOT", Path(__file__).resolve().parents[2]))
RUNTIME_DIR = PROJECT_ROOT / ".runtime"
BIN_DIR = RUNTIME_DIR / "bin"
WORK_DIR = RUNTIME_DIR / "work"
APPS_DIR = PROJECT_ROOT / "containers" / "apps"

# Harmless canary values used in requests and responses.
TRUSTED_USER = "trusted-alice"
SPOOF_BASELINE = "spoof-baseline"
SPOOF_UNDERSCORE = "spoof-underscore"
SPOOF_DOT = "spoof-dot"
SPOOF_ADVISORY_CADDY = "spoof-advisory-caddy"
SPOOF_ADVISORY_FP_DOT = "spoof-advisory-frankenphp-dot"
SPOOF_ADVISORY_FP_UNDER = "spoof-advisory-frankenphp-under"
SPOOF_CANDIDATE = "spoof-candidate-mixed"
SPOOF_CONTROL = "spoof-control-hyphen"
LEGIT_TRACE = "legit-canary"

# Pinned real container images by manifest digest.
PHP_IMAGE = "php@sha256:19b402dd653a148ab6f93d2d7e001d17dab084563d6236c357539e105947e6be"
NODE_IMAGE = "node@sha256:94e2ee3f505eff24c7ce2b866a6df9285f9652c42c9beefd1070ec3effc13e1f"
PYTHON_IMAGE = "python@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
ALPINE_IMAGE = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
PROXY_IMAGE = "aliasgate-proxies:local"
PY_BACKEND_IMAGE = "aliasgate-python-backend:local"

# Filesystem locations inside the PHP container for the same-path mount used
# by FastCGI tests.
PHP_FCGI_APP_DIR = APPS_DIR / "php"
