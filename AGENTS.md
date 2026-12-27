# AGENTS.md — aliasgate

## Project

Local, loopback-only proxy-to-backend harness for testing spoofed identity header aliases
(`Remote-User`, `Remote_User`, `Remote.User`) while checking legitimate underscore headers still
pass. Public open-source project under `openbenchwork`. License: Apache-2.0.

## Gate-first state

- Pre-registered criteria: [`GATE.md`](GATE.md). Do not weaken them.
- Gate check: `uv run python experiments/check_gate.py` writes `reports/gate.json`; it exits
  nonzero unless `gate_passed` is true.
- Gate result for v0.1.0: `gate_passed=true` (S1/S2/S3 passed, no kill triggered).
- If the gate fails, do not create/push a repo or tag/release.

## Constraints

- CPU-only, local only, harmless canary values only. Bind `127.0.0.1` only; no public listeners,
  services, timers, secrets, paid APIs, model weights, or GPUs.
- No automatic upstream issue/PR filing. Report candidate findings honestly; label them
  `candidate; not maintainer-confirmed` with bounded-search caveats.
- Keep `.runtime/` ignored; never commit downloaded binaries, caches, logs, or secrets.
- Pin real open-source versions/digests in `src/aliasgate/assets.py`, `containers/`, and
  `src/aliasgate/constants.py`.
- Cleanup is part of the experiment: remove containers/networks/processes and verify no
  `aliasgate-*` leftovers remain.
- Do not hand-edit generated numbers in `reports/`; regenerate them with `experiments/`.

## Layout

- `src/aliasgate/` — harness modules and CLI.
- `containers/` — pinned proxy/backend Dockerfiles and canary echo apps.
- `experiments/` — `run_matrix.py`, `run_advisories.py`, `run_candidate.py`,
  `check_gate.py`, `render_findings.py`.
- `reports/` — generated JSON/Markdown evidence (`gate.json` included).
- `tests/` — offline unit tests and `live` marked real-tool tests.
- `docs/methodology.md` — method and limitations.

## Commands

```bash
uv sync --extra dev
uv run ruff check .
uv run pytest -q -m "not live"
uv run python experiments/run_matrix.py
uv run python experiments/run_advisories.py
uv run python experiments/run_candidate.py
uv run python experiments/check_gate.py
uv run python experiments/render_findings.py
uv run pytest -q -m live
uv build
```

## Development rules

- Add a unit test for every logic/config/gate change.
- `live` tests need Docker; CI runs them self-contained on `ubuntu-latest`.
- Keep generated reports deterministic (no timestamps, no absolute host paths, no local image
  IDs); CI regenerates them and checks `git diff --exit-code -- reports/`.
- `experiments/check_gate.py` recomputes pass/fail from raw report evidence; do not hardcode
  expected verdicts in it.
