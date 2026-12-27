# aliasgate pre-registered gate

Copied verbatim from the proposal before building. Do not weaken.

- S1: real local proxy→backend harness with harmless canary values runs >=10 cases across >=3 proxy implementations and >=2 backends; every verdict repeats identically across 2 runs.
- S2: reproduces bad-vs-fixed behaviour for at least 2 of the 3 cited advisories (Caddy, GoDoxy, FrankenPHP) using pinned real versions.
- S3: finds >=1 additional concrete header-alias bypass/variant beyond the cited advisory examples, locally reproducible 2/2 runs, minimized/documented as candidate with bounded-search caveat.
- Kill: 0 additional behaviours beyond cited advisories; or >10% of cases nondeterministic; or <3 real proxy implementations runnable.
No external adoption/maintainer-acceptance criterion is allowed. Add experiments/check_gate.py emitting reports/gate.json (criteria observed/passed, kill triggers, gate_passed). Implement real containers/binaries locally; no public listeners; cleanup. Iterate to meet the gate if genuinely possible; if gate fails, DO NOT create/push a GitHub repo, DO NOT tag/release — report NOT RELEASED with per-criterion observed values. Only if gate_passed true and no kill triggered: create openbenchwork/aliasgate public repo, tests/docs/packaging/CI green, tag/release v0.1.0 per guide, and report gate.json summary + repo/release/CI URLs + findings/limitations. If repo already exists unexpectedly, report before creating.

## Exact local checks

- Full matrix: `uv run python experiments/run_matrix.py` (writes `reports/matrix_run1.json`, `reports/matrix_run2.json`, `reports/matrix_summary.json`).
- Advisory reproduction: `uv run python experiments/run_advisories.py` (writes `reports/advisories.json`).
- Additional candidate: `uv run python experiments/run_candidate.py` (writes `reports/candidate.json`).
- Gate check: `uv run python experiments/check_gate.py` (reads checked-in reports, writes `reports/gate.json`; exits nonzero unless `gate_passed` is true).
- Unit/live tests: `uv run pytest`.

## Mapping of criteria to report fields

- S1 observed: `reports/matrix_summary.json`: `case_count`, `proxy_implementations`, `backend_implementations`, `deterministic_cases`, `nondeterministic_cases`, `all_verdicts_repeat`.
- S2 observed: `reports/advisories.json`: `advisories_reproduced` (count of Caddy/GoDoxy/FrankenPHP advisories with bad version showing spoof reaching backend and pinned fixed version blocking it).
- S3 observed: `reports/candidate.json`: `additional_candidates` count of concrete variants beyond cited advisory examples with `run1` and `run2` both reproducing, minimized config + bounded-search caveat recorded.
- Kill: `additional_behaviours == 0`, or `nondeterministic_fraction > 0.10`, or runnable real proxy implementations `< 3`.
