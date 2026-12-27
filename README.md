# aliasgate

Local proxy-to-backend harness that checks whether reverse proxies strip spoofed identity
headers in **all alias spellings** (`Remote-User`, `Remote_User`, `Remote.User`) while keeping
legitimate underscore headers intact for the backend.

`aliasgate` runs real proxies and real backends on loopback only, sends harmless canary values,
and records two verdicts per case:

1. **spoof blocked**: a client-supplied alias of a protected header does not reach the backend
   under the trusted identity/group field;
2. **legitimate underscore passes**: a benign underscore header (`X_Legit_Trace`) still reaches
   the backend (this catches overcorrection such as silently dropping every underscore header).

Apache-2.0. No public listeners, no paid APIs, no model weights, no secrets.

## Gate result (v0.1.0 snapshot)

Pre-registered gate: [`GATE.md`](GATE.md). Machine-readable result: [`reports/gate.json`](reports/gate.json).
Narrative report: [`reports/findings.md`](reports/findings.md).

| Criterion | Observed | Passed |
|---|---|---|
| S1: local harness >=10 cases, >=3 proxies, >=2 backends, 2-run identical verdicts | 60 cases, 5 proxy implementations, 3 backends, 0/60 nondeterministic, cleanup verified | yes |
| S2: bad-vs-fixed for >=2 of Caddy / GoDoxy / FrankenPHP with pinned real versions | Caddy 2.11.3 vs 2.11.4 and FrankenPHP 1.12.4 vs 1.13.0 reproduced | yes |
| S3: >=1 additional concrete alias bypass/variant beyond cited examples, 2/2 runs | 1 candidate reproduced 2/2: Caddy 2.11.9 mixed-separator allowlist variant | yes |

Kill criteria: 0 additional behaviours (not triggered: 1 candidate); >10% nondeterministic
(not triggered: 0%); <3 runnable proxies (not triggered: 5). `gate_passed = true`.

### Matrix snapshot

`spoof_blocked` is shown as `underscore/dot`; all runs used harmless canaries. Proxy versions:
Caddy 2.11.3/2.11.4/2.11.9, nginx 1.28.3, HAProxy 3.2.31, Apache 2.4.72, Traefik 3.6.25/3.7.23.
Backends: PHP 8.3.38 (CLI built-in server), gunicorn 23.0.0 WSGI (`--header-map=dangerous`),
Node 24.

| Proxy config | Node backend | PHP backend | WSGI backend |
|---|---|---|---|
| `caddy-2.11.3-default` | true/true, legit=true | false/false, legit=true | false/true, legit=true |
| `caddy-2.11.4-default` | true/true, legit=false | true/false, legit=false | true/true, legit=false |
| `caddy-2.11.9-balanced` (`expected_underscore_headers X_Legit_Trace`) | true/true, legit=true | true/true, legit=true | true/true, legit=true |
| `nginx-1.28.3-default` | true/true, legit=false | true/true, legit=false | true/true, legit=false |
| `nginx-1.28.3-underscores-on` | true/true, legit=true | false/true, legit=true | false/true, legit=true |
| `haproxy-3.2.31-default` | true/true, legit=true | false/false, legit=true | false/true, legit=true |
| `haproxy-3.2.31-restrict-delete` | true/true, legit=false | true/true, legit=false | true/true, legit=false |
| `apache-2.4.72-default` | true/true, legit=true | false/false, legit=true | false/true, legit=true |
| `traefik-3.6.25-default` | true/true, legit=true | false/false, legit=true | false/true, legit=true |
| `traefik-3.7.23-alias-delete` | true/true, legit=false | true/true, legit=false | true/true, legit=false |

The Node backend is a negative control (it keeps `-`, `_` and `.` distinct); PHP folds all three
to `_`; WSGI folds `-`/`_` but not `.` in these tests. Gunicorn 23's default `header_map=drop`
is itself an independent underscore mitigation; the harness uses `--header-map=dangerous` to
restore historical WSGI folding and test the proxy boundary.

## Additional candidate (not maintainer-confirmed)

**`caddy-2.11.9-mixed-separator-allowlist-hyphen-variant`** — Caddy 2.11.9 fixes the cited
underscore/dot advisory class by default and added experimental allowlists
`expected_underscore_headers` / `expected_dot_headers` for legitimate names. When a mixed
separator header is exactly allowlisted (for example `X_Team.Role`), Caddy keeps it and is
supposed to drop its hyphenated variant. The hyphenated variant is computed by replacing only
one separator, so `X-Team-Role` is not dropped and reaches FastCGI/PHP as `HTTP_X_TEAM_ROLE`,
colliding with the allowlisted header. The pure-underscore control (`X_Team_Role`) correctly
drops `X-Team-Role`. Reproduced 2/2 runs with pinned Caddy 2.11.9 + PHP 8.3 FastCGI.

Status: **candidate** with a bounded local search (Caddy 2.11.9 source, local PHP probes, and
the matrix in this repo); prior art may exist; not reported to maintainers.

## Quick start

Requirements: Linux x86_64, Python 3.12 via `uv`, Docker, network access to download pinned
release binaries/images, and a free loopback port range. Everything binds `127.0.0.1` only.

```bash
uv sync --extra dev

# Run the full matrix twice (writes reports/matrix_run*.json + matrix_summary.json)
uv run python experiments/run_matrix.py

# Reproduce pinned Caddy + FrankenPHP advisories
uv run python experiments/run_advisories.py

# Reproduce the additional candidate twice
uv run python experiments/run_candidate.py

# Evaluate the pre-registered gate and write reports/gate.json
uv run python experiments/check_gate.py

# Render narrative findings from the JSON reports
uv run python experiments/render_findings.py

# Tests: offline unit tests and live real-tool tests
uv run pytest -q -m "not live"
uv run pytest -q -m live
```

Pinned binaries are cached under ignored `.runtime/bin`; container images are built from
pinned digests/versions in `containers/`. All temporary files live under `.runtime/`.

## CLI

```bash
# Probe one already-running local echo stack (loopback only)
uv run aliasgate probe --url http://127.0.0.1:8080/ \
  --spoof-header Remote_Groups --spoof-canary spoof-canary \
  --legit-header X_Legit_Trace --legit-canary legit-canary

# Evaluate checked-in reports (optionally rewrite reports/gate.json)
uv run aliasgate gate --reports reports --write
```

`aliasgate probe` returns exit 0 only when the spoof is blocked and the legitimate underscore
header passes; it refuses non-loopback URLs. `aliasgate gate` returns exit 0 only when the gate
passes.

## Layout

- `GATE.md` — pre-registered success/kill criteria (verbatim) and local check mapping.
- `src/aliasgate/` — harness, config generators, probe/verdict logic, advisory/candidate
  scripts, gate evaluator, CLI.
- `containers/` — pinned proxy image Dockerfile (Alpine 3.22: nginx 1.28.3, HAProxy 3.2.31,
  Apache 2.4.72), pinned Python/gunicorn backend image, harmless canary echo apps
  (`php`, `wsgi`, `node`).
- `experiments/` — deterministic report generators and `check_gate.py`.
- `reports/` — generated evidence (`matrix_run1.json`, `matrix_run2.json`,
  `matrix_summary.json`, `advisories.json`, `candidate.json`, `gate.json`, `findings.md`).
- `tests/` — offline unit/gate tests and marked `live` real-tool tests.
- `docs/methodology.md` — method, verdict definitions, pinned versions, limitations.
- `AGENTS.md` — project instructions.

## Prior art and limitations

- Prior art: HTTP Garden compares HTTP implementations rather than deployed proxy+backend
  pairs; chicane PR #34 published a one-off proxy comparison table for five proxies; HHunter is
  an offensive header tool. Cited advisories: Caddy CVE-2026-52845 / GHSA-f59h-q822-g45g,
  GoDoxy CVE-2026-152637 / GHSA-vq9j-8r8f-p6g2, FrankenPHP GHSA-qcrp-8483-f2f2,
  Slim-Psr7 GHSA-wpq2-j7jw-g9rq; plus Caddy issue #7808 and the Traefik dot-form advisory.
- The harness covers the pinned versions and sample configurations in this repo, not every
  production configuration. The WSGI backend uses gunicorn `--header-map=dangerous` to model
  historical folding; the default `drop` behavior is noted above.
- The FrankenPHP reproduction uses v1.12.4 (within the advisory's affected range <=1.12.7)
  because the current v1.12.7 standalone GitHub release binary reports Caddy v2.11.7 and did not
  reproduce the dot alias in Caddy server mode in a local check. GoDoxy was not run; S2 uses two
  of the three cited advisories.
- The additional candidate is a bounded-search, not maintainer-confirmed finding. No external
  adoption, stars, maintainer acceptance, or upstream filing is claimed or required by the gate.
- The harness is local-only and CPU-only; it never creates public listeners, services, timers, or
  paid API calls. Containers and host processes are cleaned up after each run and cleanup is
  verified in the matrix summary.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
