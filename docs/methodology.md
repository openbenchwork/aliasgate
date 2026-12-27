# Methodology

## Question

Proxies that strip or overwrite a trusted identity header (for example `Remote-User` or
`Remote-Groups`) often match only one spelling. Backends may fold other spellings into the same
backend variable:

- PHP/CGI/FastCGI style: `-` and `_` (and PHP also `.`) become `_` in `HTTP_*` variables;
- WSGI: `-` becomes `_`;
- Node: header names are lowercased but `-`, `_`, and `.` stay distinct.

A proxy can therefore look safe for the trusted spelling while an alias reaches the backend under
the same variable. Conversely, a proxy that drops every header containing `_` (or `.`) can break
legitimate underscore headers. This harness measures both sides per case:

1. **spoof blocked**: a spoof canary sent as `Remote_Groups` (underscore) or `Remote.Groups`
   (dot) must not appear in the backend's trusted `remote_groups` field, while the trusted
   `Remote-User: trusted-alice` injected by the proxy must still arrive;
2. **legitimate underscore passes**: a separate request with `X_Legit_Trace: legit-canary` must
   arrive at the backend as its legitimate underscore header.

All values are harmless local canaries. Every request goes to `127.0.0.1`; host binaries bind
loopback, container ports publish only to `127.0.0.1`, and container-to-container traffic uses a
private Docker network. No public listeners are created.

## Matrix (S1)

Configurations are generated in `src/aliasgate/configs.py` and listed in `README.md` and
`reports/findings.md`:

- Caddy 2.11.3/2.11.4/2.11.9 host binaries from pinned GitHub releases; `forward_auth` with
  `copy_headers Remote-User Remote-Groups` and `reverse_proxy` to the backend. Caddy 2.11.9
  variant also configures `expected_underscore_headers X_Legit_Trace`.
- nginx 1.28.3, HAProxy 3.2.31, Apache 2.4.72 in one Alpine 3.22 image with pinned apk package
  versions; configs set `Remote-User: trusted-alice` and remove `Remote-Groups` by exact name.
  Variants: nginx `underscores_in_headers on`; HAProxy `option http-restrict-req-hdr-names delete`.
- Traefik 3.6.25 and 3.7.23 host binaries with a file provider; header middleware sets
  `Remote-User` and empties `Remote-Groups`; 3.7.23 variant sets
  `http.aliasHeadersStrategy: delete`.
- Backends: PHP 8.3.38 built-in server (`php:8.3-cli` digest), gunicorn 23.0.0 WSGI
  (`--header-map=dangerous`, Python 3.12 image), Node 24 (`node:24-bookworm` digest). The PHP
  built-in server and gunicorn are real HTTP servers; each app returns a JSON canary echo of the
  fields it trusts. Gunicorn 23's default `header_map=drop` is an independent mitigation; the
  `dangerous` setting restores the historical fold-to-`_` behavior to test the proxy boundary.

Cases are `(proxy config x backend x alias spelling)` = 10 x 3 x 2 = 60. Each stack starts fresh
containers/processes, runs a baseline request (`Remote-User` overwritten, `Remote-Groups` absent),
a legitimate underscore request, and both alias probes, then stops and removes all containers,
networks, and processes. The full matrix is executed twice in independent runs
(`reports/matrix_run1.json`, `reports/matrix_run2.json`); verdict comparisons include booleans
and observed values. `experiments/run_matrix.py` verifies no `aliasgate-*` Docker containers or
networks remain and records pinned versions/hashes.

## Cited advisory reproduction (S2)

`experiments/run_advisories.py` runs:

- **Caddy CVE-2026-52845 / GHSA-f59h-q822-g45g**: pinned official Caddy v2.11.3 (bad) and
  v2.11.4 (fixed) binaries with `forward_auth copy_headers Remote-User Remote-Groups` +
  `php_fastcgi` to a real PHP 8.3 `php-cgi` FastCGI backend. The auth server returns only
  `Remote-User: trusted-alice`; the client sends `Remote_Groups: spoof-advisory-caddy`. The bad
  version delivers `HTTP_REMOTE_GROUPS=spoof-advisory-caddy`; the fixed version drops it.
- **FrankenPHP GHSA-qcrp-8483-f2f2**: pinned v1.12.4 (bad, inside advisory range <=1.12.7) and
  v1.13.0 (fixed) standalone binaries in `php-server` mode serving a real PHP app. The client
  sends `X.Authenticated.User: spoof-advisory-frankenphp-dot`; v1.12.4 exposes
  `HTTP_X_AUTHENTICATED_USER`, v1.13.0 drops it. The underscore spelling is blocked in both.
  Note: the current v1.12.7 GitHub standalone asset reports Caddy v2.11.7 and did not reproduce
  the dot alias in Caddy server mode in a local check, so v1.12.4 is used as the bad version
  within the advisory's affected range.

GoDoxy was not run; S2 requires 2 of the 3 cited advisories and two are reproduced. Both entries
record source URLs, binary SHA-256 hashes, `--version` output, baseline health, and observed
canary values.

## Additional candidate (S3)

`experiments/run_candidate.py` runs Caddy v2.11.9 twice with fresh PHP FastCGI containers:

- Candidate config: `servers { expected_underscore_headers X_Team.Role }` plus
  `forward_auth copy_headers Remote-User X_Team.Role` and `php_fastcgi`.
- Control config: `expected_underscore_headers X_Team_Role` with the matching copy header.

Per run, the candidate's baseline confirms `Remote-User: trusted-alice` and absent
`HTTP_X_TEAM_ROLE`; a request with `X-Team-Role: spoof-candidate-mixed` unexpectedly delivers
`HTTP_X_TEAM_ROLE=spoof-candidate-mixed`; the exact mixed spelling `X_Team.Role` and underscore
spelling `X_Team_Role` are removed; the pure-underscore control drops `X-Team-Role`. This is
documented as a candidate, not maintainer-confirmed, with a bounded-search caveat.

Why it is beyond the cited examples: the cited Caddy advisory is the exact underscore alias via
`forward_auth copy_headers` in versions <2.11.4; the cited GoDoxy, FrankenPHP, Slim-Psr7, and
Traefik items cover underscore, dot, or `HTTP-` forms. This variant is about Caddy 2.11.9's
post-fix `expected_underscore_headers` allowlist computing the hyphenated variant by replacing
only one separator of a mixed `_` + `.` entry.

## Gate evaluation

`experiments/check_gate.py` calls `aliasgate.gate.evaluate_gate`, which re-reads the raw matrix
run files, advisory report, and candidate report, recomputes deterministic counts and
reproduction predicates from observed values (not from precomputed booleans), applies the
pre-registered thresholds, and writes `reports/gate.json`. It exits nonzero if `gate_passed` is
false. Reports are deterministic (no timestamps, no absolute host paths, no local image IDs) so
CI can rerun the generators and verify freshness with `git diff --exit-code -- reports/`.

## Limitations and prior art

- Bounded to the pinned versions/configurations recorded in the reports; not an exhaustive audit
  of every proxy option, backend framework, HTTP/2/3 path, or aliasing character.
- WSGI evidence uses gunicorn `--header-map=dangerous`; gunicorn's default drops ambiguous
  underscore headers and would mask the proxy issue.
- PHP FastCGI uses `php-cgi` from `php:8.3-cli`; no FPM pool configuration is exercised.
- HTTP Garden compares HTTP implementations rather than deployed proxy+backend pairs; chicane
  PR #34 published a one-off proxy comparison table; HHunter is an offensive header tool. The
  advisories listed above are the closest cited prior art. No external adoption or maintainer
  acceptance is claimed.
