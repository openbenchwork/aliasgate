# Changelog

## v0.1.0 — 2026-12-27

- Initial local proxy-to-backend harness (loopback only, harmless canaries) with 60 matrix cases
  across 5 real proxy implementations (Caddy 2.11.3/2.11.4/2.11.9, nginx 1.28.3, HAProxy 3.2.31,
  Apache 2.4.72, Traefik 3.6.25/3.7.23) and 3 real backends (PHP 8.3, gunicorn 23 WSGI, Node 24).
- Pre-registered gate in `GATE.md`; automated `experiments/check_gate.py` emitting
  `reports/gate.json`.
- Advisory reproductions with pinned real binaries: Caddy 2.11.3 vs 2.11.4 (CVE-2026-52845) and
  FrankenPHP 1.12.4 vs 1.13.0 (GHSA-qcrp-8483-f2f2).
- Additional candidate finding: Caddy 2.11.9 mixed-separator (`_` + `.`) allowlist entry fails to
  drop its hyphenated variant, reproduced 2/2 runs (`candidate; not maintainer-confirmed`).
- CLI (`aliasgate probe`, `aliasgate gate`), unit + live tests, deterministic report generators,
  and CI with offline unit and live real-tool jobs.
