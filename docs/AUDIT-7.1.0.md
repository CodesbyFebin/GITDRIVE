# GitDrive Ultimate 7.1.0 — audit review and upgrade
> Historical upstream audit of the supplied 7.1.0 archive. For the merged release, see [AUDIT-7.1.0-MERGED.md](AUDIT-7.1.0-MERGED.md).


Date: 28 December 2026 (IST). Baseline: commit `c350127` (7.0.1). This is an in-place schema-7
update: no database migration, no API removals, no new dependency. Existing 7.0.1 behaviour is
preserved except where noted under **Changed**.

## Scope and method

Reviewed every runtime module (`server.py`, `ultimate.py`, `v6.py`, `v7.py`, `registry.py`,
`proof.py`, `restore_backup.py`, `sync_client.py`, `ipc_transport.py`, `mcp_stdio.py`,
`gitdrive_cli.py`, `jsonutil.py`, `hashutil.py`, `deploy/hostinger-receiver.py`,
`hostinger-launch.mjs`) and the browser files in `public/` and `pages/`.

Evidence used:

- Compiled all Python (`python -m py_compile *.py tests/*.py deploy/*.py`) and parsed every JS file (`node --check`).
- Ran the existing suites: 46 Python tests (`python -m unittest discover -s tests`, with the repository root on `PYTHONPATH`), the Node crypto/WASM tests (`node --test tests/vault_crypto.test.cjs`).
- Started the real server on a temporary `DRIVE_DATA` and probed every route family (v5, v6, v7, OCI `/v2/`, `/dav/`, `/share/`, `/hooks/github`, static shell) with valid and malformed requests; no unhandled 500 was found.
- Read the authorization matrix end to end: cookie session + CSRF, bearer read-only token scope, viewer/editor/admin role gates, and the per-module `require_admin()` calls.

## Findings

| # | Severity | Finding | Disposition |
|---|---|---|---|
| F1 | Medium | Login throttle was keyed on the source address only and its map was pruned only during a login attempt. Every distinct client address added a permanent entry (memory growth), and distributed guessing against one account was not limited at all. | **Fixed.** Throttled per source address *and* per attempted account; map capped at 4096 entries (oldest evicted); both buckets cleared on success. |
| F2 | Low | Responses carried CSP, `nosniff`, `X-Frame-Options`, `Referrer-Policy` and `Permissions-Policy`, but no cross-origin isolation headers. | **Fixed.** Added `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none`. |
| F3 | Low | The audit chain was tamper-evident locally but there was no portable anchor: an operator could not prove to a third party that a given head hash existed at a given time. | **Fixed.** New `GET /api/v5/admin/audit/checkpoint` signs `{schema, count, head, time}` with the workspace Ed25519 key; `proof.verify_checkpoint(receipt, trusted_fingerprint)` verifies it offline. The endpoint refuses (409) to sign a chain that does not verify. |
| F4 | Low | `proof.verify_receipt` raised `KeyError`/`TypeError` on malformed receipts instead of a clean `ValueError`. | **Fixed.** Signature verification is now the shared `proof.verify_signed`, which validates the shape first and raises `ValueError`. |
| F5 | Medium | Route metrics were recorded in the request handler's `finally`, i.e. after the response had been written. A client that read a response and immediately called `GET /api/v6/metrics` could see the request missing; `test_metrics_route_privacy` failed intermittently (1 run in 4 here). | **Fixed.** The metric is recorded in `send_response`, before the response leaves the process; `handle_request` only records it when no response was sent. New regression test loops 25 times and would catch any miss. |
| F6 | Info | Missing blob bytes return HTTP 500 from `/preview`, `/verify` and `/download` (only `/download` names the cause). | Not changed: a missing content-addressed blob is storage corruption, and 500 is the correct class. The integrity job reports the blob id. |
| F7 | Info | Login throttle collapses to one bucket behind a reverse proxy (all requests share one address). | Not changed; already documented. Put per-IP limits at the proxy as `docs/nginx.example.conf` says. |
| F8 | Info | The background worker runs the orphan-blob sweep on every one-second tick. | Not changed; bounded by the documented node/blob limits. |
| F9 | Info | Share links (`/share/<token>`) have no download rate limit. | Not changed; tokens are 256-bit random and expiring, but a proxy limit is still advisable for public exposure. |

## Changed

- `server.py`: `VERSION` 7.1.0; login throttle (F1); security headers (F2); route metric recorded before the response (F5); `/api/v5/admin/audit/checkpoint` dispatch is added in `ultimate.py`.
- `ultimate.py`: `audit_checkpoint()` and its admin-only route (F3).
- `proof.py`: shared `verify_signed()`, new `verify_checkpoint()`, `verify_receipt()` now validates shape first (F4).
- `tests/test_v71.py`: new — version, headers, throttle lockout/reset, bad username shape, signed checkpoint (verify, wrong fingerprint, tampered count/head, malformed statement), admin-only and refused-on-broken-chain, and metric visibility before the response.
- Version strings and PWA cache name moved to 7.1.0 in `server.py`, `mcp_stdio.py`, `package.json`, `public/sw.js`, `public/app.js`, `public/index.html`, `public/sync.html`, `public/manifest.webmanifest`, `pages/index.html`, `README.md`, and the version-asserting tests.
- `docs/API.md`: checkpoint endpoint row. `.github/workflows/ci.yml` and `pages.yml` regenerated from the changed sources.

## Upgrade steps

1. Stop the 7.0.1 process (one process owns `DRIVE_DATA`).
2. Keep a verified backup (`POST /api/v5/jobs {"kind":"backup"}`) as for any release.
3. Replace the source with 7.1.0 and start it with the same environment and data directory. Schema stays at 7; no migration runs.
4. Optional: fetch `GET /api/v5/public-key` once, store the fingerprint out of band, and archive `GET /api/v5/admin/audit/checkpoint` periodically to anchor the audit head externally.

## Not verified

- No independent penetration test, load test or recovery drill was performed here.
- External providers (Coolify, Dokploy, Hostinger SSH, cosign/Sigstore, Podman sandbox, OSV) remain unverified without credentials and infrastructure, exactly as in 7.0.1.
- The Chromium end-to-end scripts were not run in this environment; the browser-facing change in 7.1.0 is the version label and service-worker cache name only.
