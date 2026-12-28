# GitDrive Workspace Ultimate 7.1.1 — deployment and operational hardening

28 December 2026 IST · CodesbyFebin. Baseline GitHub main
`bc8b35bd687c9495bb5887346bbced786fbac7bf643a44002d79dfe59ea457e6`.
All previous 7.1.0 and 7.0.2 APIs remain; database schema remains 7.

## Confirmed production incident and proposed remedy
Hostinger managed Web App `spotless-aqua-giraffe-63.hostingersite.com` returned
HTTP 503. hPanel showed a completed current build (Node 22.x custom Other,
entry `hostinger-launch.mjs`), but runtime logs repeatedly recorded
`GitDrive Node listener active; starting real Python IPC backend` followed by
`Python backend failed to start: ENOENT`. The Python executable is absent from
the service PATH, not a successful Python startup. No purchase or removal of
any website is required for the proposed portable runtime.

The Linux x86-64 glibc installer fetches the official Astral
python-build-standalone 20261215 CPython 3.12.16 stripped install-only archive,
31,010,528 bytes, SHA-256
`482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad`.
Source: https://github.com/astral-sh/python-build-standalone/releases/tag/20261215 .
Exact size and digest are required before extraction. Install validates actual
execution, SSL, SQLite and FTS5; generated runtime is not tracked in the
repository or source ZIP. npm postinstall installs it on Linux x64 unless
an explicit PYTHON_BIN or GITDRIVE_SKIP_PORTABLE_PYTHON=1 is set.
The launcher selects explicit executable, bundled runtime, then system python3.
For offline install, supply the exact downloaded tar to
`npm run hostinger:build -- --archive /path/to/pinned.tar.gz`.
OpenSSL CLI still needs to be on PATH, as in earlier versions. This pin
must be reviewed and replaced as supported security patches are released.
A build that cannot fetch/extract the exact artifact fails rather than
silently switching to a mock backend. Hostinger compatibility and public
health must be checked after rollout; local compatibility is not live evidence.

## Disposition of 7.1.0 residual findings
- Public share GET and HEAD requests: 60 per minute per numeric transport
  address, 120 per minute per valid share UUID. Both windows are monotonic
  and bounded to 4096 buckets; no attacker-controlled unknown link tokens
  become link buckets. A depleted bucket returns 429 with Retry-After.
- Proxy addressing: default ignores client-supplied forwarding headers.
  Explicit DRIVE_TRUSTED_PROXY_CIDRS accepts an exact numeric X-Real-IP
  from a configured immediate peer only. Node's bridge strips the external
  private peer field and injects actual socket peer. A trusted proxy must
  overwrite X-Real-IP, reject duplicate headers and prevent direct ingress.
  No proxy CIDR is enabled automatically on Hostinger because the managed
  ingress's actual identity/header contract has not been independently verified.
  With no trusted proxy, requests behind a shared peer still share a bucket.
  Upstream ingress rate limits are recommended; limits are process-local.
- Background full orphan sweep is once per 60 seconds, not once per second.
  Expired shares are checked at worker cadence and trigger reclamation.
  Ordinary deletion routes still reclaim promptly. Expired upload/session
  cleanup retains the original worker cadence, and auth enforces expiry on access.
- Missing, nonregular, symlink or size-mismatched blob reads return a
  controlled storage failure with recovery guidance. Integrity scan verifies
  SHA-256 and size; size-only read preflight does not guarantee digest on
  every download. Offline repair_blob.py requires the exclusive workspace
  lock, existing blob DB record, exact expected bytes and digest, then
  durable atomic replace; refuses to invent missing content.
- GitHub content import recognizes SHA-1 and SHA-256 Git object identifiers
  and validates the original Git blob bytes before ingestion.
- New admin-only signed audit page export, offline checkpoint extension
  verification and exclusive retention. It requires a pinned fingerprint and
  retained earlier checkpoint to detect truncation/rewrites. A server-generated
  signature and clock alone are not independently trusted timestamp evidence.

## Operational recovery
Stop the complete workspace, securely preserve its data (including signing keys),
then use:
```bash
python3 repair_blob.py --data /absolute/persistent/data --sha256 EXACT_DIGEST /path/to/verified/backup/blob
```
Restart, run an integrity job, verify the repaired file and confirm backups.
Do not replace an absent database or unknown digest. Preserve DRIVE_DATA
outside source during a managed app deployment.

## Independent checkpoint custody
Fetch GET /api/v5/admin/audit/export?after=0&limit=500 as administrator,
save exact JSON on a separate trusted system and verify with a fingerprint
obtained independently from the workspace. Then fetch after the verified count.
```bash
python3 checkpoint_custody.py page-1.json --fingerprint PIN --out checkpoint-1.json
python3 checkpoint_custody.py page-2.json --fingerprint PIN --previous checkpoint-1.json --out checkpoint-2.json
```
Keep every receipt and the public key in independent durable custody. The verifier
checks signatures, event hashes, prior count/head and nondecreasing signed time;
it cannot establish a trusted clock, independent custody, completeness of future
events, or protection if the independent custodian accepts a replacement pin.

## Remaining qualification requirements
See VERIFICATION-7.1.1.txt and the accompanying release qualification record for
observations. No false provider successes. Authenticated GitHub writes/webhooks,
AI, S3, Coolify, Dokploy, Hostinger SSH, Sigstore/cosign and isolated Podman need
their actual credentials, toolchains, and authorized targets. No paid infrastructure
or changes to unrelated sites. No independent penetration test, sustained
production load test, off-host custody attestation or live disaster-recovery
exercise is implied by the local tests. A 100/100 production claim requires
closing those gates, not just passing the test suite.
