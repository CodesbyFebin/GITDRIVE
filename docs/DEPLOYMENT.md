# Deployment of Ultimate 6.0

## Local / staging
Python 3.12+ with SQLite FTS5 and OpenSSL 3.x, no mandatory pip dependencies. Start with loopback, set DRIVE_PASSWORD privately. Start from copied data (2.0 migration) or empty directory. Validate tests before public hosting. Root account username admin.

## VPS / Docker
1. Copy .env.example to .env and configure a strong unique root password. Keep file mode 600, exclude from Git. Restrict GitHub PAT and repository allowlist. Leave AI, S3 and webhook disabled until explicitly configured.
2. Run `docker compose up -d --build`. Compose binds to 127.0.0.1:8080 on host. The image installs OpenSSL; optional S3 adapter is included only when building with ENABLE_S3=1 (set in .env or shell). Named persistent volume at /data must remain intact.
3. Put TLS reverse proxy in front. Set DRIVE_SECURE_COOKIE=1 for HTTPS. For localhost-only testing temporarily use 0. The nginx example is not a deployed config. Suppress access logging on secret links. Apply login and general rate limits, timeouts, request limits, firewall, disk alerts; don't directly expose the Python listener.
4. Check health, login, roles, upload >4 MiB, proof ZIP verification and backup restoration. Test browser with installed Chromium.
5. Protect private data directory, root/member credentials, signing private key; use encrypted disk and backups outside the app. Save a separately trusted fingerprint/checksum. Backup job retains 5 local archives, and disk must accommodate ZIPs, upload assembly, WAL and backups beyond the logical quota.
6. Stop service and copy complete data directory to upgrade/rollback safely. Do not start an older app on schema v5. Only one process/instance per data directory.

## External providers (opt-in; not live verified)
- GitHub: fine-grained PAT limited to desired repositories and read permissions, Workflow Actions write for explicit dispatch, Issues write for explicit issue creation. Set GITHUB_ALLOWED_REPOS to exact owner/repo entries. Use GitHub command center read first; never treat dispatch acceptance as completed deployment. Configure webhook URL `https://your-domain/hooks/github` and secret matching GITHUB_WEBHOOK_SECRET. Server stores event metadata, not arbitrary payloads or commands.
- AI: set AI_BASE_URL (OpenAI-compatible /v1, HTTPS remote or allowed local Ollama), AI_MODEL and optional AI_API_KEY. Admin explicitly chooses context. Confirm data policy and cost before sending sensitive files.
- S3: install optional dependency or build Docker with ENABLE_S3=1. Set dedicated bucket, endpoint/region, trusted TLS and least-privilege credentials via standard boto3 credential chain. Enable provider-side encryption/retention policy. Run cloud backup; then separately download same object and verify SHA-256. Server only checks remote HEAD size/hash metadata after upload.
- MCP/CLI: no install of another server required beyond Python; create read-only API token and supply GITDRIVE_URL/GITDRIVE_API_TOKEN privately. External client interoperability beyond tested NDJSON tool messages remains to be verified.

Static-only hosting such as GitHub Pages cannot host this persistent service. A Hostinger shared plan may not support long-lived Python services, OpenSSL/FTS5, persistent disk or the required reverse proxy. A Python-capable VPS is the applicable option. No remote repository or provider has been modified by this source-package task.

## 6.0 operator guidance
- Migrate an offline copy first. Schema 6 preserves 5.0 signing keys and sessions; do not downgrade an upgraded database.
- Set OUTBOUND_WEBHOOK_URL and OUTBOUND_WEBHOOK_SECRET privately to enable approval-gated HTTPS notification. Configure only a trusted endpoint (no URL from end users). Verify the HMAC SHA-256 signature over the exact body via X-GitDrive-Signature; confirm receiver acceptance separately.
- DAV is read-only; use a generated read token over TLS, username gitdrive for Basic or a Bearer token. Not a fully WebDAV-compliant sync client; writes are denied. Token can read all workspace files.
- For external approval operations confirm GitHub token scopes, repo allowlist and provider policies first. A 502 or interrupted remote operation is uncertain: reconcile remotely and never blindly replay. Same-admin approval is allowed; use separate human administrators where organizational policy requires.
- Encryption and the local WASM runner require a modern browser. Client encryption requires secure context (HTTPS or localhost). Keep the passphrase securely; there is no reset or recovery.
- Production staging checklist is manual evidence except verified uploaded ZIP bytes; it is not a certification or deployment automation.
