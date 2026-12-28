# GitDrive Workspace Ultimate 7.1.2 · CodesbyFebin

**Current maintenance release:** [7.1.2 verified executable permission repair](docs/AUDIT-7.1.2.md) · [7.1.1 runtime and operational hardening](docs/AUDIT-7.1.1.md) · [7.1.0 integrated audit and hardening](docs/AUDIT-7.1.0-MERGED.md) · [7.0.2 recovery and OCI metadata hardening](docs/HARDENING-7.0.2.md) · [7.0.1 hardening notes](docs/HARDENING-7.0.1.md) · [7.0 integrations and deployment](docs/ULTIMATE-7.0.md). Current version and schema: 7.1.2 and 7. Existing APIs and historical evidence are retained.

**Proof over Promises.** A private developer file vault, release registry, and workspace control plane. This is an in-place upgrade of the exact verified 5.0 application (itself upgraded from 2.0), not a replacement demo. No example data, simulated providers, fabricated checksums or fake build results are seeded.

## Start
Requirements: Python 3.12+ with SQLite FTS5, and OpenSSL 3.x on PATH. No Python packages or npm installation are required for the core. Use a modern browser, localhost or HTTPS.

```bash
read -rsp 'Root administrator password (12+ characters): ' DRIVE_PASSWORD; echo
export DRIVE_PASSWORD
python3 server.py
```

Open **http://localhost:8080**. Username `admin`, password supplied above. The root account is environment-managed. Named members have PBKDF2-HMAC-SHA256 password hashes and admin/editor/viewer roles. This is a shared workspace, not isolated multi-tenant storage.

### Upgrade an existing workspace (schema 2–7)
1. Stop the previous version. Make a consistent offline copy of the complete existing data directory (SQLite and blobs/uploads).
2. Set `DRIVE_DATA` to the copied directory. Use the same private root password or configure a new one.
3. Start 7.1.2. The schema migrates to version 7 if needed, revokes existing 2.0 sessions, indexes eligible files, and generates an Ed25519 signing key if not already present. Legacy files, uploads, projects, builds and content hashes are retained. The old audit records are chained at migration, not retroactively authenticated.
4. Verify files and builds, then perform a backup. Current backups omit approval and transient operation records, so restores do not resurrect pending external writes. Do not downgrade this migrated data directory; if necessary restore the pre-upgrade copy.
   
## Main workflows
- **Overview / files / transfers:** inherited folders, text editing, star/recent, rename/move, atomic bulk actions, binary playback, ZIP inspection/export, verified upload/resume. New browser upload implementation attempts up to three chunks concurrently and retries transient failures. Pause and reselect the original file to resume. All final hashes are computed by the server.
- **Recovery:** text edits capture previous immutable content. Restore against expected current SHA-256; download prior versions. Move selected file/folder tree to recycle bin, preserving history, tags and comments; recover or permanently purge. Legacy Delete permanently remains available to editors and admins. Expiring share snapshots intentionally survive source edits/deletion until expiry or revocation.
- **Search / collaboration:** SQLite FTS5 indexes names, tags, and UTF-8 content up to 256 KiB per file. It is ranked lexical search, not embeddings or semantic retrieval. Add comments and tags; each member has a distinct identity. Admin/editor/viewer roles are server-enforced. Viewer can read workspace data.
- **Release vault:** projects and versions use real artifact snapshots. Admin production promotion rechecks real artifact bytes and demotes a previous production build atomically. Pin, archive, promote an older production version to roll back status. Release ZIP includes `artifacts/`, `build.json`, `proof.json` with SHA-256, Merkle root and Ed25519 signature. This does not deploy the software or generate a zero-knowledge proof.
- **GitHub command center:** actual fixed-host HTTPS requests for repository metadata, file import, branches, commits, issues, PRs, releases, Actions workflows and runs. Authorized admins can explicitly confirm issue creation or workflow dispatch. No write occurs just by viewing. Dispatch acceptance is not build success. HMAC-verified inbound webhooks deduplicate delivery IDs; they do not trigger unapproved actions.
- **AI assistant:** configured OpenAI-compatible provider receives a question and explicitly selected UTF-8 excerpts only after confirmation. Server returns actual provider text; no autonomous tool execution, model training or fake response. The default is unconfigured.
- **Jobs & backups:** persistent queue and schedules for integrity, heuristic secret indicators, declared/locked dependency inventory, verified local backups, optional S3 backup. The worker runs real deterministic functions and records status/results. No arbitrary shell execution. Download backup with its SHA-256; keep separately trusted checksum and securely protect data/signing key.
- **SDK surface:** read-only REST bearer tokens, Python CLI and minimal MCP stdio tools (list files, text search, verify, release proof). No write-capable token or external agent is implicitly authorized.
- **PWA:** manifest and local static-shell service worker. Private files, API responses, shares and tokens are never cached by the service worker. The explicitly exported encrypted offline snapshot in 7.0 supports local access from the offline library; automatic private caching and offline editing are not implemented. The browser shell is installable on HTTPS/localhost.

## New Ultimate 6.0 modules
The new archives (3) and (4) were merged at workflow level into the existing Python/SQLite/HTML stack. Their React fragments and demonstration fixtures are preserved for reference only in the downloadable source ZIP, under `legacy/upload-3` and `legacy/upload-4`; nothing in those directories is served.

- **Package intake & staging** — upload the actual ZIP and, separately, a trusted SHA-256 value or SHA256SUMS file. The service streams actual SHA-256, validates the selected filename in the checksum list, inspects bounded ZIP member paths and CRC/size, persists a success or failure report, and can create a real immutable build using the exact verified bytes. Package evidence is byte-integrity only. Other staging gates accept manually recorded evidence, not fabricated test passes.
- **Approval center** — editor/admin proposes one of 10 exact operations; an admin reviews payload SHA-256 and separately executes it once. Local file creation and production-environment build promotion are transactional. GitHub issue, workflow dispatch, PR merge (exact head SHA), rerun, branch (exact base SHA), release draft/publish, and an operator-configured signed outbound webhook use real HTTP calls. Failure or crash does not trigger an automatic retry. The existing 5.0 direct admin confirmation routes are retained; this is not a four-eyes enforcement policy, and the same admin may review their proposal.
- **Developer editor** — UTF-8 editing, hash-checked unified diffs, history, heuristic static code review, static HTML metadata/SEO checks. No arbitrary code execution or live web crawl.
- **Release evidence lab** — real artifact comparison, production pointer, metadata-based changelog, announcement and video-script drafts, CycloneDX manifest inventory, trusted Ed25519 receipt verification. Drafts do not publish or render video; receipt-only verification does not check actual artifact bytes.
- **Agent center** — 12 bounded deterministic workflows: repository/build inventory, code auditor, release manager, dependencies, docs, deployment proposal, security, backup, QA, SEO and workspace research. Results and run history persist. No autonomous tool loop or external agent impersonation.
- **Storage and encryption** — logical versus unique stored bytes; local Web Crypto AES-GCM/PBKDF2 encrypted text; plaintext/passphrase never sent by the encryption workflow; metadata/file names are visible to the vault. Read-only DAV subset with expiring read tokens, PROPFIND Depth 0/1 and actual downloads.
- **Observability** — request/error counts and latency aggregate by route family since process launch, disk space, SQLite quick check, job statuses and audit verification. No fabricated provider or deployment status.
- **Integration hub** — configured/not-configured provider status, real GitHub Pages/Dependabot/Actions jobs/rate limit/file history fetches, and client-only WASM numeric runner for user-selected import-free modules (1 MiB, 2-second worker timeout). Browser worker is not a dedicated hardened VM; run trusted modules only. Existing CLI, MCP, GitHub, AI and S3 adapter remain intact.
- **Limits** — external account access, actual GitHub writes, AI inference, S3 cloud backup and webhook delivery require authorized endpoint/credentials. Hosting/deployment is not performed by installing this package. Cross-product AirZk, AgentGit, Browasm, KeraLLM, CODEO Studio, SocialHub and MCPSERVER.in service-specific APIs are not supplied: generic proof verification, approved GitHub operations, local WASM, compatible model endpoint, draft generation and MCP stdio are available, not fabricated integrations. See `docs/AUDIT.md`.

## Independent verification
Export a build ZIP. Obtain the signing public-key SHA-256 fingerprint by a trusted independent channel (Team & API tokens or GET /api/v5/public-key). Then:

```bash
python3 proof.py build-v1.0.0.zip --fingerprint <trusted-64-hex-fingerprint>
```

The verifier checks the exact archive paths, artifact bytes and sizes, Merkle root, canonical payload signature, and exact build.json hash. Signatures prove the trusted key signed the stated content; they do not authenticate who built it or establish a supply-chain attestation from GitHub. The private signing key is never exported by the HTTP server. Back up `data/keys/signing-private.pem` separately with encryption and strict access controls to preserve identity.

## Backup and restore
Queue a local backup from Jobs & backups. It captures a consistent SQLite DB and referenced blobs, verifies each actual blob hash, and includes a manifest and public key. Local retention is five backups. Keep an external encrypted copy. Backups contain workspace data and member password hashes. They exclude live sessions, API tokens, shares, pending uploads, schedules, webhook history and job history from the backup DB, and **do not include the signing private key**. Restored startup reconciles unreferenced blobs.

```bash
python3 restore_backup.py downloaded-backup.zip ./restored-data --sha256 <trusted-archive-sha256>
export DRIVE_DATA="$PWD/restored-data"
python3 server.py
```

Restore stages a private copy of the exact checksum-verified archive, bounds ZIP/ZIP64 directory metadata, validates complete hashes and sizes, checks SQLite integrity and foreign keys in read-only mode, and atomically publishes to a nonexistent destination. The trusted archive SHA-256 protects against an altered backup; without it, the manifest checks only internal consistency. The restored service starts with a new signing identity unless the original private key is securely installed before startup.

## Configuration
| Setting | Purpose/default |
|---|---|
| DRIVE_PASSWORD | Required root password, 12+ characters |
| HOST / PORT | 127.0.0.1 / 8080 by default |
| DRIVE_DATA | Persistent private data directory, defaults to data/ |
| DRIVE_MAX_FILE / DRIVE_QUOTA | 512 MiB / 5 GiB unique stored blobs + reserved uploads |
| DRIVE_SECURE_COOKIE | 1 behind HTTPS, 0 only for local loopback |
| GITHUB_TOKEN | Optional fine-grained token; never in JS |
| GITHUB_ALLOWED_REPOS | Optional comma-separated owner/repo allowlist; strongly recommended |
| GITHUB_WEBHOOK_SECRET | HMAC webhook signing secret; webhook route disabled without it |
| AI_BASE_URL / AI_MODEL / AI_API_KEY | Optional compatible base URL ending /v1, model, API key; root configuration only |
| S3_BUCKET / S3_PREFIX / S3_ENDPOINT_URL | Optional S3-compatible backup destination; install optional boto3 and provide trusted HTTPS endpoint or provider default |
| AWS_REGION / standard credential provider chain | Optional S3 credential configuration, not frontend data |

Use `.env.example` privately with Docker Compose or export variables directly. Python does not automatically read .env. Root secrets must never be committed. `S3_BUCKET` enables the optional job; it does not switch the primary object store from local disk.

## CLI and MCP
Issue a read-only expiring token from Team & API tokens. Token is shown once and stored hashed.

```bash
export GITDRIVE_URL=http://localhost:8080
# Set GITDRIVE_API_TOKEN privately from the token issue dialog.
python3 gitdrive_cli.py files
python3 gitdrive_cli.py search deployment
python3 gitdrive_cli.py verify <file-id>
python3 gitdrive_cli.py proof <build-id>
```

Configure a stdio MCP client to launch `python3 /absolute/path/mcp_stdio.py` with GITDRIVE_URL and GITDRIVE_API_TOKEN supplied through the host's secret configuration. It negotiates 2024-11-05 or 2025-03-26, offers four read-only tools and calls the actual API. It is a minimal implementation, not a certified complete MCP server; no remote MCP transport. Integrate AgentGit/Browasm/KeraLLM or other CodesbyFebin services only when real compatible endpoints, authorization, and tests exist.

## Verification
```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile *.py tests/*.py
node --check public/app.js
node --check public/ultimate.js
node --check public/sw.js
```
The current suite includes 53 Python test methods (including 7 new recovery/OCI regression methods), plus 3 Node crypto tests. The earlier 26 HTTP and storage integration scenarios cover real bytes, role denial and revocation, real CLI/MCP subprocess, migration, recovery, proof tamper failures, parallel/resumed uploads, signed webhook validation, persistent scheduling, integrity jobs, real backup restore into new running server, and static PWA assets. Run optional full Chromium E2E:
```bash
python3 -m pip install playwright
python3 -m playwright install chromium
python3 tests/browser_smoke.py
```
Both full-stack and Pages Chromium E2E suites passed using a working alternate Chromium binary; three Node crypto/WASM tests also passed. GitHub provider credentials/live network, S3 credentials/optional dependency, AI provider, hosted deployment, load/performance and independent security review remain unverified. Use `python3 provider_smoke.py --repo CodesbyFebin/your-repository` on staging for a real GitHub read test; add `--ask-ai` only to consent to a harmless provider question. No integration is marked live-verified simply because code exists. See docs/AUDIT.md, docs/VERIFICATION.txt, docs/API.md, docs/DEPLOYMENT.md.

Original legacy 1.x React files and the prior 2.0 README/audit remain archived for reference only. Runtime source is published to CodesbyFebin/GITDRIVE; raw prototype references are kept only in the downloadable ZIP. Deployment status is tracked in the repository Actions tab.

## GitHub Pages workbench
The separate `pages/` folder is a static browser workbench with genuine SHA-256 file comparison, compatible browser-local encrypted text and numeric WASM. It has no server or login, and does not simulate the persistent vault. The **Open workspace** form navigates directly to a separately hosted backend URL. GitHub Actions workflow `.github/workflows/pages.yml` deploys a checksum-verified snapshot of that folder (Pages source: GitHub Actions) without Git checkout. Regenerate it using `python3 scripts/make_pages_workflow.py` after editing pages files. Locally test it using `python3 -m http.server 8000 --directory pages`, then open localhost:8000.

Verification: `python3 -m unittest discover -s tests -v`, `node --test tests/vault_crypto.test.cjs`, `python3 tests/browser_smoke.py`, `python3 tests/pages_smoke.py`. Browser tests require Playwright and Chromium. Evidence is in docs/VERIFICATION.txt.

### 7.1.1 managed-runtime and recovery upgrade
For Linux x86-64 managed Node hosting, `npm install` provisions the pinned real
CPython runtime and `npm start` serves the full Python workspace via private IPC.
No runtime files, credentials or workspace database are committed. Alternatively
use `npm run hostinger:build` explicitly, or set `PYTHON_BIN` to a supported
existing interpreter. The system OpenSSL CLI is required.
Keep persistent `DRIVE_DATA` unchanged and outside the app source.
For the 503 diagnosis, checksum pin, trusted proxy configuration and verified
offline recovery/checkpoint tools, see [7.1.1 audit](docs/AUDIT-7.1.1.md).

### 7.1.2 publisher permission recovery
Managed hosting can strip execute bits while copying a successful build.
The launcher now independently verifies the installed CPython executable and
restores only its owner execute bit when necessary. It refuses tampered or
unsafe executable paths and fails closed if permissions or execution are not
allowed. See [7.1.2 audit](docs/AUDIT-7.1.2.md).
