# API summary

All /api endpoints except login require an administrator session. Mutations require the session's `X-CSRF-Token` header. JSON requests use `application/json`, except PUT upload chunks. Errors return `{"error":"..."}` and an HTTP error status. GET /health is public and reports version only.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | /api/login | Password -> session cookie and CSRF token |
| GET | /api/session | Recover CSRF token for session |
| POST | /api/logout | Revoke session |
| GET | /api/state | File, project, build, pending upload, quota and recent audit state |
| POST | /api/files | Create folder or text file (name, parent, kind, content) |
| PATCH | /api/files/:id | Rename/move/star/edit; edits require expected_sha256 |
| DELETE | /api/files/:id | Recursive delete |
| POST | /api/files/bulk | Atomic move/delete, ids, operation, parent for moves |
| POST | /api/files/zip | ZIP selected item IDs |
| GET | /api/files/:id/download | Binary stream, single-byte range support; ?inline=1 for safe media |
| GET | /api/files/:id/preview | UTF-8 text preview |
| GET | /api/files/:id/verify | Actual and expected SHA-256 plus verified boolean |
| GET | /api/files/:id/zip | Bounded standard ZIP directory |
| GET | /api/files/:id/entry?index=N | Download a bounded ZIP entry |
| POST | /api/uploads | Allocate upload with name, parent and byte size |
| PUT | /api/uploads/:id/parts/:index | Raw chunk bytes and X-Chunk-SHA256 |
| POST | /api/uploads/:id/complete | Verify and assemble complete upload; only succeeds when all parts present |
| DELETE | /api/uploads/:id | Cancel upload |
| POST | /api/projects | Create project, optionally specify owner/repo |
| DELETE | /api/projects/:id | Delete empty project |
| POST | /api/builds | Project, version, environment, files (array of real drive file IDs), branch, commit_sha, notes |
| PATCH | /api/builds/:id | Update notes, pin, status (stable, production, archived) |
| DELETE | /api/builds/:id | Delete unpinned non-production build |
| GET | /api/builds/:id/manifest | Real build.json manifest |
| GET | /api/builds/:id/zip | Release ZIP with immutable artifact bytes and build manifest |
| GET | /api/artifacts/:id/download, preview, verify, zip, entry | Same read/verification behavior as stored files |
| GET | /api/github/repository?repo=owner/repo | Repository metadata from GitHub |
| POST | /api/github/import | Copy one repository file: repo, path, optional ref, parent, name |

The server never accepts client-side hashes as authoritative final file IDs. Each received chunk's SHA-256 is checked against actual received bytes; the assembled file hash is performed on the server. GitHub's Git blob SHA-1 is checked separately. The build manifest's SHA-256 refers exclusively to stored binary contents.

## Ultimate 5.0 additions (same-origin authenticated by default)
Login accepts optional username; omit for admin compatibility. Session and state include user/role. Read-only bearer tokens are accepted only for state, search, capabilities, file/artifact downloads/previews/hash/ZIP entries, release manifest/ZIP and signed proof; not admin, external providers, or writes.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/v5/capabilities | Actual configuration flags, user, role, key fingerprint |
| GET | /api/v5/search?q=... | FTS5 name/tag/body ranked text search |
| GET/POST | /api/v5/trash | List recoverable deletes / move file or folder tree (file) |
| POST/DELETE | /api/v5/trash/:id | Restore with optional parent/name / permanently purge (admin) |
| GET | /api/v5/files/:id/history | List prior file content snapshots |
| GET | /api/v5/files/:id/history/:version/download | Download old bytes |
| POST | /api/v5/files/:id/history/:version | Restore via expected_sha256 |
| GET/PATCH | /api/v5/files/:id/tags | List/set tags |
| GET/POST | /api/v5/files/:id/comments | List/add account-tagged comments |
| GET/POST | /api/v5/shares | Admin list/create snapshot link (file, minutes, confirm=true) |
| DELETE | /api/v5/shares/:id | Admin revoke |
| GET/HEAD | /share/:secret | Anonymous attachment download using possession token |
| GET/POST | /api/v5/admin/members | Admin list/create (username, password, role) |
| PATCH | /api/v5/admin/members/:username | Change role, active status or reset password; revoke sessions |
| GET/POST | /api/v5/admin/tokens | List/issue read-only access (label, days) |
| DELETE | /api/v5/admin/tokens/:id | Revoke token |
| GET | /api/v5/admin/audit/verify | Audit chain consistency verification |
| GET | /api/v5/admin/audit/checkpoint | Signed Ed25519 checkpoint of the audit count and head hash; verify offline with proof.verify_checkpoint |
| GET | /api/v5/public-key | Ed25519 public key and SHA-256 fingerprint |
| GET | /api/v5/builds/:id/proof | Generate signed release proof after actual artifact hash checks |
| GET | /api/v5/github/resources?repo=...&kind=...&page=N | Admin GitHub resource metadata (branches, commits, issues, pulls, releases, workflows, runs) |
| POST | /api/v5/github/dispatch | Admin confirmed workflow dispatch (repo, workflow, ref, confirm=true) |
| POST | /api/v5/github/issue | Admin confirmed issue creation (repo, title, body, confirm=true) |
| POST | /hooks/github | Configured HMAC-signed GitHub inbound event; deduplicates delivery |
| GET | /api/v5/webhooks | Admin recent webhook events |
| POST | /api/v5/ai | Admin consented provider request (question, files[], confirm=true) |
| GET/POST | /api/v5/jobs | Admin list/queue (kind: integrity, security, dependencies, backup, cloud_backup) |
| GET | /api/v5/jobs/:id | Status and actual job result |
| GET/POST | /api/v5/schedules | List/create (kind, interval_minutes, 1–43200) |
| DELETE | /api/v5/schedules/:id | Remove future schedule |
| GET | /api/v5/backups | Admin local backup metadata |
| GET | /api/v5/backups/:id/download | Admin download actual backup ZIP |

Every release ZIP now contains proof.json in addition to original build.json and artifacts. Admin promotion revalidates actual artifact bytes. Read-only roles cannot mutate workspace data; viewer ZIP export is a read action requiring session CSRF protection. Admin-only resource access is enforced at the server.

## Ultimate 6.0 API additions
All /api/v6 routes require an authenticated cookie session (mutations use CSRF); read-token scope remains limited to existing CLI/MCP APIs and read-only DAV.
| Method | Route | Real operation |
|---|---|---|
| GET | /api/v6/metrics | Process request metrics (time to final response headers, excludes response-body transfer), SQLite quick check, audit chain |
| GET | /api/v6/storage | Logical/unique bytes, reserved quota, DAV metadata |
| POST | /api/v6/editor/diff | file, expected_sha256, content; unified diff |
| POST | /api/v6/code-audit | file; bounded heuristic findings |
| POST | /api/v6/seo | file; static HTML metadata |
| GET | /api/v6/sbom | CycloneDX partial inventory |
| GET | /api/v6/releases/compare?from=ID&to=ID | Artifact changes, same project |
| GET | /api/v6/releases/document?build=ID&previous=ID&kind=changelog | Changelog, announcement or video-script draft |
| GET | /api/v6/releases/latest/:project | Actual production registry pointer or null |
| POST | /api/v6/proof/verify | receipt, trusted_fingerprint; signature only |
| POST | /api/v6/intakes | file, expected_sha256 and/or checksum_file |
| GET | /api/v6/intakes | Recent persisted intake records |
| GET | /api/v6/intakes/:id | Actual byte/ZIP evidence |
| POST | /api/v6/intakes/:id/build | project, version, environment, notes; recheck exact bytes |
| GET | /api/v6/staging | Evidence gates |
| PATCH | /api/v6/staging/:key | Admin: todo/recorded and evidence; verified ZIP intake_id for package only |
| POST | /api/v6/approvals | kind, payload |
| GET | /api/v6/approvals | Admin all, others own proposals |
| GET | /api/v6/approvals/:id | Exact payload, hash, reviewer, result |
| POST | /api/v6/approvals/:id/review | Admin, decision approved/rejected, confirm true, payload_sha256 |
| POST | /api/v6/approvals/:id/execute | Admin, confirm true, payload_sha256; once only |
| GET | /api/v6/agents | 12 workflow catalog and authorized history |
| POST | /api/v6/agents/run | agent, operation-specific inputs |
| GET | /api/v6/agents/:id | Persisted result, owner/admin |
| GET | /api/v6/github/read?repo=owner/repo&kind=pages | Admin: pages, dependabot, jobs (+run_id), rate, file-history (+path) |
| OPTIONS / PROPFIND / GET / HEAD | /dav/… | Expiring read token, Basic gitdrive or Bearer; Depth 0/1 |
JSON request limit 1 MiB, editor 512 KiB content, difference 12,000 combined lines, ZIP intake 2,000 entries and 128 MiB uncompressed, stored package limit by server quota. Intake checks supplied digest, not publisher identity or malware. DAV GET/HEAD return immutable stored bytes; no locks/writes/sync. The full approval payload schema is shown in the UI and enforced in v6.py.

### 7.1.1 operational endpoints and tools

| Method | Path | Policy / result |
|---|---|---|
| GET | /api/v5/admin/audit/export?after=0&limit=500 | Admin only; verified incremental chain page, from_count/from_head, events, signed checkpoint and more hint. Invalid or corrupt chain rejects. |

The existing share endpoint applies rolling IP and valid-link rate limits to GET
and HEAD. A throttled share returns 429, Retry-After 60. Login returns
Retry-After 300 when throttled. See AUDIT-7.1.1.md for trusted ingress constraints,
offline exact-byte repair and independent audit checkpoint retention.
