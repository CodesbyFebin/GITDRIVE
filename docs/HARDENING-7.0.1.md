# GitDrive Ultimate 7.0.1 — hardening release

This is an in-place schema-7 maintenance update, not a new demo or a migration to another database. The existing six 7.0 upgrade priorities and earlier API routes are preserved. Back up the private data directory before deployment; keep the existing environment and persistent data path.

## Fixes
- Strict HTTP header, Host, request framing, query and JSON validation; duplicate JSON keys, non-finite values, invalid Unicode and excessive nesting are rejected.
- Bounded concurrent HTTP connections and managed Node-to-Python spool; reject ambiguous framing and unexpected bodies. Single process owns the persistent data root (do not run multiple replicas against it).
- File-size, upload, metadata-node, tree-depth, logical export and disk-space limits. Deduplication no longer bypasses export size limits; upload reservations expire.
- Fsync finalized objects before database acknowledgement; safer orphan collection. Metrics classify route families rather than logging attacker-chosen filenames in metric labels.
- OCI monolithic upload accepts and verifies the actual bytes, scopes upload operations to push credentials, supports tag pagination and forbids reclassifying previously stored manifest media types.
- Deployment operations verify the stored proposal hash again, invalidate stale proposals, and bind deployment configurations with a keyed digest. **Re-propose any pending pre-7.0.1 deployment; prior approvals do not authorize the changed commitment scheme.**
- Verify Ed25519 key type and reject ambiguous signed statements. Restore requires a trusted external archive checksum. Treat a backup checksum as integrity evidence, not an identity signature.
- Local sync metadata is bounded and its reserved filename cannot be created via the server. MCP stdio reads bounded lines and validates argument shapes; the SSH release receiver rejects unsafe ZIP paths and central directories.
- Versioned service worker cache and frontend labels; compatibility docs and legacy source remain in the source package.

## Deployment configuration
See `.env.example` for new limits: `DRIVE_MAX_UPLOADS`, `DRIVE_MAX_NODES` (live files/folders), `DRIVE_MAX_DEPTH`, `DRIVE_MAX_EXPORT`, `DRIVE_ALLOWED_HOSTS`. Set the hostname allowlist to the actual HTTPS hostnames; loopback remains accepted for health checks. The export limit measures logical file bytes, not exact compressed archive bytes. A reverse proxy still needs upstream connection, IP-based abuse and rate controls. Do not trust arbitrary forwarding headers; shared proxy deployments can share a login throttle.

## Verification and limitations
Python 3.12+ and OpenSSL 3 are the supported production baseline. The dedicated free Hostinger managed Web App previously reported Python 3.9.25; this is end-of-life, so it is a compatibility deployment, not a fully supported production environment. Cargo.lock parsing requires tomllib or tomli. External provider credentials, rootless container isolation, independent penetration/load testing, recovery drills, and multi-tenant authorization are not certified by this release. Optional integrations fail explicitly unless actually configured. No mock production provider is used. See the 7.0 setup and provider smoke instructions for prerequisite-specific testing.
