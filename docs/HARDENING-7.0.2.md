# GitDrive Ultimate 7.0.2 — verified recovery and registry capacity

28 December 2026 (IST). In-place schema-7 maintenance update. No new dependency or external provider is required. Stop the previous process and retain a consistent offline backup of its private data directory before an operator-managed deployment.

## Recovery
- Verify and copy the same source stream into a private temporary archive before opening ZIP; a later path replacement or mutation cannot substitute different parsed bytes. This requires free space for the private archive copy **and** restored content.
- Bound the ZIP or ZIP64 central directory before allocating entry objects. Reject inconsistent directory counts, split archives, duplicate entries and duplicate JSON fields; compatible with the existing Python-generated backup format, including ZIP64.
- Validate each blob size/digest and the database/public-key digests; fsync extracted files and open the restored SQLite database read-only for integrity/inventory checks. The source database and private signing key are never modified.
- Refuse dangling destination symlinks and publish only with an operating-system atomic no-replace rename (Linux renameat2, macOS renamex_np, Windows rename). Unsupported filesystems/platforms fail closed. The destination parent must be an operator-controlled directory. This release does not certify filesystem/power-loss durability across all operating systems.

The backup archive checksum must be obtained from a separately trusted record. The public key file is retained as historical evidence; the signing private key is not contained in the backup.

## OCI metadata capacity
`OCI_MAX_METADATA` (default 25000; accepted range 1–250000) counts the combined rows in OCI blob links, manifests and tags. Deduplicated bytes cannot create unlimited repository associations/tags. New rows beyond the limit return HTTP 429 without finalizing the upload or writing a tag; existing successful records and idempotent writes remain available. A deployment already over the configured cap is not destructively pruned. Pull access and resumable cancellation remain available. The field `max_metadata_rows` is exposed in the registry configuration status.

## Evidence and boundaries
The seven focused regression methods cover a real archive pathname replacement after digest checking, duplicate manifest keys, a dangling destination symlink, mismatched central-directory count, actual ZIP64 records, no-overwrite atomic publishing, and OCI metadata caps with idempotent retries. The old 7.0.1 baseline failed or errored on six of these seven methods. The normal full-stack suite includes existing real restore-and-restart, signing, upload, sync, OCI and API tests.

See [7.0.1 hardening limitations](HARDENING-7.0.1.md). The existing free managed Hostinger runtime previously reported end-of-life Python 3.9.25; production support remains Python 3.12+. Local operator-controlled recovery testing is not an independent disaster-recovery or penetration-test certification. Provider credentials, actual external integrations and cross-platform qualification are still prerequisite-specific.
