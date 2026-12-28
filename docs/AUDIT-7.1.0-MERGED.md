# GitDrive Ultimate 7.1.0 — integrated production candidate

28 December 2026 (IST). CodesbyFebin/GITDRIVE. This is an in-place schema-7 update
over GitHub main `346a46893f08f54b5635fda8f35ef3d84f4624d549ed74da3b5c0c258bd82fe1` (7.0.2);
the supplied 7.1.0 archive was based on c350127 (7.0.1), not that head.
The original contributor audit and verification are preserved in AUDIT-7.1.0.md
and VERIFICATION-7.1.0-UPSTREAM.txt; their results describe the incoming archive,
not this merged candidate.

## Disposition

- Merge version, PWA cache, security headers, account/address throttles, audit
  checkpoint export, portable signature verification and metric visibility.
- Preserve all 7.0.2 recovery, ZIP64, no-overwrite and registry metadata-cap
  changes and their seven regression tests. Preserve historical documentation.
- Correct throttle edge cases: rolling monotonic five-minute window, exact
  4096-bucket bound, no eviction of active lockout buckets. On saturation,
  new bucket admission fails closed until capacity expires. Eight failed
  attempts per normalized account or source address; success clears its buckets.
  Reverse proxies still collapse transport addresses unless rate-limited at
  the trusted proxy. Do not trust arbitrary X-Forwarded-For headers.
- Record final response status/elapsed time before final headers are sent.
  Elapsed timing represents time to response headers, not upload/download
  transfer duration. A 1xx informational response is not a final response.
- Signed checkpoint validation rejects count/head mismatch, truncated digests,
  negative timestamps and malformed envelopes. Release proof verification
  rejects malformed signed structure with ValueError, including missing fields,
  invalid digests and invalid artifact types. Existing valid receipts remain
  compatible. A signed checkpoint is a claim by the workspace key, not an
  independent timestamp or proof that the entire history has never been rewritten.
  Pin the public-key fingerprint separately and retain checkpoint evidence outside
  this host for rollback detection.
- Added regressions for real distributed loopback network logins, limiter
  capacity/expiration and genuinely signed malformed payloads.

## Evidence

See VERIFICATION-7.1.0.txt for locally observed results. The CI source digest
is regenerated for the merged source (not the incoming archive's digest).

## Open production gates

No purchase, external credential provisioning or Hostinger change was made.
The previous Hostinger backend returned 503 and hPanel authentication was
blocked by a verification loop. The true deployment cause requires provider logs.
External authenticated GitHub writes, AI, S3, Coolify, Dokploy, Hostinger SSH,
Sigstore/cosign and Podman isolation require actual configuration and independent
qualification. The local GitHub metadata and OSV read-only paths were exercised.
The four findings retained in the incoming audit (proxy address collapse, share
rate limiting, sweep cadence and missing-blob error detail) remain documented.
Use reverse-proxy request/bandwidth limits and monitor storage integrity.
No independent penetration test, sustained production load test, independently
retained production checkpoint, or live disaster-recovery exercise is claimed.
