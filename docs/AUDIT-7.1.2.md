# GitDrive Ultimate 7.1.2 — published executable permission recovery

28 December 2026 IST · CodesbyFebin · schema 7 unchanged.
Base: 23647ade7863e8e365d8e4d1f1383e2469aa7a26b75b0d65f3f707c2f36a5276.

## Incident observed on Hostinger
The 7.1.1 candidate's real Hostinger build completed. It downloaded and verified
the pinned CPython tarball, executed CPython 3.12.16 with SQLite FTS5 and OpenSSL
support, and published the exact candidate commit. Runtime logs then showed
`Python backend failed to start: EACCES`. The retained version's
`vendor-python/python/bin/python3.12` was a regular 20.2 MB file with published
mode 0644 (all execute bits removed), confirmed in hPanel File Manager.
The operator duplicated the persistent data folder before this rollout, observed
matching size and top-level inventory, and rolled back to 7.1.0.

## Corrective implementation
- Retain the release archive pin and original runtime source.
- Independently pin the exact executable from that verified tarball:
  21,233,368 bytes, SHA-256
  `9a073c8d6862d78257f05069dbc1b426903e394403c0666d28a8ed2a33839976`.
- At install and every bundled-runtime startup, verify the actual binary's
  size and SHA-256, using a no-follow descriptor and file identity checks.
  Reject symlink/hardlink targets, unexpected directories, special mode bits,
  and group/other-writable executable files. No mutable marker substitutes
  for the compiled-in executable pin.
- Only for the verified executable, restore the missing owner execute bit by
  descriptor. A mode of 0644 becomes 0744, never a broad chmod or 0777. Check
  the inode/mode and execution access after repair. If the host forbids
  permission repair or execution, fail closed; do not bypass host restrictions.
- A configured PYTHON_BIN remains operator-managed and is not chmodded.
  With no installed portable runtime, retain the supported system Python path.
  If a bundled runtime exists but fails verification, refuse startup.
- The pin applies to the executable; the archive pin verifies the entire
  download at install. No claim that every installed library is rehashed at
  startup. Local privileged tampering is outside this trust boundary.
- All APIs, schema 7 data, existing provider configuration and historical
  evidence are preserved. No environment changes required.

## Verification
The exact file is independently hashed out of the pinned upstream archive.
Run `npm run hostinger:build`, then
`node --test tests/runtime_permissions.test.mjs` and
`python tests/hostinger_smoke.py --stripped-runtime`.
The latter changes the *test installation* to mode 0644, starts the real IPC
backend, checks SHA-256 upload/download, login/logout, and confirms the actual
ready message with Python 3.12.16 and mode 0744. It restores the test fixture's
initial mode afterwards. Negative cases use real files and refuse corrupt
bytes, symlinks/hardlinks and group-writable mode without enabling execution.

CI now uses a deterministic gzip tar source snapshot instead of individually
compressed ZIP entries to stay below the workflow size budget; its digest
still covers exactly the materialized runtime/test source. Normal checkout
remains supported. All inherited tests remain; no mocks or fabricated results.
Production readiness requires Hostinger runtime log and live HTTPS health
matching 7.1.2, plus separately documented external trust and integration gates.
