# Privacy & Data Retention Policy

CodeShield is designed so your source code stays local and private.

## What Leaves Your Machine

- **Never:** Source code, file contents, filenames, directory trees, secrets, or snippets.
- **OSV API (optional, trusted backend only):** Only `{ecosystem, package_name, package_version}`.
- **NVD API (optional, trusted backend only):** Only the `CVE-*` identifier string.
- **GitHub API (sign-in only):** OAuth exchange (minimal `read:user` scope), `GET /user`, and immediate `DELETE /applications/{client_id}/token` revocation.

No AI providers, telemetry services, analytics trackers, or external cloud backends exist in CodeShield.

## Retention & Deletion

- **Uploaded source archives:** Stored briefly only while queued/scanning, then **deleted immediately** when the scan completes or fails. A periodic Celery Beat job (`cleanup_expired_artifacts`) sweeps any orphaned upload or inbox directories older than `SOURCE_RETENTION_HOURS` (default `2` hours).
- **Scanner workspace:** Stored in an in-memory `tmpfs` directory unique to each job and securely wiped (`0x00` overwrite + unlink) after every job, failure, or timeout.
- **Found secrets:** Never stored or logged in raw form. Only the first 4 characters followed by `***REDACTED***` are retained as evidence.
- **Findings & reports:** Store only the short evidence snippet needed to explain each finding.
- **User deletion controls:**
  - Delete any individual scan (including findings, proposals, reports, and backups) from **Scan History**.
  - Delete all your projects, scans, findings, reports, and backups at any time from **Settings -> Delete all my data** (`DELETE /me/data`).

## Logging Hygiene

All backend logs pass through `SecretScrubbingFilter` and `StructuredJsonFormatter`, redacting Bearer tokens, GitHub tokens (`ghp_`/`gho_`/`github_pat_`), JWTs, `Authorization` headers, cookies, API keys, private keys, and source-code fields before output.
