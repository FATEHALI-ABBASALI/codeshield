# Security Model

## Authentication & Token Lifecycle

- **Web:** GitHub OAuth authorization-code flow with random, single-use, 10-minute `state` and PKCE (`S256`).
- **Desktop:** GitHub Device Flow (no callback URL required).
- **Verified Identity Only:** The backend always calls `GET https://api.github.com/user` (with minimal `read:user` scope) using GitHub's token and never trusts identity claims supplied by clients.
- **Immediate GitHub Token Revocation:** After calling `/user`, the backend immediately revokes the GitHub token via `DELETE /applications/{client_id}/token` and discards it from memory. **No GitHub tokens are ever stored or logged.**
- **App Sessions:** Short-lived HS256 JWT access tokens (default 15 minutes) paired with random opaque refresh tokens stored only as SHA-256 hashes in `sessions` with a `family_id`. Every refresh rotates the token. **Presenting an already-rotated refresh token triggers reuse detection and immediately revokes the entire token family.**
- **Desktop Storage:** Refresh tokens are stored exclusively in the OS secure keychain via `keyring`.
- **Owner Rights:** Computed solely from verified GitHub API identity against `OWNER_GITHUB_LOGIN` and optional numeric `OWNER_GITHUB_ID` pin (protecting against renamed or re-registered logins). Owner cannot be set by any API field.

## Access Gate Honesty Note

The unlock step is now **entirely self-declared (honor system)**. Because CodeShield is open source and runs locally on the user's own machine, **anyone can edit the open-source code to remove or bypass the Unlock screen.** It is strictly a **"support the author" prompt**, not protection or DRM.

LinkedIn offers no public API to verify follows, so CodeShield never scrapes LinkedIn, uses unofficial endpoints, or asks for LinkedIn credentials.

## Scanner Container Hardening

- Non-root user (`10001:10001`)
- `read_only: true` root filesystem
- Size-limited, `noexec,nosuid,nodev` `tmpfs` mounts for `/tmp` and `/work`
- `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]`
- `pids_limit: 256`, `cpus: 2.0`, `mem_limit: 2048m`
- `scanner_net` configured with `internal: true` (no internet, no route to DB/Redis/API)
- No published ports, no Docker socket
- One job at a time with per-tool timeouts, watchdog timeout, and secure cleanup

## Archive & Application Security

- Pre-extraction and in-sandbox checks reject path traversal (`..`), absolute paths, Windows drive letters, null bytes, symlinks, device files/FIFOs/sockets, encrypted entries, duplicate paths, dangerous executable extensions, excessive nesting depth, and zip bombs (compression ratio, per-file size, total uncompressed size, entry count).
- All scan/finding/proposal/report endpoints enforce `require_access_unlocked` and filter strictly by owning `user_id` with UUID identifiers (preventing IDOR).
- Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`), strict CORS, rate limiting, and mandatory log scrubbing (`SecretScrubbingFilter`) prevent tokens, secrets, headers, and source code from entering logs.
- Uploaded source code is **never executed** (no installs, builds, imports, or project tests).
