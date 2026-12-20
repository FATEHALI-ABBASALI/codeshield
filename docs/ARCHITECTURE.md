# Architecture

CodeShield uses a single shared analysis engine (FastAPI backend + Celery worker + isolated scanner container + PostgreSQL + Redis) consumed by both the React web app and the Tauri desktop app.

## Service Topology

```text
Browser / Tauri Desktop
        |
        | HTTP (127.0.0.1:5173 -> 127.0.0.1:8000)
        v
  [ api (FastAPI) ]  <--->  [ db (PostgreSQL) ]  (backend_net only, no host port)
        |
        +---> [ redis ]  (backend_net only, no host port)
        |
        v (api_uploads volume)
  [ worker (Celery) ]  <--- OSV / NVD APIs (package name, ecosystem, version ONLY)
        |
        | scanner_inbox volume (rw in worker, :ro in scanner)
        v
  [ scanner (isolated) ]  (scanner_net: internal: true, NO internet, NO DB/Redis/API)
        |
        | scanner_outbox volume (rw in scanner, :ro in worker)
        v
  [ worker ] validates JSON schema + size -> enriches via OSV/NVD -> saves findings
```

## Key Architectural Principles

1. **No Docker socket anywhere.** Neither the API nor worker spawns containers at runtime.
2. **Volume-only air-gapped IPC.** The worker writes `archive.zip` then `job.json` atomically into `scanner_inbox`. The long-lived scanner polls `scanner_inbox` (read-only), extracts into a size-limited `noexec` `tmpfs` workspace, executes pinned offline tools with strict subprocess timeouts, writes `result.json` atomically into `scanner_outbox`, and securely cleans the workspace.
3. **Trusted Intel Separation.** The scanner has zero network access. Only the trusted backend/worker contacts OSV/NVD, sending solely `{ecosystem, package_name, version}` or CVE IDs.
4. **Defense-in-Depth Archive Validation.** Archives are validated *without extraction* by the worker and *re-validated during extraction* inside the scanner sandbox.
5. **Single Shared Engine for Web & Desktop.** The Tauri desktop app collects local files into a ZIP (excluding `.git`, `node_modules`, symlinks), stores refresh tokens in the OS keychain (`keyring`), and applies approved fixes locally only after creating an automatic backup under `.codeshield-backups/`.
