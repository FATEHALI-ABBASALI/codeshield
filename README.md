<div align="center">
  <img src="docs/assets/codeshield-logo.svg" alt="CodeShield logo" width="104" height="104" />
  <h1>CodeShield</h1>
  <h3>Free, local, AI-free code security scanner</h3>

  <p>
    <img src="https://img.shields.io/badge/license-MIT-0284c7?style=flat-square" alt="License: MIT" />
    <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12" />
    <img src="https://img.shields.io/badge/React-TypeScript-61DAFB?style=flat-square&logo=react&logoColor=0f172a" alt="React + TypeScript" />
    <img src="https://img.shields.io/badge/Docker-Local%20Only-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
    <img src="https://img.shields.io/badge/Desktop-Tauri-FFC131?style=flat-square&logo=tauri&logoColor=0f172a" alt="Tauri Desktop" />
    <img src="https://img.shields.io/badge/AI-None-16a34a?style=flat-square" alt="No AI" />
  </p>

  <p>
    <a href="#why-use-codeshield">Features</a> ·
    <a href="#how-it-works">How it works</a> ·
    <a href="#quick-start">Quick start</a> ·
    <a href="#reading-the-report">Reports</a> ·
    <a href="#faq">FAQ</a> ·
    <a href="#author">Author</a>
  </p>
</div>

<hr />

## What is CodeShield?

CodeShield is a free, locally operated code security scanner for developers. You upload a project ZIP (web app) or pick a local folder (desktop app), and CodeShield runs deterministic static-analysis rules inside an isolated Docker sandbox with no AI and no cloud upload. Every finding includes evidence, a plain-English explanation, severity and confidence reasoning, official CWE / OWASP Top 10:2021 / ATT&CK mappings with provenance, and a language-specific fix example. When you are done, you can export a clean PDF or JSON report and re-scan after applying changes.

---

## Why use CodeShield?

| Benefit | What it means for you |
| :--- | :--- |
| **Free** | No plans, no trials, no billing logic anywhere in the codebase. |
| **Runs on your computer** | Services bind to `127.0.0.1` via Docker Compose. No public hosting required. |
| **Your code never leaves** | Source code is never sent to AI providers or external APIs; uploaded archives are deleted after scanning. |
| **No AI guessing** | Every finding, explanation, mapping, and fix template comes from versioned deterministic rules and reviewed data files. |
| **Clear fixes** | Side-by-side diff previews, driver- and language-specific examples, syntax validation, and backup-first desktop patching. |
| **Web + Desktop** | React + TypeScript web app and Tauri desktop client share one backend and isolated scanner engine. |

---

## What it detects

Coverage below reflects `backend/app/services/coverage.py` and rule pack **v6.0.0**. See [docs/COVERAGE.md](docs/COVERAGE.md) for the generated matrix.

| Area | Supported | Partial / Not checked |
| :--- | :--- | :--- |
| **SQL Injection** (`CWE-89`) | Python, JavaScript/TS, PHP, Java, Go | Dynamic ORM builders and stored procedures need manual review. |
| **SSTI** (`CWE-1336`) | Python | JavaScript/TS: partial; PHP, Java, Go: not checked. |
| **Cross-Site Scripting / XSS** (`CWE-79`) | Python, JavaScript/TS, PHP | Java, Go: partial; echoed command output capped at Possible. |
| **Command Injection** (`CWE-78`) | Python, JavaScript/TS, PHP, Java, Go | Indirect shell wrappers need manual review. |
| **Path Traversal** (`CWE-22`) | Python, JavaScript/TS, PHP | Java, Go: partial. |
| **PHP File Inclusion** (`CWE-98`) | PHP | Python, JavaScript/TS, Java, Go: not checked. |
| **SSRF** (`CWE-918`) | Python, JavaScript/TS, PHP, Go | Java: partial. |
| **Insecure Deserialization** (`CWE-502`) | Python, JavaScript/TS, PHP, Java | Go: not checked. |
| **Dynamic Code Execution** (`CWE-94`) | Python, JavaScript/TS, PHP | Java, Go: not checked. |
| **Open Redirect** (`CWE-601`) | Python, JavaScript/TS, PHP, Go | Java: partial. |
| **Hardcoded Secrets** (`CWE-798`) | Python, JavaScript/TS, PHP, Java, Go | Pattern + pre-mask entropy only; never tests found secrets online. |
| **Weak Crypto / Password Hashing** (`CWE-327`, `328`, `916`) | Python, JavaScript/TS, PHP, Go | Java: partial. |
| **Insecure Randomness** (`CWE-330`) | Python, JavaScript/TS, PHP | Java, Go: not checked. |
| **Debug Mode / 0.0.0.0 Bind** (`CWE-489`, `1327`) | Python | JavaScript/TS: partial; PHP, Java, Go: not checked. |
| **TLS Verification Disabled** (`CWE-295`) | Python, JavaScript/TS, Go | PHP, Java: not checked. |
| **XXE** (`CWE-611`) | Python | Java: partial; JavaScript/TS, PHP, Go: not checked. |
| **Vulnerable Dependencies** (`CWE-1395`) | PyPI, npm, Go, Maven, Packagist, RubyGems | Requires pinned versions or lockfiles + live OSV/NVD access. |
| **Race Conditions & Business Logic** | — | Not checked (beyond narrow file TOCTOU patterns). Needs manual review. |

---

## How it works

```text
1. Sign in with GitHub      (identity only; GitHub OAuth token is revoked and discarded)
        │
2. Confirm LinkedIn follow  (self-confirmed honor system — no LinkedIn scraping or API)
        │
3. Upload ZIP or folder     (validated safely against zip-slip, bombs, and symlinks)
        │
4. Isolated sandbox scan    (no network, non-root, read-only FS, nothing executed)
        │
5. Findings + OSV/NVD       (severity, confidence, verified data-flow trace, per-package CVEs)
        │
6. Fix guidance & diffs       (reviewed templates, syntax check, backup-first desktop edits)
        │
7. Export PDF / JSON        (executive summary, scores, tool status, coverage limits)
```

---

## Reading the report

- **Risk Score (0–100, lower is better):** calculated strictly from active security findings (`S = sum(w × c)`, `Risk = 100 × (1 − exp(−S / 20))`). Levels: `Minimal` (A), `Low` (B), `Moderate` (C), `High` (D), `Critical` (F). At least one Confirmed or Likely Critical finding prevents the level from dropping below High.
- **Quality Score (0–100, higher is better):** calculated strictly from non-security maintainability metrics (complexity, length, duplication, unused imports, unclosed resources, ignored error callbacks, unhandled `await`, Go ignored errors). Reports clearly show how many files were measured and list unmeasured languages (such as PHP or Java).
- **Severities:** `Critical`, `High`, `Medium`, `Low`, `Info` — assigned from CodeShield's reviewed severity matrix (`impact class × exposure evidence`), never blindly copied from raw tool labels.
- **Confidence:** `Confirmed` (verified source-to-sink taint trace, exact provider secret format, or exact vulnerable dependency version), `Likely` (dangerous sink or unverified flow), `Possible` (heuristic match or weak validation guard).
- **Checked, validation found:** paths suppressed by a strong dominating guard (for example constant-set membership, canonical path containment, or compound redirect checks), listed once with the guard line and code.
- **Needs manual verification:** classes deterministic static rules cannot reliably prove (race conditions, business logic, runtime authorization/IDOR, zero-days).

---

## Quick start

### Prerequisites
- Docker Desktop (or Docker Engine + Docker Compose v2)
- Git
- Optional (desktop build only): Node.js 22+ and Rust/Cargo for Tauri

### 1. Clone and configure

```bash
git clone https://github.com/fatehali-abbasali/codeshield.git
cd codeshield
cp .env.example .env
```

Create a **local** GitHub OAuth App at <https://github.com/settings/developers>:
- **Homepage URL:** `http://localhost:5173`
- **Authorization callback URL:** `http://localhost:8000/auth/github/callback`
- Enable **Device Flow** if you plan to use the desktop app.

Edit `.env` and replace the placeholder values (`JWT_SECRET_KEY`, `POSTGRES_PASSWORD`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, and optionally `OWNER_GITHUB_ID` and `NVD_API_KEY`). See [docs/ACCESS.md](docs/ACCESS.md) for details.

### 2. Start locally

```bash
docker compose up --build
```

Open:
- **Web app:** `http://localhost:5173`
- **API health check:** `http://localhost:8000/health`

<details>
<summary><strong>Advanced: running tests &amp; building the desktop app</strong></summary>

<br />

```bash
# Backend unit & accuracy tests
cd backend
pytest -v

# Scanner unit tests
cd ../scanner
pytest -v

# Frontend build & tests
cd ../frontend
npm ci
npm run build
npm test -- --run

# Desktop app (requires Rust / Cargo installed locally)
cd ../desktop
npm ci
npm run tauri build
```

Offline scanner self-check inside the running stack:

```bash
docker compose exec -T scanner python -m scanner.self_check
```

Optional live OSV/NVD test (hits public APIs, off by default):

```bash
RUN_LIVE_INTEL_TESTS=1 pytest backend/tests/test_accuracy_and_invariants.py -k live
```

</details>

<details>
<summary><strong>Troubleshooting</strong></summary>

<br />

- **Port already in use:** stop any local process bound to `5173` or `8000` and re-run `docker compose up`.
- **Backend unreachable in desktop app:** ensure the local stack is running (`docker compose up`) and check the API URL under Settings.
- **Volume permission error on inbox/outbox:** rebuild `scanner` and `api` (`docker compose build --no-cache scanner api`) so `/inbox` (`10002:10002`) and `/data/scanner_outbox` (`10001:10001`) initialize correctly.
- **Partial scan banner:** indicates a required tool failed or timed out; run `docker compose exec -T scanner python -m scanner.self_check` to inspect bundled tools and rule packs.

</details>

---

## Unlocking the tool

You sign in with GitHub (used strictly for identity — the GitHub OAuth token is revoked and discarded right after sign-in, never stored) and then confirm that you followed the author on LinkedIn.

This LinkedIn step is **self-confirmed (honor system)** because LinkedIn provides no public API to verify a follow. CodeShield never scrapes LinkedIn and never asks for LinkedIn credentials. Because the project is open source and runs locally, this gate is a friendly way to support the author — not copy protection — and anyone can inspect or modify the code locally.

---

## Privacy & security

- **Local-only binding:** exposed ports bind strictly to `127.0.0.1`.
- **No telemetry &amp; no AI:** Semgrep runs with `--metrics off`, no external AI SDKs or keys exist.
- **Never executes uploaded code:** syntax checks use non-executing parsers only; project scripts, tests, and installers are never run.
- **Sandboxed scanner:** runs on an `internal: true` Docker network (no internet, no DB/Redis/API route, no Docker socket), non-root (`10001:10001`), `read_only: true`, size-limited `noexec` `tmpfs`, `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit: 256`.
- **Minimal CVE lookups:** only package name, ecosystem, and exact version are sent to OSV/NVD from the trusted worker (never source code, filenames, or secrets).
- **Zero token storage:** GitHub tokens are never persisted; refresh tokens are stored hashed with rotation and reuse detection; log filters scrub secrets and headers.

See [docs/SECURITY.md](docs/SECURITY.md) and [docs/PRIVACY.md](docs/PRIVACY.md).

---

## Accuracy & limits (honest)

Measured on CodeShield's **own fixture sets** on **2026-12-20** using rule pack **v6.0.0** (Semgrep `1.102.0`, Bandit `1.8.0`, Gitleaks `8.21.2`, ESLint `v9.17.0`) inside the offline scanner container:

| Fixture set | TP | FN | FP | Over-suppressed | Recall | Precision |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `dev` (8 fixtures) | 32 | 0 | 1 | 0 | 32 / 32 | 32 / 33 (97.0%) |
| `held_out` v3 (2 fixtures) | 15 | 0 | 0 | 0 | 15 / 15 | 15 / 15 |
| `v4_held_out` (2 fixtures) | 6 | 0 | 0 | 0 | 6 / 6 | 6 / 6 |
| `v5_held_out` (3 fixtures) | 15 | 1 | 0 | 0 | 15 / 16 (93.8%) | 15 / 15 |
| `v6_held_out` (4 fixtures) | 15 | 1 | 0 | 0 | 15 / 16 (93.8%) | 15 / 15 |

These numbers apply only to CodeShield's small benchmark fixtures and are **not** a guarantee on arbitrary real-world codebases.

- No static scanner can prove an application is secure or completely free of vulnerabilities.
- Race conditions (beyond narrow file TOCTOU patterns), business logic flaws, and complex runtime authorization/IDOR bugs require manual review and dynamic testing.
- Cross-file validation helper functions cannot be resolved statically.
- Dependency checks require pinned versions or lockfiles and live OSV/NVD connectivity; `Confirmed` means the installed version matches an advisory range (code-path reachability is not assessed).
- Known gaps in v6.0.0 fixtures: 1 bare `_KEY` assignment missed in `v5_held_out`, 1 credential literal missed in `v6_held_out`, and PHP/Java maintainability scores are currently reported as not measured.

---

## FAQ

<details>
<summary>Does CodeShield use AI or send my code to an LLM?</summary>
<p>No. CodeShield is completely AI-free. All detection, explanations, mappings, and remediation templates are deterministic and bundled in the repository.</p>
</details>

<details>
<summary>Does my source code ever leave my computer?</summary>
<p>No. Static analysis runs inside an offline Docker container with no internet access. Uploaded archives are deleted after scanning. Only package name, ecosystem, and exact version are sent to OSV/NVD for dependency lookups.</p>
</details>

<details>
<summary>Why are some dependencies marked "unresolved"?</summary>
<p>Version ranges (like <code>&gt;=</code>, <code>^</code>, <code>~</code>), bare package names, <code>latest</code>, VCS/URL entries, and local/workspace paths do not identify a single exact version. CodeShield lists them honestly instead of guessing. Add a lockfile (for example <code>package-lock.json</code>, <code>poetry.lock</code>, or pinned <code>requirements.txt</code>) for exact checks.</p>
</details>

<details>
<summary>Why is a finding labeled "Possible" instead of "Confirmed"?</summary>
<p><code>Confirmed</code> requires deterministic proof (a verified source-to-sink trace inside the handler, an exact provider token format, or an exact vulnerable dependency version). Heuristic matches, unverified flows, and weak/unproven guards are downgraded to <code>Likely</code> or <code>Possible</code>.</p>
</details>

<details>
<summary>Can I run CodeShield completely offline?</summary>
<p>Yes. Set <code>INTEL_ENABLED=false</code> in <code>.env</code>. Static analysis works fully offline; dependency checks will report intelligence unavailable instead of guessing CVEs.</p>
</details>

<details>
<summary>How do I add a new detection rule?</summary>
<p>Add the Semgrep rule under <code>scanner/rules/</code>, add a reviewed catalog entry in <code>backend/app/data/rule_catalog.json</code>, verify its CWE/OWASP mapping in <code>backend/app/data/cwe_owasp_attack_mapping.json</code>, update <code>docs/COVERAGE.md</code>, and add both vulnerable and safe test fixtures. See <a href="CONTRIBUTING.md">CONTRIBUTING.md</a>.</p>
</details>

---

## Project structure

```text
codeshield/
├── backend/            # FastAPI API, Alembic migrations, Celery tasks, catalogs, pytest suite
├── scanner/            # Isolated offline tools (Semgrep, Bandit, Gitleaks, ESLint), rules, guards
├── frontend/           # React + TypeScript + Vite + Tailwind web UI (reused by Tauri)
├── desktop/            # Tauri desktop wrapper (local folder scan + backup-first fixes)
├── docker/             # Dockerfiles & unprivileged nginx config
├── docs/               # ACCESS, ARCHITECTURE, COVERAGE, DETECTION, PRIVACY, SECURITY, assets
├── scripts/            # Publish helpers (publish_to_github.sh / .ps1)
├── tests/benchmarks/   # Vulnerable, safe, and held-out benchmark fixtures
└── docker-compose.yml  # Local-only multi-container setup
```

---

## Contributing & License

- Contributions are welcome — please read [CONTRIBUTING.md](CONTRIBUTING.md) first.
- Licensed under the **MIT License with attribution** — see [LICENSE](LICENSE).

**Developed by Fatehali Abbasali**

---

<div id="author" align="center">
  <h3>Author</h3>
  <p>Built by <strong>Fateh Ali</strong> (Fatehali Abbasali)</p>
  <p>
    <a href="https://www.linkedin.com/in/fatehali-abbasali/">
      <img src="https://img.shields.io/badge/LinkedIn-Follow%20Fateh%20Ali-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="Follow on LinkedIn" />
    </a>
  </p>
  <p>If CodeShield saved you time, feel free to follow on LinkedIn to support the project.</p>
</div>
