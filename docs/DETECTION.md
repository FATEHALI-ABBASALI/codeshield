# Detection Methodology, Confidence Criteria & Scoring (v4.0.0)

All analysis in CodeShield is **100% deterministic, offline, and AI-free**.

## Tools & Rule Packs (Rule Pack v4.0.0)

- **Semgrep (`--dataflow-traces`, offline)** — `scanner/rules/codeshield-taint.yml` (custom taint-mode rules with sanitizers for Python, JS/TS, Java, PHP, Go), `scanner/rules/codeshield.yml` (context-aware AST & config rules), and `scanner/rules/codeshield-v4.yml` (JS/TS/multi-language secrets, `node-serialize`/deserialization, open redirect, security-context insecure randomness `CWE-330`, tainted `eval`/`new Function`/`vm.runIn*`).
  - **SSTI (`CWE-1336`, RCE)** and **Reflected XSS (`CWE-79`, client-side)** are emitted as **separate findings**, linked as related when triggered on the same line.
- **Guard-Aware Taint Filtering (`scanner/guards.py`)**:
  - **Strong dominating guard** (scheme + host allowlist / IP check for SSRF; relative-path rejecting `//` and `\` for open redirect; canonicalization + base-dir containment or `secure_filename`/`basename` for path traversal; `ipaddress`/`int`/`UUID`/`fullmatch`/allowlist for command injection; including 1-level same-file helper functions) suppresses the finding and lists it under **"Checked, validation found"**.
  - **Weak or unproven guard** (substring check like `"example.com" in url`, `startswith("http")`, blocklist-only) caps the finding at **Medium / Possible** with: `"A validation exists but CodeShield could not prove it sufficient. Verify manually."`
- **Echo/Consequence Merging**: XSS findings whose input is the return value of another finding's sink (e.g., `eval(...)` or outbound HTTP echoed back) are merged into the parent finding as a related consequence to avoid double-counting. Non-HTML responses (`application/json`, `text/plain`, `jsonify`, `res.json`) are excluded from XSS.
- **Per-Package Dependency Reporting**: One finding per vulnerable package (not per manifest), listing every returned advisory ID, highest applicable severity across all advisories, combined fix version, exact manifest line number, direct vs transitive flag, and explicit unresolved list (`pinned + unresolved = total`). Confirmed means version matches advisory range; code-path reachability is not assessed.
- See [COVERAGE.md](file:///d:/F/CODESHIELD/docs/COVERAGE.md) for the generated vulnerability class × language matrix.
- **Bandit** — Python security AST analyzer (import-only `B401-B415` checks suppressed; `B603` suppressed when `shell=False` uses an argument list; `B201` mapped to `CWE-489`; `B104` mapped to `CWE-1327`; `B113` attached as a Low note on same-line SSRF).
- **Gitleaks** — pinned secret pattern matching only (values masked to first 4 chars; never tested externally; placeholder/low-entropy literals lowered to Possible).
- **ESLint + `eslint-plugin-security`** — offline JS rules mapped to CWEs for clean cross-tool deduplication.
- **Recursive Dependency Manifest Parsers** (`scanner/parsers.py`) — `requirements*.txt`, `Pipfile.lock`, `poetry.lock`, `pyproject.toml`, `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `pom.xml`, `build.gradle`, `go.mod`/`go.sum`, `composer.json`/`composer.lock`, `Gemfile.lock`. Unpinned ranges (`>=`, `^`, `~`) are **never guessed**.

## Catalog-Owned Mapping & Provenance

Mappings live in `backend/app/data/cwe_owasp_attack_mapping.json` (v3.0.0) and are validated against bundled official registries (`official_cwe_registry.json`, `official_owasp_2021.json`, `mitre_attack_registry.json`):

- **`official_list`** — CWE is explicitly listed inside the official OWASP Top 10:2021 category list.
- **`reviewer_judgment`** — Assigned by CodeShield reviewers with a written rationale (e.g., `CWE-1336` SSTI under A03 Injection, `CWE-1327` unrestricted IP bind under A05 Security Misconfiguration).
- Raw tool CWE tags are **never copied blindly** (e.g., `CWE-605` and `CWE-94` are never attached to Flask `debug=True`).

## Independent Scoring Formulas

### Security Risk Score (`0` = minimal risk, `100` = critical; **lower is better**)
Uses **security findings only** (zero quality inputs):
```text
S = sum(w_severity * c_confidence)
w = {critical: 10.0, high: 5.0, medium: 2.0, low: 0.5, info: 0.0}
c = {confirmed: 1.0, likely: 0.7, possible: 0.4}
Risk = 100 * (1 - exp(-S / 20))
```
- Levels: `0–9 Minimal` (`A`), `10–29 Low` (`B`), `30–59 Moderate` (`C`), `60–79 High` (`D`), `80–100 Critical` (`F`).
- Hard invariants: adding a finding never lowers risk; `>= 1` Confirmed/Likely Critical guarantees at least `High` (`D`).

### Code Quality Score (`0` = poor, `100` = cleanest; **higher is better**)
Uses **non-security maintainability metrics only** (zero finding inputs):
```text
Quality = max(0, 100 - complexity - length - duplication - unused_imports - unclosed_resources - missing_io_handling)
```
- `complexity`: `min(25, max(0, (avg_cc - 2) * 3) + high_cc_fns * 4)`
- `length`: `min(15, long_fns_over_50 * 3)`
- `duplication`: `min(20, dup_ratio * 100 * 0.8)`
- `unused_imports`: `min(15, unused_imports * 3)`
- `unclosed_resources`: `min(15, unclosed_open_or_connect * 5)`
- `missing_io_handling`: `min(10, unguarded_open * 3)`

## Honest Limitations

- Race conditions (beyond narrow TOCTOU patterns) and business logic flaws require manual review.
- Static analysis cannot guarantee code is completely free of vulnerabilities.
- Benchmark numbers are measured on CodeShield's own development and held-out fixtures and are not a guarantee on arbitrary codebases.
