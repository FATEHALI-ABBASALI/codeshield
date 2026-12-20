# Contributing to CodeShield

Thank you for contributing to CodeShield!

## Core Principles

All contributions must respect these non-negotiable project rules:

1. **Zero AI:** Do not add LLM SDKs, AI services, AI API keys, or AI-generated explanations/fixes. Detection, descriptions, mappings, and remediations must remain deterministic and human-reviewed.
2. **Free Forever:** No billing, payment, subscription, pricing, or trial code.
3. **Local-Only & Privacy-First:** Never send user source code to external services. Never log tokens, secrets, Authorization headers, or source code.
4. **Honest Security Claims:** Never invent CVE/CVSS/CWE/OWASP/ATT&CK IDs. Never claim an application is unhackable or fully fixed based only on static analysis.
5. **No Docker Socket / No Executing Uploaded Code:** The scanner must remain isolated with no network and must never install, build, import, or run uploaded user code.

## Local Development Setup

```bash
cp .env.example .env
# Edit .env with your GitHub OAuth credentials and strong local secrets
docker compose up --build
```

## Running Tests

- Backend tests:
  ```bash
  cd backend
  pytest -v
  ```
- Scanner unit tests:
  ```bash
  cd scanner
  pytest -v
  ```
- Frontend tests:
  ```bash
  cd frontend
  npm test
  ```

## Adding Detection Rules or Remediation Templates

- Semgrep rules live in `scanner/rules/codeshield.yml` with pinned rule IDs and verified CWE metadata.
- Human-reviewed descriptions live in `backend/app/data/rule_catalog.json`.
- CWE -> OWASP -> MITRE ATT&CK mappings live in `backend/app/data/cwe_owasp_attack_mapping.json` with source and version recorded.
- Remediation templates live in `backend/app/data/remediation_templates.json`.
- Add unit tests for every new rule, transformation, or mapping entry.

## Pull Request Checklist

- [ ] No secrets, tokens, or `.env` files committed.
- [ ] No AI dependencies or external source-code transmission introduced.
- [ ] Automated tests added and passing locally.
- [ ] Documentation updated if behavior, config, or detection coverage changed.
