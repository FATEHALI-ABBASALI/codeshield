# CodeShield Deterministic Coverage Matrix

Generated from `backend/app/services/coverage.py` (rule pack **v6.0.0**).
CodeShield is 100% AI-free and deterministic. This matrix states honestly what is supported, partial, or not checked.

- **supported**: Dedicated deterministic rule(s) + both vulnerable and safe fixtures verified.
- **partial**: Basic sink/heuristic coverage only; manual review recommended.
- **not_supported**: Not checked by current deterministic rules (reported under "Not checked for <language>").

| Vulnerability Class | Python | JavaScript/TS | PHP | Java | Go |
| --- | --- | --- | --- | --- | --- |
| SQL Injection (CWE-89) | Supported | Supported | Supported | Supported | Supported |
| Server-Side Template Injection (CWE-1336) | Supported | Partial | Not supported | Not supported | Not supported |
| Cross-Site Scripting / XSS (CWE-79) | Supported | Supported | Supported | Partial | Partial |
| OS Command Injection (CWE-78) | Supported | Supported | Supported | Supported | Supported |
| Path Traversal (CWE-22) | Supported | Supported | Supported | Partial | Partial |
| PHP File Inclusion / LFI-RFI (CWE-98) | Not supported | Not supported | Supported | Not supported | Not supported |
| Server-Side Request Forgery (CWE-918) | Supported | Supported | Supported | Partial | Supported |
| Unsafe Deserialization (CWE-502) | Supported | Supported | Supported | Supported | Not supported |
| Dynamic Code Execution (CWE-94) | Supported | Supported | Supported | Not supported | Not supported |
| Open Redirect (CWE-601) | Supported | Supported | Supported | Partial | Supported |
| Hardcoded Secrets (CWE-798) | Supported | Supported | Supported | Supported | Supported |
| Weak Hashing / Crypto (CWE-327/328/916) | Supported | Supported | Supported | Partial | Supported |
| Insecure Randomness (CWE-330) | Supported | Supported | Supported | Not supported | Not supported |
| Debug Mode / 0.0.0.0 Bind (CWE-489/1327) | Supported | Partial | Not supported | Not supported | Not supported |
| TLS Verification Disabled (CWE-295) | Supported | Supported | Not supported | Not supported | Supported |
| XML External Entity (CWE-611) | Supported | Not supported | Not supported | Partial | Not supported |
| Race Conditions & Business Logic | Not supported | Not supported | Not supported | Not supported | Not supported |

## Honest Limitations

- Validation guards inside **cross-file helper functions** cannot be resolved statically.
- **Race conditions and business logic flaws** cannot be reliably proven by deterministic static rules (narrow file TOCTOU only).
- Dependency **Confirmed** means the installed version matches an advisory range; runtime reachability of the vulnerable code path is not assessed.
- **LinkedIn follow step** in the unlock gate is entirely self-confirmed (honor system).
