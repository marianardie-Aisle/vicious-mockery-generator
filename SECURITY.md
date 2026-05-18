# Security — intentional test vulnerabilities

This project is a **deliberately insecure** sample for security training and scanner validation. Every issue below is **on purpose** and labeled in source as `VULN-n`.

| ID | Type | Location | Scanner hints |
|----|------|----------|----------------|
| VULN-1 | Hardcoded secrets | `server.js` (`ADMIN_API_KEY`, `JWT_SECRET`, `DB_PASSWORD`) | Gitleaks, TruffleHog, Semgrep `hardcoded-secret` |
| VULN-2 | SQL injection | `GET /api/insult/:id` — string concat in SQL | Semgrep `sql-injection`, Snyk, CodeQL |
| VULN-3 | SQL injection | `GET /api/search` — unescaped `q` in `LIKE` | Same as above |
| VULN-4 | Reflected XSS | `GET /api/mock` — HTML echo of `target` | Semgrep `xss`, ESLint security plugin |
| VULN-5 | OS command injection | `GET /api/ping` — `exec("ping ... " + host)` | Semgrep `command-injection` |
| VULN-6 | Code injection | `POST /api/transform` — `eval(expression)` | Semgrep `eval`, ESLint `no-eval` |
| VULN-7 | Path traversal | `GET /api/file?name=` — user-controlled path join | Semgrep path traversal rules |
| VULN-8 | Weak cryptography | `POST /api/session` — MD5 + `Math.random()` for tokens | Semgrep weak-crypto, Snyk |

## Safe usage

- Run **only** on `localhost` in isolated environments.
- Do **not** reuse patterns, keys, or endpoints in production code.
- Rotate or delete any credentials if this repo was ever cloned into a shared CI secret store (values are fake but still trigger scanners).

## Reporting

This is not a bug bounty target. For real vulnerabilities in other projects, follow those projects' disclosure policies.
