# Repository Security & Code Quality Scanner (SAST)

SecureAssess now includes a second module for repository static analysis. The original URL-based DAST scanner is unchanged.

## UI

- Home header: **SecureAssess** (default) and **SAST Scanner**
- SAST UI: `/sast.html`

## GitHub setup

1. Create a GitHub OAuth App.
2. Set the callback URL to `http://localhost:3847/api/sast/github/callback`.
3. Save the Client ID and Client Secret on `/sast.html#/connect`, or put them in `.env`:
   - `GITHUB_CLIENT_ID`
   - `GITHUB_CLIENT_SECRET`
   - `GITHUB_WEBHOOK_SECRET`
   - `SECUREASSESS_TOKEN_KEY` (recommended)
4. Add a webhook for push and pull request events pointing at `/api/sast/github/webhook`.

Tokens are encrypted at rest and never returned to the browser. GitHub passwords are never stored.

Public repositories can be added by URL without OAuth. Private repositories require a connected GitHub account.

## Isolation

Repository clones and scanners run in worker processes with a reduced environment, timeouts, and no project build/install scripts. Temporary workspaces are deleted after each scan.

## Standards

The builtin scanner maps findings to current international and industry standards, including:

- OWASP Top 10 2025 and 2021
- OWASP API Security Top 10 2023
- OWASP ASVS 5.0
- OWASP Top 10 for LLM Applications 2026
- CWE and CWE Top 25 2026
- NIST SSDF SP 800-218, NIST SP 800-53 Rev. 5, and NIST CSF 2.0
- ISO/IEC 27001:2022, ISO/IEC 27002:2022, ISO/IEC 27034, ISO/IEC 25010:2023, and ISO/IEC 5055:2021
- PCI DSS 4.0.1, CIS Controls v8.1, SEI CERT secure coding, and CISQ quality measures

Coverage includes vulnerability detection, secrets, dependency risk, reliability, maintainability, and code optimization. A standard with no mapped findings is not a certification.

Open **Standards Coverage** in the SAST UI, or `GET /api/sast/standards`.

## Optional tools

If installed, SecureAssess will use Semgrep, Gitleaks, Trivy, ESLint, PHPStan, and npm audit. Missing tools are reported as skipped and the scan is marked **partial**.
