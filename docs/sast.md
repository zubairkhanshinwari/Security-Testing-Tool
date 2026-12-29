# Repository Security & Code Quality Scanner (SAST)

SecureAssess now includes a second module for repository static analysis. The original URL-based DAST scanner is unchanged.

## UI

- Home header: **SecureAssess** (default) and **SAST Scanner**
- SAST UI: `/sast.html`

## GitHub setup

1. Create a GitHub OAuth App.
2. Set the callback URL to `http://localhost:3847/api/sast/github/callback`.
3. Export:
   - `GITHUB_CLIENT_ID`
   - `GITHUB_CLIENT_SECRET`
   - `GITHUB_WEBHOOK_SECRET`
   - `SECUREASSESS_TOKEN_KEY` (recommended)
4. Add a webhook for push and pull request events pointing at `/api/sast/github/webhook`.

Tokens are encrypted at rest and never returned to the browser. GitHub passwords are never stored.

Public repositories can be added by URL without OAuth. Private repositories require a connected GitHub account.

## Isolation

Repository clones and scanners run in worker processes with a reduced environment, timeouts, and no project build/install scripts. Temporary workspaces are deleted after each scan.

## Optional tools

If installed, SecureAssess will use Semgrep, Gitleaks, Trivy, ESLint, PHPStan, and npm audit. Missing tools are reported as skipped and the scan is marked **partial**.
