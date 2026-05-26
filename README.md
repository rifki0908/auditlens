# AuditLens

[![PyPI version](https://img.shields.io/pypi/v/auditlens.svg)](https://pypi.org/project/auditlens/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-pytest-green.svg)](https://docs.pytest.org/)

**Scan Git repository commit histories for sensitive data leaks — API keys, passwords, PII, tokens, private keys — and generate remediation reports with pre-commit hook setup.**

Fully offline. No external API calls. Minimal dependencies.

---

## Features

- **Deep History Scanner** — Walks ALL commits (not just HEAD) via `git log -p`
- **Pattern Engine** — Regex + entropy-based detection (Shannon entropy > 4.5)
- **Remediation Reports** — JSON + Markdown with severity, file, commit, line, suggested fix
- **Pre-commit Hook** — Block commits containing secrets before they enter history
- **Allowlist System** — `.auditlens.yml` for custom patterns, exclusions, false-positive skips
- **CI/CD Integration** — Exit codes, JUnit XML, SARIF format for GitHub Security tab
- **History Cleaner** — Generate `git-filter-repo` commands (dry-run first, always)

## Installation

```bash
pip install auditlens
```

Or from source:

```bash
git clone https://github.com/rifki0908/auditlens.git
cd auditlens
pip install -e .
```

## Quick Start

```bash
# Scan current repository
auditlens scan

# Scan a specific path
auditlens scan /path/to/repo

# Generate JSON report
auditlens report --format json

# Generate Markdown report
auditlens report --format md

# Install pre-commit hook
auditlens hook install

# CI mode (exits 1 on critical/high findings)
auditlens ci

# Create default config
auditlens config init

# Preview history cleanup (dry-run)
auditlens purge --dry-run
```

## CLI Reference

| Command | Description |
|---------|-------------|
| `auditlens scan [path]` | Scan repo history (default: current dir) |
| `auditlens scan --since 2024-01` | Scan commits since date |
| `auditlens scan --author alice` | Scan specific author's commits |
| `auditlens report --format json` | Output JSON report |
| `auditlens report --format md` | Output Markdown report |
| `auditlens hook install` | Install pre-commit hook |
| `auditlens hook uninstall` | Remove pre-commit hook |
| `auditlens ci` | CI mode (exit 1 on critical/high) |
| `auditlens purge --dry-run` | Show what would be cleaned |
| `auditlens purge --confirm` | Actually clean (git-filter-repo) |
| `auditlens config init` | Create `.auditlens.yml` template |

## CI/CD Integration

### GitHub Actions

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  auditlens:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # Full history needed
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install auditlens
      - run: auditlens ci
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: auditlens.sarif
```

### GitLab CI

```yaml
secret-scan:
  stage: test
  image: python:3.12-slim
  script:
    - pip install auditlens
    - auditlens ci
  artifacts:
    reports:
      junit: auditlens-junit.xml
```

## Configuration

Create `.auditlens.yml` in your repo root:

```yaml
entropy_threshold: 4.5

custom_patterns:
  - name: "internal_api_key"
    regex: "INTAPI-[A-Za-z0-9]{32}"
    severity: "critical"

exclude:
  files:
    - "*.min.js"
    - "package-lock.json"
  directories:
    - "node_modules"
    - "vendor"

allowlist:
  - "abc123def456"

severity_overrides:
  email_address: "low"
```

## Detected Patterns

| Category | Patterns |
|----------|----------|
| **Cloud** | AWS keys (AKIA...), GCP service accounts, Azure keys |
| **VCS** | GitHub tokens (ghp_, gho_, ghs_, ghr_), GitLab tokens |
| **Payment** | Stripe keys (sk_live_, pk_live_, sk_test_) |
| **Chat** | Slack tokens (xoxb-, xoxp-), Telegram bot tokens |
| **Crypto** | RSA/EC/SSH private keys, PGP keys |
| **Database** | MySQL, PostgreSQL, MongoDB, Redis connection strings |
| **Auth** | JWT tokens, Basic Auth headers, Bearer tokens |
| **Env** | `.env` KEY=value patterns, hardcoded passwords |
| **PII** | Email addresses, phone numbers, SSN-like patterns, credit cards |
| **Entropy** | Any string with Shannon entropy > 4.5 threshold |

## Output Formats

### JSON Report
```json
{
  "scan_info": {
    "tool": "auditlens",
    "version": "1.0.0",
    "repo_path": "/path/to/repo",
    "scanned_at": "2024-01-15T10:30:00Z",
    "total_commits": 142,
    "total_findings": 7
  },
  "summary": {
    "critical": 2,
    "high": 3,
    "medium": 1,
    "low": 1
  },
  "findings": [...]
}
```

### Markdown Report
Generates a formatted report with tables, severity badges, and remediation suggestions.

## License

MIT License — see [LICENSE](LICENSE) for details.
