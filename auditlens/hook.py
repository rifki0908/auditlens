"""Pre-commit hook generator — installs/uninstalls hooks for secret detection."""

import os
import stat
from pathlib import Path
from typing import Optional


# ── Shell hook script ─────────────────────────────────────────────

HOOK_SCRIPT = r'''#!/usr/bin/env bash
# AuditLens Pre-commit Hook
# Installed by: auditlens hook install
# Detects sensitive data in staged changes before they enter git history.

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m'

echo "🔍 AuditLens: Scanning staged changes for secrets..."

# Patterns to detect (POSIX ERE)
PATTERNS=(
    'AKIA[0-9A-Z]{16}'
    'gh[pousr]_[A-Za-z0-9_]{36,}'
    'github_pat_[A-Za-z0-9_]{22,}'
    'glpat-[A-Za-z0-9_-]{20,}'
    'sk_live_[A-Za-z0-9]{20,}'
    'pk_live_[A-Za-z0-9]{20,}'
    'xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}'
    '[0-9]{8,10}:[A-Za-z0-9_-]{35}'
    '-----BEGIN (RSA|EC|OPENSSH|PGP|) PRIVATE KEY-----'
    '(mysql|postgres(ql)?|mongodb(\+srv)?|redis)://[^\s"'"'"']+'
    'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
    'secret\s*[=:]\s*['"'"'"]?[A-Za-z0-9+/=_!@#$%^&*]{8,}'
    'password\s*[=:]\s*['"'"'"]?[A-Za-z0-9+/=_!@#$%^&*]{8,}'
    'api_key\s*[=:]\s*['"'"'"]?[A-Za-z0-9+/=_!@#$%^&*]{8,}'
    'token\s*[=:]\s*['"'"'"]?[A-Za-z0-9+/=_!@#$%^&*]{8,}'
)

FOUND=0
EXIT_CODE=0

# Get list of staged files
STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null || true)

if [ -z "$STAGED_FILES" ]; then
    exit 0
fi

for file in $STAGED_FILES; do
    # Skip binary files
    if ! git diff --cached --numstat "$file" 2>/dev/null | grep -qv '^-'; then
        continue
    fi

    # Get only added/modified lines
    DIFF=$(git diff --cached -U0 "$file" 2>/dev/null | grep '^+' | grep -v '^+++' || true)

    if [ -z "$DIFF" ]; then
        continue
    fi

    for pattern in "${PATTERNS[@]}"; do
        MATCHES=$(echo "$DIFF" | grep -oE "$pattern" 2>/dev/null || true)
        if [ -n "$MATCHES" ]; then
            echo -e "${RED}✗ SECRET DETECTED in ${file}${NC}"
            echo -e "  Pattern: ${YELLOW}${pattern}${NC}"
            echo -e "  Match:   ${MATCHES:0:60}"
            FOUND=$((FOUND + 1))
            EXIT_CODE=1
        fi
    done
done

if [ $EXIT_CODE -ne 0 ]; then
    echo ""
    echo -e "${RED}✗ AuditLens blocked commit: ${FOUND} potential secret(s) found.${NC}"
    echo -e "${YELLOW}  To bypass (NOT recommended): git commit --no-verify${NC}"
    echo -e "${YELLOW}  To fix: remove secrets and use environment variables.${NC}"
    exit 1
fi

echo -e "${GREEN}✓ AuditLens: No secrets detected in staged changes.${NC}"
exit 0
'''

# ── pre-commit framework config ──────────────────────────────────

PRE_COMMIT_CONFIG = """# AuditLens pre-commit hook configuration
# See: https://pre-commit.com for more information

repos:
  - repo: local
    hooks:
      - id: auditlens-scan
        name: AuditLens Secret Scanner
        entry: auditlens scan --staged
        language: system
        pass_filenames: false
        always_run: true
        stages: [pre-commit]
"""


def _get_hook_path(repo_path: str) -> Path:
    """Get the .git/hooks/pre-commit path."""
    return Path(repo_path) / ".git" / "hooks" / "pre-commit"


def _get_pre_commit_config_path(repo_path: str) -> Path:
    """Get the .pre-commit-config.yaml path."""
    return Path(repo_path) / ".pre-commit-config.yaml"


def install_hook(repo_path: str = ".", use_framework: bool = False) -> dict:
    """Install the pre-commit hook.

    Args:
        repo_path: Path to git repository
        use_framework: If True, also create .pre-commit-config.yaml

    Returns:
        dict with status and paths
    """
    repo = Path(repo_path).resolve()
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        raise ValueError(f"Not a git repository: {repo}")

    result = {"installed": [], "errors": []}

    # Install shell hook
    hook_path = _get_hook_path(str(repo))
    hook_path.parent.mkdir(parents=True, exist_ok=True)

    # Backup existing hook
    if hook_path.is_file():
        backup = hook_path.with_suffix(".bak")
        backup.write_text(hook_path.read_text(encoding="utf-8"), encoding="utf-8")
        result["installed"].append(f"Backup: {backup}")

    hook_path.write_text(HOOK_SCRIPT, encoding="utf-8")
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    result["installed"].append(str(hook_path))

    # Optionally create .pre-commit-config.yaml
    if use_framework:
        config_path = _get_pre_commit_config_path(str(repo))
        config_path.write_text(PRE_COMMIT_CONFIG, encoding="utf-8")
        result["installed"].append(str(config_path))

    return result


def uninstall_hook(repo_path: str = ".") -> dict:
    """Remove the pre-commit hook if it was installed by AuditLens.

    Returns:
        dict with status
    """
    repo = Path(repo_path).resolve()
    hook_path = _get_hook_path(str(repo))
    result = {"removed": [], "errors": []}

    if not hook_path.is_file():
        result["errors"].append("No pre-commit hook found")
        return result

    content = hook_path.read_text(encoding="utf-8")
    if "AuditLens" in content:
        hook_path.unlink()
        result["removed"].append(str(hook_path))

        # Restore backup if exists
        backup = hook_path.with_suffix(".bak")
        if backup.is_file():
            backup.rename(hook_path)
            result["removed"].append(f"Restored backup: {hook_path}")
    else:
        result["errors"].append(
            "Pre-commit hook exists but was not installed by AuditLens. "
            "Not removing."
        )

    return result


def hook_status(repo_path: str = ".") -> dict:
    """Check if the hook is installed."""
    repo = Path(repo_path).resolve()
    hook_path = _get_hook_path(str(repo))

    if not hook_path.is_file():
        return {"installed": False, "by_auditlens": False}

    content = hook_path.read_text(encoding="utf-8")
    return {
        "installed": True,
        "by_auditlens": "AuditLens" in content,
        "path": str(hook_path),
    }
