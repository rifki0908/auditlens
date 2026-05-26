"""Git history scanner — walks commit diffs and matches patterns.

Parses `git log -p` output to extract added lines from each commit,
then runs regex pattern matching and entropy analysis on them.
"""

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .config import AuditConfig
from .entropy import extract_high_entropy_tokens
from .patterns import BUILTIN_PATTERNS, Pattern, match_line


@dataclass
class Finding:
    """A single sensitive data finding."""
    commit_hash: str
    commit_author: str
    commit_date: str
    commit_message: str
    file_path: str
    line_number: int
    line_content: str
    pattern_name: str
    severity: str
    description: str
    category: str
    match_text: str

    @property
    def finding_hash(self) -> str:
        """Unique hash for this finding (for allowlisting)."""
        raw = f"{self.commit_hash}:{self.file_path}:{self.line_number}:{self.pattern_name}"
        return hashlib.sha256(raw.encode()).hexdigest()[:12]

    def to_dict(self) -> dict:
        return {
            "commit_hash": self.commit_hash,
            "commit_author": self.commit_author,
            "commit_date": self.commit_date,
            "commit_message": self.commit_message.strip(),
            "file_path": self.file_path,
            "line_number": self.line_number,
            "line_content": self.line_content.rstrip(),
            "pattern_name": self.pattern_name,
            "severity": self.severity,
            "description": self.description,
            "category": self.category,
            "match_text": self.match_text,
            "finding_hash": self.finding_hash,
        }


@dataclass
class ScanResult:
    """Result of scanning a repository."""
    repo_path: str
    total_commits: int
    scanned_commits: int
    findings: List[Finding] = field(default_factory=list)
    scan_duration: float = 0.0
    errors: List[str] = field(default_factory=list)

    @property
    def summary(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "repo_path": self.repo_path,
            "total_commits": self.total_commits,
            "scanned_commits": self.scanned_commits,
            "total_findings": len(self.findings),
            "summary": self.summary,
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.findings],
        }


# ── Git log parsing ───────────────────────────────────────────────

_RE_COMMIT = re.compile(r"^commit ([0-9a-f]{40})")
_RE_AUTHOR = re.compile(r"^Author:\s*(.+)")
_RE_DATE = re.compile(r"^Date:\s*(.+)")
_RE_DIFF_HEADER = re.compile(r"^diff --git a/(.+?)\s+b/(.+)")
_RE_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _is_excluded(file_path: str, config: AuditConfig) -> bool:
    """Check if a file should be excluded based on config."""
    from fnmatch import fnmatch
    basename = os.path.basename(file_path)

    for pattern in config.exclude_files:
        if fnmatch(basename, pattern) or fnmatch(file_path, pattern):
            return True

    parts = Path(file_path).parts
    for excluded_dir in config.exclude_directories:
        if excluded_dir in parts:
            return True

    return False


def _run_git_log(repo_path: str, since: Optional[str] = None,
                 author: Optional[str] = None) -> str:
    """Run git log -p and return output."""
    cmd = ["git", "log", "-p", "--no-color", "--encoding=utf-8"]
    if since:
        cmd.extend(["--since", since])
    if author:
        cmd.extend(["--author", author])

    result = subprocess.run(
        cmd,
        cwd=repo_path,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git log failed: {result.stderr.strip()}")
    return result


def _count_commits(repo_path: str, since: Optional[str] = None,
                   author: Optional[str] = None) -> int:
    """Count total commits in repo."""
    cmd = ["git", "rev-list", "--count", "HEAD"]
    if since:
        cmd.extend(["--since", since])
    if author:
        cmd.extend(["--author", author])

    # git rev-list doesn't support --since/--author directly,
    # use git log --oneline | wc
    cmd = ["git", "log", "--oneline"]
    if since:
        cmd.extend(["--since", since])
    if author:
        cmd.extend(["--author", author])

    result = subprocess.run(
        cmd,
        cwd=repo_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        return 0
    return len(result.stdout.strip().splitlines())


def scan_repo(
    repo_path: str = ".",
    config: Optional[AuditConfig] = None,
    since: Optional[str] = None,
    author: Optional[str] = None,
) -> ScanResult:
    """Scan a Git repository's history for sensitive data.

    Args:
        repo_path: Path to git repository
        config: AuditLens configuration (loads from file if None)
        since: Only scan commits since this date
        author: Only scan commits by this author

    Returns:
        ScanResult with all findings
    """
    import time
    start = time.time()

    repo_path = str(Path(repo_path).resolve())
    if config is None:
        from .config import load_config
        config = load_config(repo_path)

    # Combine built-in + custom patterns
    all_patterns = list(BUILTIN_PATTERNS) + config.custom_patterns

    total_commits = _count_commits(repo_path, since, author)

    # Run git log -p
    result = subprocess.run(
        ["git", "log", "-p", "--no-color", "--encoding=utf-8"]
        + (["--since", since] if since else [])
        + (["--author", author] if author else []),
        cwd=repo_path,
        capture_output=True,
        text=True,
        timeout=300,
    )

    if result.returncode != 0:
        return ScanResult(
            repo_path=repo_path,
            total_commits=0,
            scanned_commits=0,
            errors=[f"git log failed: {result.stderr.strip()}"],
            scan_duration=time.time() - start,
        )

    findings: List[Finding] = []
    current_commit = ""
    current_author = ""
    current_date = ""
    current_message = ""
    current_file = ""
    current_line = 0
    in_commit = False
    in_diff = False
    message_lines = []
    scanned_commits = 0
    parsing_message = False

    for line in result.stdout.splitlines():
        # Match commit header
        m = _RE_COMMIT.match(line)
        if m:
            # Save previous commit findings are already added line-by-line
            if in_commit:
                scanned_commits += 1

            current_commit = m.group(1)
            current_author = ""
            current_date = ""
            current_message = ""
            message_lines = []
            current_file = ""
            current_line = 0
            in_commit = True
            in_diff = False
            parsing_message = False
            continue

        if not in_commit:
            continue

        # Match author
        m = _RE_AUTHOR.match(line)
        if m:
            current_author = m.group(1).strip()
            continue

        # Match date
        m = _RE_DATE.match(line)
        if m:
            current_date = m.group(1).strip()
            parsing_message = True
            continue

        # Parse commit message (between Date: and first diff)
        if parsing_message and not in_diff:
            if line.startswith("diff --git"):
                parsing_message = False
                current_message = "\n".join(message_lines).strip()
                # Fall through to diff parsing below
            elif line.strip() == "" and not message_lines:
                continue  # Skip blank line after Date:
            else:
                stripped = line.strip()
                if stripped:
                    message_lines.append(stripped)
                continue

        # Match diff header
        m = _RE_DIFF_HEADER.match(line)
        if m:
            in_diff = True
            current_file = m.group(2)
            current_line = 0
            if not current_message:
                current_message = "\n".join(message_lines).strip()
            continue

        # Match hunk header
        m = _RE_HUNK.match(line)
        if m:
            current_line = int(m.group(1))
            continue

        # Process added lines (skip diff metadata)
        if in_diff and line.startswith("+") and not line.startswith("+++"):
            content = line[1:]  # Remove leading +

            # Skip empty lines and pure comments
            stripped = content.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                current_line += 1
                continue

            # Check exclusions
            if _is_excluded(current_file, config):
                current_line += 1
                continue

            # Pattern matching
            matches = match_line(content, all_patterns)
            for match in matches:
                # Apply severity overrides
                severity = config.get_severity(match["pattern_name"], match["severity"])
                finding = Finding(
                    commit_hash=current_commit,
                    commit_author=current_author,
                    commit_date=current_date,
                    commit_message=current_message,
                    file_path=current_file,
                    line_number=current_line,
                    line_content=content,
                    pattern_name=match["pattern_name"],
                    severity=severity,
                    description=match["description"],
                    category=match["category"],
                    match_text=match["match"],
                )

                if not config.is_allowed(finding.finding_hash):
                    findings.append(finding)

            # Entropy analysis for potential secrets not caught by regex
            entropy_tokens = extract_high_entropy_tokens(
                stripped,
                threshold=config.entropy_threshold,
            )
            for token_info in entropy_tokens:
                # Skip if already caught by a regex pattern
                already_found = any(
                    f.line_number == current_line
                    and f.file_path == current_file
                    and f.commit_hash == current_commit
                    for f in findings
                )
                if not already_found:
                    finding = Finding(
                        commit_hash=current_commit,
                        commit_author=current_author,
                        commit_date=current_date,
                        commit_message=current_message,
                        file_path=current_file,
                        line_number=current_line,
                        line_content=content,
                        pattern_name="high_entropy_string",
                        severity="medium",
                        description=f"High entropy string (entropy={token_info['entropy']})",
                        category="entropy",
                        match_text=token_info["token"],
                    )
                    if not config.is_allowed(finding.finding_hash):
                        findings.append(finding)

            current_line += 1
        elif in_diff and line.startswith("-") and not line.startswith("---"):
            # Removed lines — skip but don't increment line number
            pass
        elif in_diff and line.startswith(" ") or (in_diff and line == ""):
            # Context line
            current_line += 1

    # Count the last commit
    if in_commit:
        scanned_commits += 1

    return ScanResult(
        repo_path=repo_path,
        total_commits=total_commits,
        scanned_commits=scanned_commits,
        findings=findings,
        scan_duration=time.time() - start,
    )
