"""YAML configuration loader for AuditLens.

Loads .auditlens.yml from repo root with custom patterns, exclusions,
allowlist entries, and severity overrides.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .patterns import Pattern


CONFIG_FILENAME = ".auditlens.yml"

DEFAULT_CONFIG = {
    "entropy_threshold": 4.5,
    "custom_patterns": [],
    "exclude": {
        "files": [],
        "directories": [],
    },
    "allowlist": [],
    "severity_overrides": {},
}


@dataclass
class AuditConfig:
    """Parsed AuditLens configuration."""
    entropy_threshold: float = 4.5
    custom_patterns: List[Pattern] = field(default_factory=list)
    exclude_files: List[str] = field(default_factory=list)
    exclude_directories: List[str] = field(default_factory=list)
    allowlist: List[str] = field(default_factory=list)
    severity_overrides: Dict[str, str] = field(default_factory=dict)
    repo_path: str = ""

    def is_allowed(self, finding_hash: str) -> bool:
        """Check if a finding hash is in the allowlist."""
        return finding_hash in self.allowlist

    def get_severity(self, pattern_name: str, default: str) -> str:
        """Get severity for a pattern, considering overrides."""
        return self.severity_overrides.get(pattern_name, default)


def find_config(repo_path: str = ".") -> Optional[Path]:
    """Find .auditlens.yml in repo root or current directory."""
    path = Path(repo_path).resolve()

    # Check the given path first
    config_path = path / CONFIG_FILENAME
    if config_path.is_file():
        return config_path

    # Walk up to find it
    for parent in path.parents:
        config_path = parent / CONFIG_FILENAME
        if config_path.is_file():
            return config_path

    return None


def load_config(repo_path: str = ".") -> AuditConfig:
    """Load configuration from .auditlens.yml.

    Returns default config if file not found.
    """
    config_path = find_config(repo_path)
    config = AuditConfig(repo_path=str(Path(repo_path).resolve()))

    if config_path is None:
        return config

    with open(config_path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    # Merge with defaults
    data = {**DEFAULT_CONFIG, **raw}

    config.entropy_threshold = float(data.get("entropy_threshold", 4.5))

    # Parse custom patterns
    for cp in data.get("custom_patterns", []):
        if isinstance(cp, dict) and "name" in cp and "regex" in cp:
            config.custom_patterns.append(Pattern(
                name=cp["name"],
                regex=cp["regex"],
                severity=cp.get("severity", "medium"),
                description=cp.get("description", f"Custom pattern: {cp['name']}"),
                category="custom",
            ))

    # Parse exclusions
    exclude = data.get("exclude", {})
    if isinstance(exclude, dict):
        config.exclude_files = exclude.get("files", [])
        config.exclude_directories = exclude.get("directories", [])

    # Parse allowlist
    config.allowlist = [str(h) for h in data.get("allowlist", [])]

    # Parse severity overrides
    overrides = data.get("severity_overrides", {})
    if isinstance(overrides, dict):
        config.severity_overrides = dict(overrides)

    return config


def init_config(path: str = ".") -> str:
    """Create a default .auditlens.yml file. Returns the path created."""
    target = Path(path) / CONFIG_FILENAME
    content = """# AuditLens Configuration
# See: https://github.com/rifki0908/auditlens#configuration

# Minimum entropy threshold for flagging high-entropy strings (default: 4.5)
entropy_threshold: 4.5

# Custom regex patterns
custom_patterns:
  - name: "internal_api_key"
    regex: "INTAPI-[A-Za-z0-9]{32}"
    severity: "critical"
    description: "Internal API key"

# Files and directories to exclude
exclude:
  files:
    - "*.min.js"
    - "package-lock.json"
    - "yarn.lock"
  directories:
    - "node_modules"
    - "vendor"
    - "dist"
    - "build"

# Known false positives (finding hashes to skip)
allowlist: []

# Override severity for specific built-in patterns
severity_overrides:
  email_address: "low"
  phone_number: "low"
"""
    target.write_text(content, encoding="utf-8")
    return str(target)
