"""Tests for configuration loader."""

import os
from pathlib import Path

import pytest

from auditlens.config import AuditConfig, find_config, init_config, load_config


class TestLoadConfig:
    """Test YAML config loading."""

    def test_default_config_when_no_file(self, tmp_path):
        """Should return default config when no .auditlens.yml exists."""
        config = load_config(str(tmp_path))
        assert config.entropy_threshold == 4.5
        assert config.custom_patterns == []
        assert config.exclude_files == []
        assert config.exclude_directories == []
        assert config.allowlist == []
        assert config.severity_overrides == {}

    def test_load_config_with_file(self, tmp_path):
        """Should load config from .auditlens.yml."""
        config_content = """
entropy_threshold: 3.5
custom_patterns:
  - name: "my_key"
    regex: "MYKEY-[0-9]{10}"
    severity: "critical"
    description: "My custom key"
exclude:
  files:
    - "*.min.js"
    - "lock.json"
  directories:
    - "vendor"
    - "dist"
allowlist:
  - "abc123"
  - "def456"
severity_overrides:
  email_address: "low"
  credit_card: "critical"
"""
        config_path = tmp_path / ".auditlens.yml"
        config_path.write_text(config_content, encoding="utf-8")

        config = load_config(str(tmp_path))

        assert config.entropy_threshold == 3.5
        assert len(config.custom_patterns) == 1
        assert config.custom_patterns[0].name == "my_key"
        assert config.custom_patterns[0].severity == "critical"
        assert config.exclude_files == ["*.min.js", "lock.json"]
        assert config.exclude_directories == ["vendor", "dist"]
        assert config.allowlist == ["abc123", "def456"]
        assert config.severity_overrides["email_address"] == "low"

    def test_empty_config_file(self, tmp_path):
        """Should handle empty config file gracefully."""
        config_path = tmp_path / ".auditlens.yml"
        config_path.write_text("", encoding="utf-8")

        config = load_config(str(tmp_path))
        assert config.entropy_threshold == 4.5

    def test_partial_config(self, tmp_path):
        """Should handle partial config (only some fields)."""
        config_content = """
entropy_threshold: 5.0
"""
        config_path = tmp_path / ".auditlens.yml"
        config_path.write_text(config_content, encoding="utf-8")

        config = load_config(str(tmp_path))
        assert config.entropy_threshold == 5.0
        assert config.custom_patterns == []


class TestFindConfig:
    """Test config file discovery."""

    def test_find_in_current_dir(self, tmp_path):
        config_path = tmp_path / ".auditlens.yml"
        config_path.write_text("entropy_threshold: 4.0", encoding="utf-8")
        found = find_config(str(tmp_path))
        assert found is not None
        assert found.name == ".auditlens.yml"

    def test_find_in_parent_dir(self, tmp_path):
        config_path = tmp_path / ".auditlens.yml"
        config_path.write_text("entropy_threshold: 4.0", encoding="utf-8")
        subdir = tmp_path / "subdir"
        subdir.mkdir()
        found = find_config(str(subdir))
        assert found is not None

    def test_not_found(self, tmp_path):
        found = find_config(str(tmp_path))
        assert found is None


class TestInitConfig:
    """Test config initialization."""

    def test_creates_file(self, tmp_path):
        created = init_config(str(tmp_path))
        assert Path(created).is_file()
        content = Path(created).read_text(encoding="utf-8")
        assert "entropy_threshold" in content
        assert "custom_patterns" in content
        assert "exclude" in content
        assert "allowlist" in content

    def test_returns_path(self, tmp_path):
        result = init_config(str(tmp_path))
        assert result.endswith(".auditlens.yml")


class TestAuditConfig:
    """Test AuditConfig dataclass."""

    def test_is_allowed(self):
        config = AuditConfig(allowlist=["abc123", "def456"])
        assert config.is_allowed("abc123") is True
        assert config.is_allowed("xyz") is False

    def test_get_severity_default(self):
        config = AuditConfig(severity_overrides={"email_address": "low"})
        assert config.get_severity("email_address", "medium") == "low"
        assert config.get_severity("aws_access_key", "critical") == "critical"

    def test_default_values(self):
        config = AuditConfig()
        assert config.entropy_threshold == 4.5
        assert config.custom_patterns == []
        assert config.repo_path == ""
