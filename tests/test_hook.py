"""Tests for pre-commit hook generator."""

import os
import stat
from pathlib import Path

import pytest

from auditlens.hook import (
    HOOK_SCRIPT,
    PRE_COMMIT_CONFIG,
    hook_status,
    install_hook,
    uninstall_hook,
)


class TestInstallHook:
    """Test hook installation."""

    def test_creates_hook_file(self, tmp_repo):
        result = install_hook(tmp_repo)
        hook_path = Path(tmp_repo) / ".git" / "hooks" / "pre-commit"
        assert hook_path.is_file()

    def test_hook_is_executable(self, tmp_repo):
        install_hook(tmp_repo)
        hook_path = Path(tmp_repo) / ".git" / "hooks" / "pre-commit"
        mode = hook_path.stat().st_mode
        assert mode & stat.S_IEXEC

    def test_hook_contains_auditlens(self, tmp_repo):
        install_hook(tmp_repo)
        hook_path = Path(tmp_repo) / ".git" / "hooks" / "pre-commit"
        content = hook_path.read_text(encoding="utf-8")
        assert "AuditLens" in content
        assert "secret" in content.lower()

    def test_hook_has_shebang(self, tmp_repo):
        install_hook(tmp_repo)
        hook_path = Path(tmp_repo) / ".git" / "hooks" / "pre-commit"
        content = hook_path.read_text(encoding="utf-8")
        assert content.startswith("#!/usr/bin/env bash")

    def test_hook_detects_patterns(self, tmp_repo):
        install_hook(tmp_repo)
        hook_path = Path(tmp_repo) / ".git" / "hooks" / "pre-commit"
        content = hook_path.read_text(encoding="utf-8")
        assert "AKIA" in content
        assert "gh[pousr]_" in content
        assert "PRIVATE KEY" in content
        assert "postgres" in content or "mysql" in content

    def test_backup_existing_hook(self, tmp_repo):
        """Should backup existing hook before overwriting."""
        hook_dir = Path(tmp_repo) / ".git" / "hooks"
        hook_dir.mkdir(parents=True, exist_ok=True)
        hook_path = hook_dir / "pre-commit"
        hook_path.write_text("#!/bin/bash\necho old hook\n", encoding="utf-8")

        install_hook(tmp_repo)
        backup = hook_path.with_suffix(".bak")
        assert backup.is_file()
        assert "old hook" in backup.read_text(encoding="utf-8")

    def test_framework_config_created(self, tmp_repo):
        """Should create .pre-commit-config.yaml when use_framework=True."""
        result = install_hook(tmp_repo, use_framework=True)
        config_path = Path(tmp_repo) / ".pre-commit-config.yaml"
        assert config_path.is_file()
        content = config_path.read_text(encoding="utf-8")
        assert "auditlens-scan" in content

    def test_returns_installed_paths(self, tmp_repo):
        result = install_hook(tmp_repo)
        assert "installed" in result
        assert len(result["installed"]) >= 1

    def test_error_on_non_repo(self, tmp_path):
        with pytest.raises(ValueError, match="Not a git repository"):
            install_hook(str(tmp_path))


class TestUninstallHook:
    """Test hook removal."""

    def test_removes_auditlens_hook(self, tmp_repo):
        install_hook(tmp_repo)
        result = uninstall_hook(tmp_repo)
        hook_path = Path(tmp_repo) / ".git" / "hooks" / "pre-commit"
        assert not hook_path.is_file()
        assert len(result["removed"]) >= 1

    def test_does_not_remove_unknown_hook(self, tmp_repo):
        hook_dir = Path(tmp_repo) / ".git" / "hooks"
        hook_dir.mkdir(parents=True, exist_ok=True)
        hook_path = hook_dir / "pre-commit"
        hook_path.write_text("#!/bin/bash\necho not auditlens\n", encoding="utf-8")

        result = uninstall_hook(tmp_repo)
        assert hook_path.is_file()
        assert len(result["errors"]) == 1
        assert "not installed by AuditLens" in result["errors"][0]

    def test_error_when_no_hook(self, tmp_repo):
        result = uninstall_hook(tmp_repo)
        assert len(result["errors"]) == 1


class TestHookStatus:
    """Test hook status check."""

    def test_no_hook(self, tmp_repo):
        status = hook_status(tmp_repo)
        assert status["installed"] is False

    def test_auditlens_hook(self, tmp_repo):
        install_hook(tmp_repo)
        status = hook_status(tmp_repo)
        assert status["installed"] is True
        assert status["by_auditlens"] is True

    def test_unknown_hook(self, tmp_repo):
        hook_dir = Path(tmp_repo) / ".git" / "hooks"
        hook_dir.mkdir(parents=True, exist_ok=True)
        (hook_dir / "pre-commit").write_text("#!/bin/bash\necho hello\n", encoding="utf-8")
        status = hook_status(tmp_repo)
        assert status["installed"] is True
        assert status["by_auditlens"] is False
