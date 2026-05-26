"""Tests for CLI interface."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from auditlens.cli import cli


@pytest.fixture
def runner():
    return CliRunner()


class TestCliGeneral:
    """Test general CLI behavior."""

    def test_help(self, runner):
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "AuditLens" in result.output

    def test_version(self, runner):
        result = runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert "1.0.0" in result.output

    def test_scan_help(self, runner):
        result = runner.invoke(cli, ["scan", "--help"])
        assert result.exit_code == 0
        assert "--since" in result.output
        assert "--author" in result.output
        assert "--format" in result.output


class TestScanCommand:
    """Test scan command."""

    def test_scan_repo(self, runner, tmp_repo):
        result = runner.invoke(cli, ["scan", tmp_repo])
        assert result.exit_code == 0
        assert "Scanning" in result.output
        assert "Findings" in result.output

    def test_scan_finds_secrets(self, runner, tmp_repo):
        result = runner.invoke(cli, ["scan", tmp_repo])
        assert "Critical" in result.output or "critical" in result.output

    def test_scan_clean_repo(self, runner, tmp_repo_clean):
        result = runner.invoke(cli, ["scan", tmp_repo_clean])
        assert result.exit_code == 0
        assert "No secrets found" in result.output

    def test_scan_json_format(self, runner, tmp_repo):
        result = runner.invoke(cli, ["scan", tmp_repo, "--format", "json"])
        assert result.exit_code == 0
        # Should be valid JSON (the output after the info lines)
        lines = result.output.strip().splitlines()
        # Find the JSON part
        json_start = None
        for i, line in enumerate(lines):
            if line.strip().startswith("{"):
                json_start = i
                break
        if json_start is not None:
            json_text = "\n".join(lines[json_start:])
            data = json.loads(json_text)
            assert "scan_info" in data

    def test_scan_with_author(self, runner, tmp_repo):
        result = runner.invoke(cli, ["scan", tmp_repo, "--author", "Test User"])
        assert result.exit_code == 0


class TestReportCommand:
    """Test report command."""

    def test_json_report(self, runner, tmp_repo, tmp_path):
        out_path = str(tmp_path / "report.json")
        result = runner.invoke(cli, ["report", tmp_repo, "--format", "json", "--output", out_path])
        assert result.exit_code == 0
        assert Path(out_path).is_file()
        data = json.loads(Path(out_path).read_text(encoding="utf-8"))
        assert "scan_info" in data

    def test_md_report(self, runner, tmp_repo, tmp_path):
        out_path = str(tmp_path / "report.md")
        result = runner.invoke(cli, ["report", tmp_repo, "--format", "md", "--output", out_path])
        assert result.exit_code == 0
        assert Path(out_path).is_file()
        content = Path(out_path).read_text(encoding="utf-8")
        assert "# AuditLens" in content


class TestHookCommand:
    """Test hook subcommands."""

    def test_hook_install(self, runner, tmp_repo):
        result = runner.invoke(cli, ["hook", "install", tmp_repo])
        assert result.exit_code == 0
        assert "Installed" in result.output

    def test_hook_uninstall(self, runner, tmp_repo):
        runner.invoke(cli, ["hook", "install", tmp_repo])
        result = runner.invoke(cli, ["hook", "uninstall", tmp_repo])
        assert result.exit_code == 0
        assert "Removed" in result.output

    def test_hook_status_no_hook(self, runner, tmp_repo):
        result = runner.invoke(cli, ["hook", "status", tmp_repo])
        assert result.exit_code == 0
        assert "No pre-commit hook" in result.output

    def test_hook_status_with_hook(self, runner, tmp_repo):
        runner.invoke(cli, ["hook", "install", tmp_repo])
        result = runner.invoke(cli, ["hook", "status", tmp_repo])
        assert result.exit_code == 0
        assert "AuditLens" in result.output


class TestCICommand:
    """Test CI command."""

    def test_ci_clean_repo(self, runner, tmp_repo_clean):
        result = runner.invoke(cli, ["ci", tmp_repo_clean])
        # Should pass (exit 0) for clean repo
        assert result.exit_code == 0
        assert "PASSED" in result.output

    def test_ci_dirty_repo(self, runner, tmp_repo):
        # Should fail (exit 1) when secrets found
        result = runner.invoke(cli, ["ci", tmp_repo])
        assert result.exit_code == 1
        assert "FAILED" in result.output

    def test_ci_generates_junit(self, runner, tmp_repo):
        result = runner.invoke(cli, ["ci", tmp_repo])
        assert "JUnit XML" in result.output

    def test_ci_generates_sarif(self, runner, tmp_repo):
        result = runner.invoke(cli, ["ci", tmp_repo])
        assert "SARIF" in result.output


class TestPurgeCommand:
    """Test purge command."""

    def test_purge_no_secrets(self, runner, tmp_repo_clean):
        result = runner.invoke(cli, ["purge", tmp_repo_clean])
        assert result.exit_code == 0
        assert "nothing to purge" in result.output

    def test_purge_dry_run(self, runner, tmp_repo):
        result = runner.invoke(cli, ["purge", tmp_repo, "--dry-run"])
        assert result.exit_code == 0
        assert "Commands" in result.output or "commands" in result.output

    def test_purge_without_flags(self, runner, tmp_repo):
        result = runner.invoke(cli, ["purge", tmp_repo])
        assert result.exit_code == 0
        assert "--dry-run" in result.output or "--confirm" in result.output


class TestConfigCommand:
    """Test config command."""

    def test_config_init(self, runner, tmp_path):
        result = runner.invoke(cli, ["config", "init", str(tmp_path)])
        assert result.exit_code == 0
        assert "Config created" in result.output
        config_file = tmp_path / ".auditlens.yml"
        assert config_file.is_file()
