"""Tests for report generation (JSON + Markdown)."""

import json
from pathlib import Path

from auditlens.reporter import (
    REMEDIATION_MAP,
    generate_json_report,
    generate_markdown_report,
    save_json_report,
    save_markdown_report,
)
from auditlens.scanner import Finding, ScanResult


class TestJsonReport:
    """Test JSON report generation."""

    def test_valid_json(self, sample_scan_result):
        output = generate_json_report(sample_scan_result)
        data = json.loads(output)
        assert isinstance(data, dict)

    def test_has_required_sections(self, sample_scan_result):
        output = generate_json_report(sample_scan_result)
        data = json.loads(output)
        assert "scan_info" in data
        assert "summary" in data
        assert "findings" in data

    def test_scan_info_fields(self, sample_scan_result):
        output = generate_json_report(sample_scan_result)
        data = json.loads(output)
        info = data["scan_info"]
        assert info["tool"] == "auditlens"
        assert info["version"] == "1.0.0"
        assert info["total_commits"] == 5
        assert info["scanned_commits"] == 5
        assert info["total_findings"] == 2

    def test_summary_counts(self, sample_scan_result):
        output = generate_json_report(sample_scan_result)
        data = json.loads(output)
        summary = data["summary"]
        assert summary["critical"] == 2
        assert summary["high"] == 0
        assert summary["medium"] == 0
        assert summary["low"] == 0

    def test_findings_have_remediation(self, sample_scan_result):
        output = generate_json_report(sample_scan_result)
        data = json.loads(output)
        for f in data["findings"]:
            assert "remediation" in f
            assert len(f["remediation"]) > 0

    def test_save_json_report(self, sample_scan_result, tmp_path):
        out_path = str(tmp_path / "report.json")
        result = save_json_report(sample_scan_result, out_path)
        assert Path(out_path).is_file()
        data = json.loads(Path(out_path).read_text(encoding="utf-8"))
        assert data["scan_info"]["total_findings"] == 2

    def test_empty_findings(self):
        result = ScanResult(
            repo_path="/tmp/clean",
            total_commits=3,
            scanned_commits=3,
            findings=[],
            scan_duration=0.1,
        )
        output = generate_json_report(result)
        data = json.loads(output)
        assert data["scan_info"]["total_findings"] == 0
        assert data["summary"]["critical"] == 0


class TestMarkdownReport:
    """Test Markdown report generation."""

    def test_has_title(self, sample_scan_result):
        output = generate_markdown_report(sample_scan_result)
        assert "# AuditLens Security Scan Report" in output

    def test_has_summary_table(self, sample_scan_result):
        output = generate_markdown_report(sample_scan_result)
        assert "| Severity | Count |" in output
        assert "CRITICAL" in output

    def test_has_findings(self, sample_scan_result):
        output = generate_markdown_report(sample_scan_result)
        assert "aws_access_key" in output
        assert "github_token" in output

    def test_has_remediation(self, sample_scan_result):
        output = generate_markdown_report(sample_scan_result)
        assert "Remediation:" in output

    def test_clean_repo_message(self):
        result = ScanResult(
            repo_path="/tmp/clean",
            total_commits=1,
            scanned_commits=1,
            findings=[],
            scan_duration=0.05,
        )
        output = generate_markdown_report(result)
        assert "No sensitive data found" in output

    def test_save_markdown_report(self, sample_scan_result, tmp_path):
        out_path = str(tmp_path / "report.md")
        save_markdown_report(sample_scan_result, out_path)
        assert Path(out_path).is_file()
        content = Path(out_path).read_text(encoding="utf-8")
        assert "# AuditLens" in content


class TestRemediationMap:
    """Test remediation suggestions."""

    def test_all_builtin_patterns_have_remediation(self):
        from auditlens.patterns import BUILTIN_PATTERNS
        for p in BUILTIN_PATTERNS:
            assert p.name in REMEDIATION_MAP, f"Missing remediation for {p.name}"

    def test_unknown_pattern_has_generic_remediation(self):
        from auditlens.reporter import _get_remediation
        result = _get_remediation("nonexistent_pattern")
        assert "Review" in result
