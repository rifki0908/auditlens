"""Tests for CI/CD integration (exit codes, JUnit XML, SARIF)."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from auditlens.ci import generate_junit_xml, generate_sarif, get_exit_code, save_junit_xml, save_sarif
from auditlens.scanner import Finding, ScanResult


def _make_result(findings=None):
    """Helper to create a ScanResult."""
    return ScanResult(
        repo_path="/tmp/test",
        total_commits=5,
        scanned_commits=5,
        findings=findings or [],
        scan_duration=1.0,
    )


def _make_finding(severity="critical", pattern="aws_access_key"):
    return Finding(
        commit_hash="a" * 40,
        commit_author="Test",
        commit_date="2024-01-01",
        commit_message="test",
        file_path="config.py",
        line_number=1,
        line_content="secret\n",
        pattern_name=pattern,
        severity=severity,
        description=f"Test {severity}",
        category="cloud",
        match_text="AKIA123",
    )


class TestExitCode:
    """Test CI exit code logic."""

    def test_no_findings_exit_zero(self):
        result = _make_result([])
        assert get_exit_code(result, "high") == 0

    def test_critical_fails_on_high(self):
        result = _make_result([_make_finding("critical")])
        assert get_exit_code(result, "high") == 1

    def test_high_fails_on_high(self):
        result = _make_result([_make_finding("high")])
        assert get_exit_code(result, "high") == 1

    def test_medium_passes_on_high(self):
        result = _make_result([_make_finding("medium")])
        assert get_exit_code(result, "high") == 0

    def test_low_passes_on_high(self):
        result = _make_result([_make_finding("low")])
        assert get_exit_code(result, "high") == 0

    def test_medium_fails_on_medium(self):
        result = _make_result([_make_finding("medium")])
        assert get_exit_code(result, "medium") == 1

    def test_low_fails_on_low(self):
        result = _make_result([_make_finding("low")])
        assert get_exit_code(result, "low") == 1

    def test_critical_fails_on_critical(self):
        result = _make_result([_make_finding("critical")])
        assert get_exit_code(result, "critical") == 1


class TestJUnitXml:
    """Test JUnit XML generation."""

    def test_valid_xml(self, sample_scan_result):
        output = generate_junit_xml(sample_scan_result)
        root = ET.fromstring(output)
        assert root.tag == "testsuites"

    def test_has_testsuite(self, sample_scan_result):
        output = generate_junit_xml(sample_scan_result)
        root = ET.fromstring(output)
        suites = root.findall("testsuite")
        assert len(suites) == 1

    def test_failure_count_matches(self, sample_scan_result):
        output = generate_junit_xml(sample_scan_result)
        root = ET.fromstring(output)
        suite = root.find("testsuite")
        assert int(suite.get("failures")) == 2  # 2 findings

    def test_testcase_count_matches(self, sample_scan_result):
        output = generate_junit_xml(sample_scan_result)
        root = ET.fromstring(output)
        suite = root.find("testsuite")
        # 1 summary + 2 findings = 3 test cases
        assert int(suite.get("tests")) == 3

    def test_each_finding_is_testcase(self, sample_scan_result):
        output = generate_junit_xml(sample_scan_result)
        root = ET.fromstring(output)
        suite = root.find("testsuite")
        failures = suite.findall("testcase/failure")
        assert len(failures) == 2

    def test_failure_has_message(self, sample_scan_result):
        output = generate_junit_xml(sample_scan_result)
        root = ET.fromstring(output)
        suite = root.find("testsuite")
        for tc in suite.findall("testcase"):
            failure = tc.find("failure")
            if failure is not None:
                assert failure.get("message")
                assert failure.text

    def test_save_junit_xml(self, sample_scan_result, tmp_path):
        out = str(tmp_path / "test.xml")
        save_junit_xml(sample_scan_result, out)
        assert Path(out).is_file()
        content = Path(out).read_text(encoding="utf-8")
        assert "testsuites" in content

    def test_no_findings_zero_failures(self):
        result = _make_result([])
        output = generate_junit_xml(result)
        root = ET.fromstring(output)
        suite = root.find("testsuite")
        assert int(suite.get("failures")) == 0


class TestSARIF:
    """Test SARIF generation."""

    def test_valid_json(self, sample_scan_result):
        output = generate_sarif(sample_scan_result)
        data = json.loads(output)
        assert isinstance(data, dict)

    def test_sarif_version(self, sample_scan_result):
        output = generate_sarif(sample_scan_result)
        data = json.loads(output)
        assert data["version"] == "2.1.0"

    def test_has_runs(self, sample_scan_result):
        output = generate_sarif(sample_scan_result)
        data = json.loads(output)
        assert "runs" in data
        assert len(data["runs"]) == 1

    def test_has_tool_info(self, sample_scan_result):
        output = generate_sarif(sample_scan_result)
        data = json.loads(output)
        driver = data["runs"][0]["tool"]["driver"]
        assert driver["name"] == "AuditLens"
        assert driver["version"] == "1.0.0"

    def test_has_results(self, sample_scan_result):
        output = generate_sarif(sample_scan_result)
        data = json.loads(output)
        results = data["runs"][0]["results"]
        assert len(results) == 2

    def test_result_has_rule_id(self, sample_scan_result):
        output = generate_sarif(sample_scan_result)
        data = json.loads(output)
        for r in data["runs"][0]["results"]:
            assert "ruleId" in r
            assert "level" in r
            assert "message" in r
            assert "locations" in r

    def test_result_has_location(self, sample_scan_result):
        output = generate_sarif(sample_scan_result)
        data = json.loads(output)
        for r in data["runs"][0]["results"]:
            loc = r["locations"][0]["physicalLocation"]
            assert "artifactLocation" in loc
            assert "region" in loc

    def test_has_rules(self, sample_scan_result):
        output = generate_sarif(sample_scan_result)
        data = json.loads(output)
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) >= 1
        for rule in rules:
            assert "id" in rule
            assert "shortDescription" in rule

    def test_save_sarif(self, sample_scan_result, tmp_path):
        out = str(tmp_path / "test.sarif")
        save_sarif(sample_scan_result, out)
        assert Path(out).is_file()
        data = json.loads(Path(out).read_text(encoding="utf-8"))
        assert data["version"] == "2.1.0"

    def test_no_findings_empty_results(self):
        result = _make_result([])
        output = generate_sarif(result)
        data = json.loads(output)
        results = data["runs"][0]["results"]
        assert len(results) == 0
