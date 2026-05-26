"""CI/CD integration — JUnit XML, SARIF output, and exit codes."""

import json
import os
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from xml.dom import minidom

from . import __version__
from .reporter import _get_remediation
from .scanner import ScanResult


# ── Exit code logic ───────────────────────────────────────────────

def get_exit_code(scan_result: ScanResult, fail_on: str = "high") -> int:
    """Determine CI exit code based on findings.

    Args:
        scan_result: The scan results
        fail_on: Fail on this severity or higher ("critical", "high", "medium", "low")

    Returns:
        0 if no findings at or above threshold, 1 otherwise
    """
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    threshold = severity_order.get(fail_on, 3)

    for f in scan_result.findings:
        if severity_order.get(f.severity, 0) >= threshold:
            return 1
    return 0


# ── JUnit XML ────────────────────────────────────────────────────

def generate_junit_xml(scan_result: ScanResult) -> str:
    """Generate JUnit XML report for CI dashboards.

    Each finding becomes a failed test case. A passing suite means
    no findings were detected.
    """
    testsuites = ET.Element("testsuites")
    testsuite = ET.SubElement(
        testsuites,
        "testsuite",
        name="AuditLens Security Scan",
        tests=str(len(scan_result.findings) + 1),
        failures=str(len(scan_result.findings)),
        errors="0",
        skipped="0",
        time=str(round(scan_result.scan_duration, 2)),
        timestamp=datetime.now(timezone.utc).isoformat(),
    )

    # Summary test case (always passes)
    tc_summary = ET.SubElement(
        testsuite,
        "testcase",
        name="scan_summary",
        classname="auditlens.summary",
        time=str(round(scan_result.scan_duration, 2)),
    )
    ET.SubElement(
        tc_summary,
        "system-out"
    ).text = (
        f"Scanned {scan_result.scanned_commits}/{scan_result.total_commits} commits. "
        f"Found {len(scan_result.findings)} issues. "
        f"Summary: {scan_result.summary}"
    )

    # One test case per finding (marked as failure)
    for i, finding in enumerate(scan_result.findings):
        tc = ET.SubElement(
            testsuite,
            "testcase",
            name=f"{finding.pattern_name}_{finding.commit_hash[:8]}_{finding.file_path}:{finding.line_number}",
            classname=f"auditlens.{finding.category}",
            time="0",
        )
        failure = ET.SubElement(
            tc,
            "failure",
            message=f"[{finding.severity.upper()}] {finding.description}",
            type=finding.severity,
        )
        failure.text = (
            f"File: {finding.file_path}\n"
            f"Commit: {finding.commit_hash}\n"
            f"Line: {finding.line_number}\n"
            f"Match: {finding.match_text}\n"
            f"Remediation: {_get_remediation(finding.pattern_name)}"
        )

    # Pretty print
    rough = ET.tostring(testsuites, encoding="unicode", xml_declaration=True)
    return minidom.parseString(rough).toprettyxml(indent="  ")


def save_junit_xml(scan_result: ScanResult, output_path: str = "auditlens-junit.xml") -> str:
    """Save JUnit XML report to file."""
    content = generate_junit_xml(scan_result)
    Path(output_path).write_text(content, encoding="utf-8")
    return output_path


# ── SARIF (Static Analysis Results Interchange Format) ───────────

def generate_sarif(scan_result: ScanResult) -> str:
    """Generate SARIF 2.1.0 output for GitHub Security tab.

    SARIF spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/
    """
    rules = {}
    results = []

    for finding in scan_result.findings:
        # Build rule entry if not seen
        if finding.pattern_name not in rules:
            level_map = {
                "critical": "error",
                "high": "error",
                "medium": "warning",
                "low": "note",
            }
            rules[finding.pattern_name] = {
                "id": finding.pattern_name,
                "shortDescription": {"text": finding.description},
                "fullDescription": {"text": finding.description},
                "defaultConfiguration": {
                    "level": level_map.get(finding.severity, "warning"),
                },
                "help": {
                    "text": _get_remediation(finding.pattern_name),
                    "markdown": f"**{finding.description}**\n\n{_get_remediation(finding.pattern_name)}",
                },
                "properties": {
                    "category": finding.category,
                    "severity": finding.severity,
                    "tags": [finding.category, finding.severity],
                },
            }

        # Build result entry
        result = {
            "ruleId": finding.pattern_name,
            "level": rules[finding.pattern_name]["defaultConfiguration"]["level"],
            "message": {
                "text": f"[{finding.severity.upper()}] {finding.description}: {finding.match_text[:80]}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": finding.file_path,
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {
                        "startLine": max(finding.line_number, 1),
                    },
                },
            }],
            "fingerprints": {
                "auditlens/findingHash": finding.finding_hash,
            },
            "properties": {
                "commit": finding.commit_hash,
                "author": finding.commit_author,
                "remediation": _get_remediation(finding.pattern_name),
            },
        }
        results.append(result)

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AuditLens",
                    "version": __version__,
                    "informationUri": "https://github.com/rifki0908/auditlens",
                    "rules": list(rules.values()),
                },
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "toolExecutionNotifications": [],
            }],
        }],
    }

    return json.dumps(sarif, indent=2, ensure_ascii=False)


def save_sarif(scan_result: ScanResult, output_path: str = "auditlens.sarif") -> str:
    """Save SARIF report to file."""
    content = generate_sarif(scan_result)
    Path(output_path).write_text(content, encoding="utf-8")
    return output_path
