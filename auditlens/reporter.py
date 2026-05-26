"""Report generator — JSON and Markdown output for scan results."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import __version__
from .scanner import Finding, ScanResult


# ── Remediation suggestions ───────────────────────────────────────

REMEDIATION_MAP = {
    "aws_access_key": "Rotate the key immediately in AWS IAM console. Use environment variables or AWS Secrets Manager.",
    "aws_secret_key": "Rotate the key immediately in AWS IAM console. Use environment variables or AWS Secrets Manager.",
    "gcp_service_account": "Rotate the service account key in GCP Console. Use Workload Identity or Secret Manager.",
    "azure_storage_key": "Rotate the key in Azure Portal. Use Azure Key Vault for secrets.",
    "github_token": "Revoke the token at github.com/settings/tokens. Use short-lived tokens or GitHub Apps.",
    "github_fine_grained_token": "Revoke at github.com/settings/tokens. Use fine-grained tokens with minimal scopes.",
    "gitlab_token": "Revoke at gitlab.com/-/user_settings/personal_access_tokens.",
    "stripe_secret_key": "Rotate the key at dashboard.stripe.com/apikeys. Use environment variables.",
    "stripe_publishable_key": "Publishable keys are lower risk but should still use env vars.",
    "stripe_test_key": "Test keys have no real-world impact but rotate for good hygiene.",
    "slack_bot_token": "Rotate at api.slack.com/apps. Use environment variables.",
    "slack_user_token": "Rotate at api.slack.com/apps.",
    "slack_webhook": "Regenerate the webhook URL in Slack app settings.",
    "telegram_bot_token": "Regenerate via @BotFather on Telegram.",
    "rsa_private_key": "Generate a new key pair. Remove private key from repo and add to .gitignore.",
    "ec_private_key": "Generate a new key pair. Remove private key from repo and add to .gitignore.",
    "ssh_private_key": "Generate a new key pair with ssh-keygen. Remove from repo.",
    "pgp_private_key": "Generate a new PGP key pair. Remove from repo and revoke old key.",
    "generic_private_key": "Generate a new key pair. Remove from repo.",
    "database_url": "Use environment variables for database URLs. Rotate credentials.",
    "database_url_variable": "Move to environment variables. Never commit .env files.",
    "jwt_token": "Invalidate the token server-side. Use short-lived tokens.",
    "basic_auth": "Remove credentials from code. Use environment variables or a secret manager.",
    "bearer_token": "Invalidate the token. Use environment variables for API keys.",
    "generic_secret": "Move secrets to environment variables or a secret manager (Vault, AWS SSM, etc.).",
    "env_secret_line": "Add .env to .gitignore. Use .env.example with placeholder values.",
    "email_address": "Remove PII from code. Use placeholder emails in test data.",
    "phone_number": "Remove PII from code. Use placeholder numbers in test data.",
    "ssn": "Remove SSN from code immediately. This is highly sensitive PII.",
    "credit_card": "Remove credit card numbers from code. Never store card numbers in source.",
    "high_entropy_string": "Review this string — it may be a hardcoded secret. Use environment variables.",
}


def _get_remediation(pattern_name: str) -> str:
    return REMEDIATION_MAP.get(pattern_name, "Review and remove if it is a secret.")


# ── JSON Report ───────────────────────────────────────────────────

def generate_json_report(scan_result: ScanResult) -> str:
    """Generate a JSON report from scan results."""
    report = {
        "scan_info": {
            "tool": "auditlens",
            "version": __version__,
            "repo_path": scan_result.repo_path,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "total_commits": scan_result.total_commits,
            "scanned_commits": scan_result.scanned_commits,
            "total_findings": len(scan_result.findings),
            "scan_duration_seconds": round(scan_result.scan_duration, 2),
        },
        "summary": scan_result.summary,
        "findings": [
            {**f.to_dict(), "remediation": _get_remediation(f.pattern_name)}
            for f in scan_result.findings
        ],
    }
    if scan_result.errors:
        report["errors"] = scan_result.errors

    return json.dumps(report, indent=2, ensure_ascii=False)


def save_json_report(scan_result: ScanResult, output_path: str) -> str:
    """Save JSON report to file. Returns path."""
    content = generate_json_report(scan_result)
    Path(output_path).write_text(content, encoding="utf-8")
    return output_path


# ── Markdown Report ───────────────────────────────────────────────

_SEVERITY_BADGE = {
    "critical": "🔴 CRITICAL",
    "high": "🟠 HIGH",
    "medium": "🟡 MEDIUM",
    "low": "🟢 LOW",
}


def generate_markdown_report(scan_result: ScanResult) -> str:
    """Generate a Markdown report from scan results."""
    lines = []
    summary = scan_result.summary
    total = len(scan_result.findings)

    lines.append("# AuditLens Security Scan Report")
    lines.append("")
    lines.append(f"**Repository:** `{scan_result.repo_path}`")
    lines.append(f"**Scanned at:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append(f"**Commits scanned:** {scan_result.scanned_commits}/{scan_result.total_commits}")
    lines.append(f"**Scan duration:** {scan_result.scan_duration:.2f}s")
    lines.append("")

    # Summary
    lines.append("## Summary")
    lines.append("")
    lines.append(f"| Severity | Count |")
    lines.append(f"|----------|-------|")
    for sev in ["critical", "high", "medium", "low"]:
        badge = _SEVERITY_BADGE[sev]
        lines.append(f"| {badge} | {summary[sev]} |")
    lines.append(f"| **Total** | **{total}** |")
    lines.append("")

    if total == 0:
        lines.append("✅ **No sensitive data found in repository history.**")
        lines.append("")
        return "\n".join(lines)

    # Group findings by severity
    lines.append("## Findings")
    lines.append("")

    for sev in ["critical", "high", "medium", "low"]:
        sev_findings = [f for f in scan_result.findings if f.severity == sev]
        if not sev_findings:
            continue

        badge = _SEVERITY_BADGE[sev]
        lines.append(f"### {badge} ({len(sev_findings)})")
        lines.append("")

        for i, f in enumerate(sev_findings, 1):
            lines.append(f"#### {i}. `{f.pattern_name}` — {f.description}")
            lines.append("")
            lines.append(f"- **File:** `{f.file_path}`")
            lines.append(f"- **Commit:** `{f.commit_hash[:8]}`")
            lines.append(f"- **Author:** {f.commit_author}")
            lines.append(f"- **Date:** {f.commit_date}")
            lines.append(f"- **Line:** {f.line_number}")
            lines.append(f"- **Category:** {f.category}")
            lines.append(f"- **Finding hash:** `{f.finding_hash}`")
            lines.append(f"- **Matched text:** `{f.match_text[:60]}`")
            lines.append("")
            lines.append(f"**Remediation:** {_get_remediation(f.pattern_name)}")
            lines.append("")

    # Errors
    if scan_result.errors:
        lines.append("## Errors")
        lines.append("")
        for err in scan_result.errors:
            lines.append(f"- {err}")
        lines.append("")

    return "\n".join(lines)


def save_markdown_report(scan_result: ScanResult, output_path: str) -> str:
    """Save Markdown report to file. Returns path."""
    content = generate_markdown_report(scan_result)
    Path(output_path).write_text(content, encoding="utf-8")
    return output_path
