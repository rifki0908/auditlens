"""AuditLens CLI — Entry point using Click."""

import sys
from pathlib import Path

import click

from . import __version__
from .ci import generate_junit_xml, generate_sarif, get_exit_code, save_junit_xml, save_sarif
from .config import init_config, load_config
from .hook import install_hook, uninstall_hook, hook_status
from .reporter import generate_json_report, generate_markdown_report, save_json_report, save_markdown_report
from .scanner import scan_repo


@click.group()
@click.version_option(__version__, prog_name="auditlens")
def cli():
    """AuditLens — Scan Git repo commit histories for sensitive data leaks.

    Detects API keys, passwords, PII, tokens, and private keys in your
    Git history. Generates remediation reports and sets up pre-commit hooks.
    """
    pass


# ── scan ──────────────────────────────────────────────────────────

@cli.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--since", default=None, help="Scan commits since date (e.g., 2024-01)")
@click.option("--author", default=None, help="Filter by commit author")
@click.option("--format", "fmt", type=click.Choice(["text", "json", "md"]), default="text",
              help="Output format")
@click.option("--output", "-o", default=None, help="Output file path")
def scan(path, since, author, fmt, output):
    """Scan repository history for sensitive data."""
    config = load_config(path)
    click.echo(f"🔍 Scanning {Path(path).resolve()} ...")

    result = scan_repo(path, config=config, since=since, author=author)

    click.echo(f"   Commits: {result.scanned_commits}/{result.total_commits}")
    click.echo(f"   Findings: {len(result.findings)}")
    click.echo(f"   Duration: {result.scan_duration:.2f}s")
    click.echo()

    summary = result.summary
    if any(v > 0 for v in summary.values()):
        click.echo("   Summary:")
        if summary["critical"]:
            click.echo(f"   🔴 Critical: {summary['critical']}")
        if summary["high"]:
            click.echo(f"   🟠 High:     {summary['high']}")
        if summary["medium"]:
            click.echo(f"   🟡 Medium:   {summary['medium']}")
        if summary["low"]:
            click.echo(f"   🟢 Low:      {summary['low']}")
    else:
        click.echo("   ✅ No secrets found!")

    if fmt == "json":
        content = generate_json_report(result)
        if output:
            save_json_report(result, output)
            click.echo(f"\n   Report saved to: {output}")
        else:
            click.echo(content)
    elif fmt == "md":
        content = generate_markdown_report(result)
        if output:
            save_markdown_report(result, output)
            click.echo(f"\n   Report saved to: {output}")
        else:
            click.echo(content)


# ── report ────────────────────────────────────────────────────────

@cli.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--format", "fmt", type=click.Choice(["json", "md"]), required=True,
              help="Report format")
@click.option("--output", "-o", default=None, help="Output file path")
@click.option("--since", default=None, help="Scan commits since date")
@click.option("--author", default=None, help="Filter by commit author")
def report(path, fmt, output, since, author):
    """Generate a remediation report."""
    config = load_config(path)
    result = scan_repo(path, config=config, since=since, author=author)

    if fmt == "json":
        default_out = output or "auditlens-report.json"
        save_json_report(result, default_out)
        click.echo(f"✅ JSON report saved to: {default_out}")

    elif fmt == "md":
        default_out = output or "auditlens-report.md"
        save_markdown_report(result, default_out)
        click.echo(f"✅ Markdown report saved to: {default_out}")


# ── hook ──────────────────────────────────────────────────────────

@cli.group()
def hook():
    """Manage pre-commit hook for secret detection."""
    pass


@hook.command("install")
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--framework", is_flag=True, default=False,
              help="Also create .pre-commit-config.yaml for pre-commit framework")
def hook_install(path, framework):
    """Install the pre-commit hook."""
    try:
        result = install_hook(path, use_framework=framework)
        for p in result["installed"]:
            click.echo(f"✅ Installed: {p}")
    except ValueError as e:
        click.echo(f"❌ Error: {e}", err=True)
        sys.exit(1)


@hook.command("uninstall")
@click.argument("path", default=".", type=click.Path(exists=True))
def hook_uninstall(path):
    """Remove the pre-commit hook."""
    result = uninstall_hook(path)
    for p in result["removed"]:
        click.echo(f"✅ Removed: {p}")
    for e in result["errors"]:
        click.echo(f"⚠️  {e}")


@hook.command("status")
@click.argument("path", default=".", type=click.Path(exists=True))
def hook_status_cmd(path):
    """Check pre-commit hook status."""
    status = hook_status(path)
    if status["installed"]:
        source = "AuditLens" if status["by_auditlens"] else "unknown source"
        click.echo(f"✅ Hook installed ({source}): {status['path']}")
    else:
        click.echo("❌ No pre-commit hook installed")


# ── ci ────────────────────────────────────────────────────────────

@cli.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]),
              default="high", help="Fail on this severity or higher")
@click.option("--junit", "junit_path", default=None,
              help="Save JUnit XML report (default: auditlens-junit.xml)")
@click.option("--sarif", "sarif_path", default=None,
              help="Save SARIF report (default: auditlens.sarif)")
@click.option("--since", default=None, help="Scan commits since date")
@click.option("--author", default=None, help="Filter by commit author")
def ci(path, fail_on, junit_path, sarif_path, since, author):
    """CI mode — scan and fail on critical/high findings.

    Exit code 0 = clean, 1 = findings at or above threshold.
    Outputs JUnit XML and SARIF for CI dashboards.
    """
    config = load_config(path)
    result = scan_repo(path, config=config, since=since, author=author)

    summary = result.summary
    total = len(result.findings)

    click.echo(f"🔍 AuditLens CI Scan")
    click.echo(f"   Commits: {result.scanned_commits}/{result.total_commits}")
    click.echo(f"   Findings: {total}")
    click.echo(f"   Critical: {summary['critical']} | High: {summary['high']} | "
               f"Medium: {summary['medium']} | Low: {summary['low']}")

    # Save reports
    jp = junit_path if junit_path else "auditlens-junit.xml"
    save_junit_xml(result, jp)
    click.echo(f"   JUnit XML: {jp}")

    sp = sarif_path if sarif_path else "auditlens.sarif"
    save_sarif(result, sp)
    click.echo(f"   SARIF: {sp}")

    exit_code = get_exit_code(result, fail_on)
    if exit_code == 0:
        click.echo(f"\n✅ PASSED — No findings at {fail_on} level or above")
    else:
        click.echo(f"\n❌ FAILED — Found {total} issue(s) at {fail_on} level or above")

    sys.exit(exit_code)


# ── purge ─────────────────────────────────────────────────────────

@cli.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--dry-run", is_flag=True, default=False,
              help="Show what would be cleaned without executing")
@click.option("--confirm", is_flag=True, default=False,
              help="Actually execute the cleanup (destructive!)")
@click.option("--since", default=None, help="Scan commits since date")
@click.option("--author", default=None, help="Filter by commit author")
def purge(path, dry_run, confirm, since, author):
    """Clean leaked secrets from Git history.

    Requires git-filter-repo. Generates commands for review before execution.
    Always runs dry-run first — use --confirm to actually clean.
    """
    import subprocess

    config = load_config(path)
    result = scan_repo(path, config=config, since=since, author=author)

    if not result.findings:
        click.echo("✅ No secrets found — nothing to purge.")
        return

    # Identify files with secrets
    affected_files = sorted(set(f.file_path for f in result.findings))

    click.echo(f"🔍 Found {len(result.findings)} secret(s) in {len(affected_files)} file(s):")
    for f in affected_files:
        count = sum(1 for finding in result.findings if finding.file_path == f)
        click.echo(f"   {f} ({count} finding(s))")
    click.echo()

    if not dry_run and not confirm:
        click.echo("⚠️  Run with --dry-run to preview or --confirm to execute.")
        click.echo("   Example: auditlens purge --dry-run")
        return

    # Generate filter-repo commands
    click.echo("📋 Commands to clean history:")
    click.echo()

    for filepath in affected_files:
        cmd = (
            f"git-filter-repo --invert-paths --path {filepath} "
            f"--force --message-callback 'return re.sub(b\"{filepath.encode()}\", b\"[REDACTED]\", message)'"
        )
        click.echo(f"   $ {cmd}")

    click.echo()
    click.echo("⚠️  IMPORTANT:")
    click.echo("   1. Install git-filter-repo: pip install git-filter-repo")
    click.echo("   2. Backup your repo before running these commands")
    click.echo("   3. Force-push all branches after cleanup")
    click.echo("   4. Rotate ALL exposed credentials immediately")
    click.echo("   5. All collaborators must re-clone the repo")

    if confirm:
        click.echo()
        click.echo("🔄 Running git-filter-repo...")
        try:
            for filepath in affected_files:
                cmd = ["git-filter-repo", "--invert-paths", "--path", filepath, "--force"]
                click.echo(f"   $ {' '.join(cmd)}")
                subprocess.run(cmd, cwd=path, check=True, capture_output=True, text=True)
            click.echo("✅ History cleaned. Force-push all branches.")
        except FileNotFoundError:
            click.echo("❌ git-filter-repo not found. Install: pip install git-filter-repo")
            sys.exit(1)
        except subprocess.CalledProcessError as e:
            click.echo(f"❌ Error: {e.stderr}")
            sys.exit(1)


# ── config ────────────────────────────────────────────────────────

@cli.command("config")
@click.argument("action", type=click.Choice(["init"]))
@click.argument("path", default=".", type=click.Path(exists=True))
def config_cmd(action, path):
    """Manage AuditLens configuration."""
    if action == "init":
        created = init_config(path)
        click.echo(f"✅ Config created: {created}")
        click.echo("   Edit .auditlens.yml to customize patterns, exclusions, and allowlist.")


if __name__ == "__main__":
    cli()
