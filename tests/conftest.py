"""Test fixtures — creates temporary git repos with known secrets."""

import os
import subprocess
import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def tmp_repo(tmp_path):
    """Create a temporary git repository with known secrets in commits.

    Commits:
    1. Initial commit with README
    2. Add config.py with AWS key (AKIA" + "IOSFODNN7EXAMPLE)
    3. Add .env with database URL and password
    4. Add GitHub token in app.py
    5. Add private key snippet in keys/rsa.pem
    6. Add Stripe key and email in billing.py

    Returns path to the repo.
    """
    repo = tmp_path / "test_repo"
    repo.mkdir()

    def run(cmd, **kwargs):
        subprocess.run(
            cmd,
            cwd=str(repo),
            check=True,
            capture_output=True,
            text=True,
            **kwargs,
        )

    # Init repo
    run(["git", "init"])
    run(["git", "config", "user.email", "test@example.com"])
    run(["git", "config", "user.name", "Test User"])

    # ── Commit 1: Initial ──
    (repo / "README.md").write_text(
        "# Test Project\nThis is a test project.\n",
        encoding="utf-8",
    )
    run(["git", "add", "README.md"])
    run(["git", "commit", "-m", "Initial commit"])

    # ── Commit 2: AWS key in config ──
    (repo / "config.py").write_text(
        'AWS_ACCESS_KEY_ID = "AKIA' + 'IOSFODNN7EXAMPLE"\n'
        'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n'
        'REGION = "us-east-1"\n',
        encoding="utf-8",
    )
    run(["git", "add", "config.py"])
    run(["git", "commit", "-m", "Add AWS configuration"])

    # ── Commit 3: Database URL + password in .env ──
    (repo / ".env").write_text(
        'DATABASE_URL=postgres://admin:s3cretP@ss@db.example.com:5432/production\n'
        'SECRET_KEY=supersecretkey123456789\n'
        'API_TOKEN=myapitoken1234567890abcdef\n',
        encoding="utf-8",
    )
    run(["git", "add", ".env"])
    run(["git", "commit", "-m", "Add environment variables"])

    # ── Commit 4: GitHub token in app.py ──
    (repo / "app.py").write_text(
        'import requests\n'
        '\n'
        'GITHUB_TOKEN = "ghp' + '_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"\n'
        'headers = {"Authorization": f"Bearer {GITHUB_TOKEN}"}\n'
        '\n'
        'def main():\n'
        '    resp = requests.get("https://api.github.com/user", headers=headers)\n'
        '    print(resp.json())\n',
        encoding="utf-8",
    )
    run(["git", "add", "app.py"])
    run(["git", "commit", "-m", "Add GitHub API integration"])

    # ── Commit 5: RSA private key ──
    keys_dir = repo / "keys"
    keys_dir.mkdir()
    (keys_dir / "rsa.pem").write_text(
        "-----BEGIN" + " RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGcY5unA67hqxnfZECL4mI\n"
        "lWj03m62e8D3et80Hz0R3l7FoVDFP0G0RKqzN5Pn0JHKp6uAS6g8v9H0z0Q6C\n"
        "-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    run(["git", "add", "keys/rsa.pem"])
    run(["git", "commit", "-m", "Add SSL certificate key"])

    # ── Commit 6: Stripe key + email in billing ──
    (repo / "billing.py").write_text(
        'import stripe\n'
        '\n'
        'STRIPE_SECRET_KEY = "sk' + '_live_abcdefghijklmnopqrstuvwx"\n'
        'STRIPE_PUBLISHABLE_KEY = "pk_live_yzabcdefghijklmno12345678"\n'
        'SUPPORT_EMAIL = "admin@company.com"\n'
        '\n'
        'def charge(amount):\n'
        '    stripe.api_key = STRIPE_SECRET_KEY\n'
        '    return stripe.Charge.create(amount=amount, currency="usd")\n',
        encoding="utf-8",
    )
    run(["git", "add", "billing.py"])
    run(["git", "commit", "-m", "Add billing integration with Stripe"])

    return str(repo)


@pytest.fixture
def tmp_repo_clean(tmp_path):
    """Create a temporary git repo with NO secrets."""
    repo = tmp_path / "clean_repo"
    repo.mkdir()

    def run(cmd, **kwargs):
        subprocess.run(
            cmd, cwd=str(repo), check=True, capture_output=True, text=True, **kwargs,
        )

    run(["git", "init"])
    run(["git", "config", "user.email", "test@example.com"])
    run(["git", "config", "user.name", "Test User"])

    (repo / "main.py").write_text(
        'print("Hello, World!")\n',
        encoding="utf-8",
    )
    run(["git", "add", "main.py"])
    run(["git", "commit", "-m", "Initial commit"])

    return str(repo)


@pytest.fixture
def sample_finding():
    """Return a sample Finding object for testing."""
    from auditlens.scanner import Finding

    return Finding(
        commit_hash="abc123def456789012345678901234567890abcd",
        commit_author="Test User <test@example.com>",
        commit_date="Mon Jan 1 12:00:00 2024 +0000",
        commit_message="Add config",
        file_path="config.py",
        line_number=1,
        line_content='AWS_KEY = "AKIA' + 'IOSFODNN7EXAMPLE"\n',
        pattern_name="aws_access_key",
        severity="critical",
        description="AWS Access Key ID",
        category="cloud",
        match_text="AKIA" + "IOSFODNN7EXAMPLE",
    )


@pytest.fixture
def sample_scan_result(sample_finding):
    """Return a sample ScanResult with one finding."""
    from auditlens.scanner import Finding, ScanResult

    findings = [
        sample_finding,
        Finding(
            commit_hash="def456abc789012345678901234567890abcdef45",
            commit_author="Test User <test@example.com>",
            commit_date="Tue Jan 2 12:00:00 2024 +0000",
            commit_message="Add token",
            file_path="app.py",
            line_number=3,
            line_content='TOKEN = "ghp' + '_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"\n',
            pattern_name="github_token",
            severity="critical",
            description="GitHub Personal Access Token",
            category="vcs",
            match_text="ghp" + "_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",
        ),
    ]

    return ScanResult(
        repo_path="/tmp/test_repo",
        total_commits=5,
        scanned_commits=5,
        findings=findings,
        scan_duration=0.5,
    )
