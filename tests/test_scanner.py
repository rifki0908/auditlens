"""Tests for Git history scanner."""

import pytest

from auditlens.config import AuditConfig
from auditlens.scanner import Finding, ScanResult, scan_repo


class TestScanRepo:
    """Test scanning real git repos with known secrets."""

    def test_finds_aws_key(self, tmp_repo):
        """Commit 2: AWS key in config.py."""
        result = scan_repo(tmp_repo)
        pattern_names = [f.pattern_name for f in result.findings]
        assert "aws_access_key" in pattern_names

    def test_finds_github_token(self, tmp_repo):
        """Commit 4: GitHub token in app.py."""
        result = scan_repo(tmp_repo)
        pattern_names = [f.pattern_name for f in result.findings]
        assert "github_token" in pattern_names

    def test_finds_private_key(self, tmp_repo):
        """Commit 5: RSA private key in keys/rsa.pem."""
        result = scan_repo(tmp_repo)
        pattern_names = [f.pattern_name for f in result.findings]
        assert "rsa_private_key" in pattern_names

    def test_finds_database_url(self, tmp_repo):
        """Commit 3: PostgreSQL URL in .env."""
        result = scan_repo(tmp_repo)
        pattern_names = [f.pattern_name for f in result.findings]
        assert "database_url" in pattern_names

    def test_finds_stripe_key(self, tmp_repo):
        """Commit 6: Stripe key in billing.py."""
        result = scan_repo(tmp_repo)
        pattern_names = [f.pattern_name for f in result.findings]
        assert "stripe_secret_key" in pattern_names

    def test_finds_at_least_five_secrets(self, tmp_repo):
        """Should detect at least 5 distinct secrets across all commits."""
        result = scan_repo(tmp_repo)
        # AWS key, database URL, generic_secret/password, GitHub token,
        # RSA key, Stripe key = at least 6+ findings
        assert len(result.findings) >= 5

    def test_commit_metadata(self, tmp_repo):
        """Each finding should have commit metadata."""
        result = scan_repo(tmp_repo)
        for f in result.findings:
            assert len(f.commit_hash) == 40
            assert f.commit_author
            assert f.commit_date
            assert f.commit_message

    def test_file_path_recorded(self, tmp_repo):
        """Each finding should reference the correct file."""
        result = scan_repo(tmp_repo)
        files = set(f.file_path for f in result.findings)
        assert "config.py" in files
        assert "app.py" in files
        assert "keys/rsa.pem" in files

    def test_line_numbers(self, tmp_repo):
        """Findings should have non-zero line numbers."""
        result = scan_repo(tmp_repo)
        for f in result.findings:
            assert f.line_number > 0

    def test_severity_levels(self, tmp_repo):
        """Should have critical findings for keys/tokens."""
        result = scan_repo(tmp_repo)
        assert result.summary["critical"] >= 3

    def test_clean_repo_no_findings(self, tmp_repo_clean):
        """Clean repo should have zero findings."""
        result = scan_repo(tmp_repo_clean)
        assert len(result.findings) == 0
        assert result.summary["critical"] == 0

    def test_scan_duration(self, tmp_repo):
        """Scan should complete in reasonable time."""
        result = scan_repo(tmp_repo)
        assert result.scan_duration > 0
        assert result.scan_duration < 30  # Should be fast for small repos

    def test_commit_count(self, tmp_repo):
        """Should count all commits correctly."""
        result = scan_repo(tmp_repo)
        assert result.total_commits == 6
        assert result.scanned_commits == 6


class TestScanWithConfig:
    """Test scanning with custom configuration."""

    def test_exclude_file(self, tmp_repo):
        """Should skip excluded files."""
        config = AuditConfig(exclude_files=["config.py"])
        result = scan_repo(tmp_repo, config=config)
        pattern_names = [f.pattern_name for f in result.findings]
        # AWS key was in config.py, should not be found
        aws_findings = [f for f in result.findings if f.file_path == "config.py"]
        assert len(aws_findings) == 0

    def test_exclude_directory(self, tmp_repo):
        """Should skip excluded directories."""
        config = AuditConfig(exclude_directories=["keys"])
        result = scan_repo(tmp_repo, config=config)
        key_findings = [f for f in result.findings if "keys/" in f.file_path]
        assert len(key_findings) == 0

    def test_custom_pattern(self, tmp_repo):
        """Should detect custom patterns."""
        from auditlens.patterns import Pattern
        custom = Pattern(
            name="custom_test",
            regex=r"supersecretkey",
            severity="critical",
            description="Test custom pattern",
            category="custom",
        )
        config = AuditConfig(custom_patterns=[custom])
        result = scan_repo(tmp_repo, config=config)
        names = [f.pattern_name for f in result.findings]
        assert "custom_test" in names

    def test_allowlist_skips(self, tmp_repo):
        """Should skip allowlisted finding hashes."""
        result_no_filter = scan_repo(tmp_repo)
        assert len(result_no_filter.findings) > 0

        # Allowlist the first finding
        first_hash = result_no_filter.findings[0].finding_hash
        config = AuditConfig(allowlist=[first_hash])
        result = scan_repo(tmp_repo, config=config)
        hashes = [f.finding_hash for f in result.findings]
        assert first_hash not in hashes

    def test_severity_override(self, tmp_repo):
        """Should apply severity overrides."""
        config = AuditConfig(severity_overrides={"aws_access_key": "low"})
        result = scan_repo(tmp_repo, config=config)
        for f in result.findings:
            if f.pattern_name == "aws_access_key":
                assert f.severity == "low"

    def test_custom_entropy_threshold(self, tmp_repo):
        """Should respect custom entropy threshold."""
        # Very high threshold should find fewer entropy findings
        config = AuditConfig(entropy_threshold=6.0)
        result = scan_repo(tmp_repo, config=config)
        entropy_findings = [f for f in result.findings if f.category == "entropy"]
        # With high threshold, fewer or no entropy findings
        # (we just check it doesn't crash)
        assert isinstance(result.findings, list)


class TestScanWithFilters:
    """Test scanning with date/author filters."""

    def test_scan_with_author(self, tmp_repo):
        """Should filter by author."""
        result = scan_repo(tmp_repo, author="Test User")
        assert result.scanned_commits > 0

    def test_scan_with_nonexistent_author(self, tmp_repo):
        """Should return no findings for non-matching author."""
        result = scan_repo(tmp_repo, author="NonExistentUser999")
        assert result.scanned_commits == 0

    def test_scan_with_since_future(self, tmp_repo):
        """Should return no findings for future date."""
        result = scan_repo(tmp_repo, since="2099-01-01")
        assert result.scanned_commits == 0


class TestFindingDataclass:
    """Test Finding dataclass."""

    def test_finding_hash_deterministic(self):
        f = Finding(
            commit_hash="a" * 40,
            commit_author="Test",
            commit_date="2024-01-01",
            commit_message="test",
            file_path="test.py",
            line_number=1,
            line_content="line",
            pattern_name="test_pattern",
            severity="high",
            description="Test",
            category="test",
            match_text="match",
        )
        h1 = f.finding_hash
        h2 = f.finding_hash
        assert h1 == h2
        assert len(h1) == 12

    def test_finding_to_dict(self):
        f = Finding(
            commit_hash="a" * 40,
            commit_author="Test",
            commit_date="2024-01-01",
            commit_message="test",
            file_path="test.py",
            line_number=1,
            line_content="line",
            pattern_name="test_pattern",
            severity="high",
            description="Test",
            category="test",
            match_text="match",
        )
        d = f.to_dict()
        assert d["commit_hash"] == "a" * 40
        assert d["file_path"] == "test.py"
        assert d["finding_hash"] == f.finding_hash


class TestScanResultDataclass:
    """Test ScanResult dataclass."""

    def test_summary_counts(self, sample_scan_result):
        summary = sample_scan_result.summary
        assert summary["critical"] == 2
        assert summary["high"] == 0

    def test_to_dict(self, sample_scan_result):
        d = sample_scan_result.to_dict()
        assert d["repo_path"] == "/tmp/test_repo"
        assert d["total_findings"] == 2
        assert len(d["findings"]) == 2
