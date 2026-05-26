"""Tests for pattern matching engine."""

from auditlens.patterns import (
    BUILTIN_PATTERNS,
    Pattern,
    get_builtin_patterns,
    get_pattern_names,
    get_patterns_by_severity,
    match_line,
)


class TestBuiltinPatterns:
    """Test built-in pattern definitions."""

    def test_has_patterns(self):
        assert len(BUILTIN_PATTERNS) > 20

    def test_all_patterns_have_required_fields(self):
        for p in BUILTIN_PATTERNS:
            assert p.name
            assert p.regex
            assert p.severity in ("critical", "high", "medium", "low")
            assert p.description
            assert p.category

    def test_get_builtin_patterns_returns_copy(self):
        p1 = get_builtin_patterns()
        p2 = get_builtin_patterns()
        assert p1 is not p2
        assert len(p1) == len(p2)

    def test_get_pattern_names(self):
        names = get_pattern_names()
        assert "aws_access_key" in names
        assert "github_token" in names
        assert "rsa_private_key" in names

    def test_get_patterns_by_severity(self):
        critical = get_patterns_by_severity("critical")
        assert len(critical) > 0
        for p in critical:
            assert p.severity == "critical"

    def test_pattern_compiled_caching(self):
        p = Pattern(name="test", regex=r"foo\d+", severity="low", description="Test", category="test")
        c1 = p.compiled
        c2 = p.compiled
        assert c1 is c2


class TestPatternMatching:
    """Test line-level pattern matching."""

    def test_aws_key_match(self):
        line = 'AWS_KEY = "AKIA' + 'IOSFODNN7EXAMPLE"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "aws_access_key" in names

    def test_github_token_match(self):
        line = 'token = "ghp' + '_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "github_token" in names

    def test_github_pat_match(self):
        line = 'pat = "github_pat_11ABCDEFABCD0123456789_abcdefghijklmnopqrstuvwxyz"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "github_fine_grained_token" in names

    def test_gitlab_token_match(self):
        line = 'token = "glpat-ABCDEFghijklmnop123456"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "gitlab_token" in names

    def test_stripe_live_key_match(self):
        line = 'stripe.api_key = "sk' + '_live_abcdefghijklmnopqrstuvwx"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "stripe_secret_key" in names

    def test_slack_token_match(self):
        line = 'SLACK_TOKEN = "xoxb-1234567890123-1234567890123-abcdefghij1234567890abcd"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "slack_bot_token" in names

    def test_telegram_token_match(self):
        line = 'BOT_TOKEN = "1234567890:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "telegram_bot_token" in names

    def test_rsa_private_key_match(self):
        line = "-----BEGIN" + " RSA PRIVATE KEY-----"
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "rsa_private_key" in names

    def test_ec_private_key_match(self):
        line = "-----BEGIN EC PRIVATE KEY-----"
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "ec_private_key" in names

    def test_openssh_key_match(self):
        line = "-----BEGIN OPENSSH PRIVATE KEY-----"
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "ssh_private_key" in names

    def test_database_url_match(self):
        line = 'DB = "postgres://user:pass@localhost:5432/dbname"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "database_url" in names

    def test_mongodb_url_match(self):
        line = 'MONGO = "mongodb+srv://admin:secret@cluster.mongodb.net/mydb"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "database_url" in names

    def test_jwt_token_match(self):
        line = 'token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "jwt_token" in names

    def test_generic_secret_match(self):
        line = 'secret = "mySuperSecretKey123456789"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "generic_secret" in names

    def test_email_match(self):
        line = "Contact us at admin@example.com for details"
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "email_address" in names

    def test_ssn_match(self):
        line = "employee_ssn = '123-45-6789'"
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "ssn" in names

    def test_credit_card_visa_match(self):
        line = "card = '4111111111111111'"
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "credit_card" in names

    def test_no_match_on_clean_line(self):
        line = 'print("Hello, World!")'
        matches = match_line(line)
        assert len(matches) == 0

    def test_custom_pattern(self):
        custom = Pattern(
            name="my_pattern",
            regex=r"CUSTOM-[0-9]{6}",
            severity="high",
            description="Custom token",
            category="custom",
        )
        line = 'token = "CUSTOM-123456"'
        matches = match_line(line, [custom])
        assert len(matches) == 1
        assert matches[0]["pattern_name"] == "my_pattern"

    def test_multiple_matches_on_same_line(self):
        line = 'EMAIL="test@test.com" and token="ghp' + '_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"'
        matches = match_line(line)
        names = [m["pattern_name"] for m in matches]
        assert "email_address" in names
        assert "github_token" in names
