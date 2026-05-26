"""Built-in regex patterns for detecting sensitive data in code."""

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class Pattern:
    """A single detection pattern."""
    name: str
    regex: str
    severity: str  # critical, high, medium, low
    description: str
    category: str
    _compiled: Optional[re.Pattern] = field(default=None, repr=False)

    @property
    def compiled(self) -> re.Pattern:
        if self._compiled is None:
            self._compiled = re.compile(self.regex, re.IGNORECASE)
        return self._compiled


# ── Built-in patterns ──────────────────────────────────────────────

BUILTIN_PATTERNS: List[Pattern] = [
    # ── Cloud Provider Keys ──
    Pattern(
        name="aws_access_key",
        regex=r"AKIA[0-9A-Z]{16}",
        severity="critical",
        description="AWS Access Key ID",
        category="cloud",
    ),
    Pattern(
        name="aws_secret_key",
        regex=r"(?:aws_secret_access_key|aws_secret)\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        severity="critical",
        description="AWS Secret Access Key",
        category="cloud",
    ),
    Pattern(
        name="gcp_service_account",
        regex=r'"type"\s*:\s*"service_account"',
        severity="critical",
        description="GCP Service Account JSON",
        category="cloud",
    ),
    Pattern(
        name="azure_storage_key",
        regex=r"(?:AccountKey|azure_storage_key)\s*[=:]\s*['\"]?([A-Za-z0-9+/]{86}==)['\"]?",
        severity="critical",
        description="Azure Storage Account Key",
        category="cloud",
    ),

    # ── VCS Tokens ──
    Pattern(
        name="github_token",
        regex=r"gh[pousr]_[A-Za-z0-9_]{36,255}",
        severity="critical",
        description="GitHub Personal Access Token / OAuth / App token",
        category="vcs",
    ),
    Pattern(
        name="github_fine_grained_token",
        regex=r"github_pat_[A-Za-z0-9_]{22,255}",
        severity="critical",
        description="GitHub Fine-grained PAT",
        category="vcs",
    ),
    Pattern(
        name="gitlab_token",
        regex=r"glpat-[A-Za-z0-9\-_]{20,}",
        severity="critical",
        description="GitLab Personal Access Token",
        category="vcs",
    ),

    # ── Payment ──
    Pattern(
        name="stripe_secret_key",
        regex=r"sk_live_[A-Za-z0-9]{20,}",
        severity="critical",
        description="Stripe Secret Key (live)",
        category="payment",
    ),
    Pattern(
        name="stripe_publishable_key",
        regex=r"pk_live_[A-Za-z0-9]{20,}",
        severity="high",
        description="Stripe Publishable Key (live)",
        category="payment",
    ),
    Pattern(
        name="stripe_test_key",
        regex=r"[sp]k_test_[A-Za-z0-9]{20,}",
        severity="medium",
        description="Stripe Test Key",
        category="payment",
    ),

    # ── Chat / Messaging ──
    Pattern(
        name="slack_bot_token",
        regex=r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}",
        severity="high",
        description="Slack Bot Token",
        category="chat",
    ),
    Pattern(
        name="slack_user_token",
        regex=r"xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}",
        severity="high",
        description="Slack User Token",
        category="chat",
    ),
    Pattern(
        name="slack_webhook",
        regex=r"hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[a-zA-Z0-9]{24}",
        severity="high",
        description="Slack Incoming Webhook URL",
        category="chat",
    ),
    Pattern(
        name="telegram_bot_token",
        regex=r"[0-9]{8,10}:[A-Za-z0-9_-]{35}",
        severity="high",
        description="Telegram Bot Token",
        category="chat",
    ),

    # ── Private Keys ──
    Pattern(
        name="rsa_private_key",
        regex=r"-----BEGIN RSA PRIVATE KEY-----",
        severity="critical",
        description="RSA Private Key",
        category="crypto",
    ),
    Pattern(
        name="ec_private_key",
        regex=r"-----BEGIN EC PRIVATE KEY-----",
        severity="critical",
        description="EC Private Key",
        category="crypto",
    ),
    Pattern(
        name="ssh_private_key",
        regex=r"-----BEGIN OPENSSH PRIVATE KEY-----",
        severity="critical",
        description="OpenSSH Private Key",
        category="crypto",
    ),
    Pattern(
        name="pgp_private_key",
        regex=r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
        severity="critical",
        description="PGP Private Key Block",
        category="crypto",
    ),
    Pattern(
        name="generic_private_key",
        regex=r"-----BEGIN PRIVATE KEY-----",
        severity="critical",
        description="Generic PKCS#8 Private Key",
        category="crypto",
    ),

    # ── Database Connection Strings ──
    Pattern(
        name="database_url",
        regex=r"(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|mssql)://[^\s\"'`]+",
        severity="critical",
        description="Database Connection String",
        category="database",
    ),
    Pattern(
        name="database_url_variable",
        regex=r"(?:DATABASE_URL|DB_URL|DATABASE_CONNECTION|MONGO_URI|REDIS_URL)\s*[=:]\s*['\"]?([^\s\"']+)",
        severity="critical",
        description="Database URL Environment Variable",
        category="database",
    ),

    # ── Auth Tokens ──
    Pattern(
        name="jwt_token",
        regex=r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        severity="high",
        description="JSON Web Token (JWT)",
        category="auth",
    ),
    Pattern(
        name="basic_auth",
        regex=r"Authorization:\s*Basic\s+[A-Za-z0-9+/=]{20,}",
        severity="high",
        description="HTTP Basic Authentication Header",
        category="auth",
    ),
    Pattern(
        name="bearer_token",
        regex=r"Authorization:\s*Bearer\s+[A-Za-z0-9._-]{20,}",
        severity="high",
        description="Bearer Token in Header",
        category="auth",
    ),

    # ── Environment Variables ──
    Pattern(
        name="generic_secret",
        regex=r"(?:secret|password|passwd|pwd|token|api_key|apikey|api[-_]?secret|access[-_]?key|auth[-_]?token|private[-_]?key)\s*[=:]\s*['\"]?([A-Za-z0-9+/=_!@#$%^&*]{8,})['\"]?",
        severity="high",
        description="Generic Secret / Password / Token Assignment",
        category="env",
    ),
    Pattern(
        name="env_secret_line",
        regex=r"^[A-Z][A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD|PASSWD|PWD|AUTH|CREDENTIALS)\s*=\s*['\"]?[^\s#'\"$][^\s#]*",
        severity="high",
        description="Secret-like .env Variable",
        category="env",
    ),

    # ── PII ──
    Pattern(
        name="email_address",
        regex=r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        severity="low",
        description="Email Address",
        category="pii",
    ),
    Pattern(
        name="phone_number",
        regex=r"(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}",
        severity="low",
        description="Phone Number (US format)",
        category="pii",
    ),
    Pattern(
        name="ssn",
        regex=r"\b\d{3}-\d{2}-\d{4}\b",
        severity="critical",
        description="Social Security Number (SSN)",
        category="pii",
    ),
    Pattern(
        name="credit_card",
        regex=r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
        severity="critical",
        description="Credit Card Number (Visa/MC/Amex/Discover)",
        category="pii",
    ),
]


def get_builtin_patterns() -> List[Pattern]:
    """Return a copy of all built-in patterns."""
    return list(BUILTIN_PATTERNS)


def get_patterns_by_severity(severity: str) -> List[Pattern]:
    """Filter built-in patterns by severity level."""
    return [p for p in BUILTIN_PATTERNS if p.severity == severity]


def get_pattern_names() -> List[str]:
    """Return list of all built-in pattern names."""
    return [p.name for p in BUILTIN_PATTERNS]


def match_line(line: str, patterns: Optional[List[Pattern]] = None) -> List[dict]:
    """Match a line against all patterns. Returns list of matches."""
    if patterns is None:
        patterns = BUILTIN_PATTERNS

    matches = []
    for pattern in patterns:
        for m in pattern.compiled.finditer(line):
            matches.append({
                "pattern_name": pattern.name,
                "severity": pattern.severity,
                "description": pattern.description,
                "category": pattern.category,
                "match": m.group(0)[:80],  # Truncate long matches
                "start": m.start(),
                "end": m.end(),
            })
    return matches
