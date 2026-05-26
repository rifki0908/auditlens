"""Tests for Shannon entropy calculator."""

import math

from auditlens.entropy import (
    _classify_charset,
    analyze_string,
    extract_high_entropy_tokens,
    is_high_entropy,
    shannon_entropy,
)


class TestShannonEntropy:
    """Test entropy calculation."""

    def test_empty_string(self):
        assert shannon_entropy("") == 0.0

    def test_single_char(self):
        assert shannon_entropy("a") == 0.0

    def test_repeated_char(self):
        assert shannon_entropy("aaaa") == 0.0

    def test_uniform_distribution(self):
        # "abcd" — each char appears once, entropy = log2(4) = 2.0
        ent = shannon_entropy("abcd")
        assert abs(ent - 2.0) < 0.01

    def test_binary_string(self):
        # "01010101" — 2 unique chars, equal frequency, entropy = 1.0
        ent = shannon_entropy("01010101")
        assert abs(ent - 1.0) < 0.01

    def test_english_text_low_entropy(self):
        text = "the quick brown fox jumps over the lazy dog"
        ent = shannon_entropy(text)
        assert ent < 5.0  # English text typically 3.5-5.0

    def test_random_hex_high_entropy(self):
        # High entropy hex string
        text = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        ent = shannon_entropy(text)
        assert ent > 3.5

    def test_base64_high_entropy(self):
        text = "SGVsbG8gV29ybGQgdGhpcyBpcyBhIHRlc3Qgc3RyaW5n"
        ent = shannon_entropy(text)
        assert ent > 4.0

    def test_password_like_high_entropy(self):
        text = "xK9mP2nQ7wR4sT8uV0"
        ent = shannon_entropy(text)
        assert ent > 3.5


class TestHighEntropy:
    """Test high-entropy detection."""

    def test_short_string_below_min_length(self):
        assert is_high_entropy("abc", threshold=1.0, min_length=16) is False

    def test_low_entropy_string(self):
        assert is_high_entropy("aaaa" * 10, threshold=4.5) is False

    def test_high_entropy_string_detected(self):
        # Random-ish string that should have high entropy
        text = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        assert is_high_entropy(text, threshold=3.5, min_length=16) is True

    def test_custom_threshold(self):
        text = "abcdefghij123456"
        # At very low threshold, it should flag
        assert is_high_entropy(text, threshold=1.0, min_length=16) is True
        # At very high threshold, it should not flag
        assert is_high_entropy(text, threshold=10.0, min_length=16) is False


class TestExtractTokens:
    """Test token extraction from lines."""

    def test_no_tokens_in_short_string(self):
        tokens = extract_high_entropy_tokens("hello world")
        assert len(tokens) == 0

    def test_high_entropy_token_found(self):
        line = 'api_key = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"'
        tokens = extract_high_entropy_tokens(line, threshold=3.5, min_length=16)
        assert len(tokens) >= 1

    def test_low_entropy_token_skipped(self):
        line = 'text = "aaaaaaaaaaaaaaaaaaaa"'
        tokens = extract_high_entropy_tokens(line, threshold=4.5, min_length=16)
        assert len(tokens) == 0

    def test_token_truncated(self):
        long_token = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0"
        line = f'key = "{long_token}"'
        tokens = extract_high_entropy_tokens(line, threshold=3.0, min_length=16)
        for t in tokens:
            assert len(t["token"]) <= 63  # 60 + "..."


class TestAnalyzeString:
    """Test full string analysis."""

    def test_analyze_returns_all_fields(self):
        result = analyze_string("xK9$mP2!nQ7@wR4&sT8")
        assert "length" in result
        assert "entropy" in result
        assert "unique_chars" in result
        assert "charset" in result
        assert "is_suspicious" in result

    def test_analyze_empty(self):
        result = analyze_string("")
        assert result["length"] == 0
        assert result["entropy"] == 0.0


class TestCharsetClassification:
    """Test character set classification."""

    def test_numeric(self):
        assert _classify_charset("1234567890") == "numeric"

    def test_hexadecimal(self):
        assert _classify_charset("abcdef1234567890") == "hexadecimal"

    def test_base64(self):
        assert _classify_charset("SGVsbG8=") == "base64"

    def test_alphanumeric(self):
        assert _classify_charset("xyz789GHI") == "alphanumeric"

    def test_alphabetic(self):
        assert _classify_charset("mnopqr") == "alphabetic"

    def test_mixed(self):
        assert _classify_charset("hello world!") == "mixed"
