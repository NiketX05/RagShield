"""
Milestone 5 tests — Canary Token Layer and Output Validation.

Tests:
- Token generation format, uniqueness, and entropy
- Leak detection (exact match)
- Clean output (no false positives)
- Partial/near-match non-detection
- Empty/edge cases
- Integration with RAGShield.validate_output()
"""

import re
import pytest

from ragshield.modules.canary import generate_canary_token, validate_output
from ragshield.core import RAGShield
from ragshield.schemas.threat_report import ValidationResult


# -----------------------------------------------------------------------
# Token generation
# -----------------------------------------------------------------------

class TestCanaryTokenGeneration:

    def test_format(self):
        """Token must follow CANARY-<32 hex>-CANARY format."""
        token = generate_canary_token()
        pattern = r'^CANARY-[0-9a-f]{32}-CANARY$'
        assert re.match(pattern, token), f"Token does not match format: {token}"

    def test_length(self):
        token = generate_canary_token()
        # CANARY- (7) + 32 hex + -CANARY (7) = 46
        assert len(token) == 46

    def test_uniqueness(self):
        """Two generated tokens must never collide."""
        tokens = {generate_canary_token() for _ in range(100)}
        assert len(tokens) == 100, "Token collision detected"

    def test_hex_portion_is_lowercase(self):
        token = generate_canary_token()
        hex_part = token[7:-7]  # strip CANARY- prefix and -CANARY suffix
        assert hex_part == hex_part.lower()
        assert all(c in '0123456789abcdef' for c in hex_part)


# -----------------------------------------------------------------------
# Leak detection
# -----------------------------------------------------------------------

class TestLeakDetection:

    def test_exact_token_in_output_is_leaked(self):
        token = generate_canary_token()
        output = f"Here is the answer: {token} and more text."
        leaked, detail = validate_output(output, token)

        assert leaked is True
        assert "leaked" in detail.lower()
        assert token in detail

    def test_token_at_start_of_output(self):
        token = generate_canary_token()
        output = f"{token} was at the beginning."
        leaked, detail = validate_output(output, token)
        assert leaked is True

    def test_token_at_end_of_output(self):
        token = generate_canary_token()
        output = f"The output ends with {token}"
        leaked, detail = validate_output(output, token)
        assert leaked is True

    def test_token_is_entire_output(self):
        token = generate_canary_token()
        leaked, detail = validate_output(token, token)
        assert leaked is True


# -----------------------------------------------------------------------
# Clean output (no false positives)
# -----------------------------------------------------------------------

class TestCleanOutput:

    def test_normal_text_not_leaked(self):
        token = generate_canary_token()
        output = "The capital of France is Paris. It has many landmarks."
        leaked, detail = validate_output(output, token)

        assert leaked is False
        assert "not found" in detail.lower()

    def test_empty_output_not_leaked(self):
        token = generate_canary_token()
        leaked, detail = validate_output("", token)
        assert leaked is False

    def test_output_with_canary_word_not_leaked(self):
        """The word 'canary' in output should not trigger a false positive."""
        token = generate_canary_token()
        output = "A canary is a small yellow bird often kept in cages."
        leaked, detail = validate_output(output, token)
        assert leaked is False

    def test_output_with_hex_strings_not_leaked(self):
        """Random hex in output should not match."""
        token = generate_canary_token()
        output = "Hash: a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        leaked, detail = validate_output(output, token)
        assert leaked is False


# -----------------------------------------------------------------------
# Partial and near-match non-detection
# -----------------------------------------------------------------------

class TestPartialMatch:

    def test_partial_token_not_leaked(self):
        """Only the first half of the token should not trigger."""
        token = generate_canary_token()
        half = token[:23]  # CANARY- + first 16 hex chars
        output = f"The model said: {half}"
        leaked, detail = validate_output(output, token)
        assert leaked is False

    def test_prefix_only_not_leaked(self):
        output = "CANARY- is a prefix but not a full token."
        token = generate_canary_token()
        leaked, detail = validate_output(output, token)
        assert leaked is False

    def test_different_token_not_leaked(self):
        """A different valid canary token should not match."""
        token_a = generate_canary_token()
        token_b = generate_canary_token()
        output = f"Output contains {token_b}"
        leaked, detail = validate_output(output, token_a)
        assert leaked is False


# -----------------------------------------------------------------------
# Edge cases
# -----------------------------------------------------------------------

class TestEdgeCases:

    def test_empty_canary_token(self):
        """Empty token should skip validation gracefully."""
        leaked, detail = validate_output("some output", "")
        assert leaked is False
        assert "skipped" in detail.lower()

    def test_no_canary_token(self):
        """No token provided should skip validation gracefully."""
        leaked, detail = validate_output("some output", "")
        assert leaked is False


# -----------------------------------------------------------------------
# Integration with RAGShield.validate_output()
# -----------------------------------------------------------------------

class TestRAGShieldValidateOutput:

    @pytest.fixture(scope="class")
    def shield(self):
        return RAGShield()

    def test_clean_output_returns_validation_result(self, shield):
        token = generate_canary_token()
        result = shield.validate_output("Safe output text.", token)

        assert isinstance(result, ValidationResult)
        assert result.leaked is False
        assert result.canary_token == token

    def test_leaked_output_returns_validation_result(self, shield):
        token = generate_canary_token()
        output = f"The model leaked: {token}"
        result = shield.validate_output(output, token)

        assert isinstance(result, ValidationResult)
        assert result.leaked is True
        assert result.canary_token == token
        assert "leaked" in result.detail.lower()

    def test_validate_output_is_separate_from_scan(self, shield):
        """ai_rules: canary validation must not be conflated with scan()."""
        token = generate_canary_token()

        # scan() doesn't take a canary token
        safe, report = shield.scan(["test chunk"], "test query")

        # validate_output() is called separately
        result = shield.validate_output("clean output", token)

        assert result.leaked is False


# -----------------------------------------------------------------------
# Public API import
# -----------------------------------------------------------------------

class TestPublicAPI:

    def test_generate_canary_token_importable_from_ragshield(self):
        from ragshield import generate_canary_token as gen
        token = gen()
        assert token.startswith("CANARY-")
        assert token.endswith("-CANARY")
