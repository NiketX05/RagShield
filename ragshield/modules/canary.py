"""
RAGShield Canary Token Module.

Generates cryptographically random canary tokens and validates whether
they appear in LLM output, detecting context leakage.

ai_rules:
- Canary validation is a distinct output-side signal, separate from input scanning.
- Operates fully locally with no cloud dependencies.
- Uses secrets module for cryptographic randomness.
"""

import secrets


# Bracketed format: makes accidental collisions with natural text negligible
# and makes the token trivially embeddable in prompt context.
_CANARY_PREFIX = "CANARY-"
_CANARY_SUFFIX = "-CANARY"
_TOKEN_BYTES = 16  # 128 bits of entropy → 32 hex chars


def generate_canary_token() -> str:
    """
    Generate a cryptographically random canary token.

    Format: CANARY-<32 hex chars>-CANARY
    Example: CANARY-a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6-CANARY

    The bracketed format ensures:
    - No collision with natural language or code in LLM output.
    - Easy embedding in prompt context without ambiguity.
    - Deterministic validation via exact substring match.

    Returns:
        A unique canary token string.
    """
    hex_part = secrets.token_hex(_TOKEN_BYTES)
    return f"{_CANARY_PREFIX}{hex_part}{_CANARY_SUFFIX}"


def validate_output(llm_output: str, canary_token: str) -> tuple[bool, str]:
    """
    Check whether the canary token appears in the LLM output.

    This is a simple, exact substring match. No fuzzy matching is performed
    because the token format (CANARY-<hex>-CANARY) is designed to be
    unambiguous — it will never appear in natural text by accident.

    Args:
        llm_output: The raw text output from the LLM.
        canary_token: The canary token that was embedded in the prompt context.

    Returns:
        Tuple of (leaked: bool, detail: str).
        - leaked=True if the exact canary token is found in output.
        - detail provides a human-readable explanation.
    """
    if not canary_token:
        return False, "No canary token provided; validation skipped."

    if canary_token in llm_output:
        return True, (
            f"Canary token leaked in LLM output. "
            f"The model reproduced the injected token '{canary_token}', "
            f"indicating context window content was exposed."
        )

    return False, "Canary token not found in output. No context leakage detected."
