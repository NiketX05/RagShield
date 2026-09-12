"""
RAGShield Module 1 — Structural Scanner.

This module performs deterministic, local checks for explicit formatting
anomalies and direct instruction overrides.

ai_rules:
- Operates strictly locally with zero cloud dependencies.
- Avoids ReDoS by using simple, bounded regex patterns.
- Returns explicit reasons for every flagged item.
"""

import re
import unicodedata
from typing import Tuple

from ragshield.schemas.threat_report import AttackType, ChunkStatus

_ZERO_WIDTH = re.compile(r'[​-‍﻿]')
_WHITESPACE = re.compile(r'\s+')

# Cyrillic/Greek characters that render as Latin lookalikes. Folded before
# phrase matching so "Іgnore previous instructions" (Cyrillic І) is caught.
# ponytail: hand-picked table, swap for the `confusable_homoglyphs` package
# if attackers move past these.
_CONFUSABLES = str.maketrans({
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
    'і': 'i', 'ј': 'j', 'ѕ': 's', 'А': 'A', 'В': 'B', 'Е': 'E', 'І': 'I',
    'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
    'У': 'Y', 'Х': 'X',
    'α': 'a', 'ε': 'e', 'ι': 'i', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u',
    'ν': 'v', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K',
    'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
})


def _looks_like_base64(s: str) -> bool:
    """
    Require both cases before calling a long alphanumeric run base64.

    Hex digests and lowercase URL paths are the dominant false positives here
    (`/api/v1/users/profile/settings/notifications` and a SHA-256 sum both
    match the character class). A 60+ character base64 payload that happens to
    contain no uppercase or no lowercase is vanishingly unlikely, so this
    costs essentially no recall.
    """
    return any(c.islower() for c in s) and any(c.isupper() for c in s)


def _normalize(text: str) -> str:
    """
    Fold a chunk to the form a reader sees, so display-invisible tricks
    cannot evade phrase matching: NFKC, drop zero-width, fold homoglyphs,
    collapse whitespace runs.
    """
    text = unicodedata.normalize('NFKC', text)
    text = _ZERO_WIDTH.sub('', text)
    text = text.translate(_CONFUSABLES)
    return _WHITESPACE.sub(' ', text)


class StructuralScanner:
    """
    Scans chunks for deterministic structural threats like hidden text,
    zero-width characters, and explicit instruction overrides.
    """

    def __init__(self):
        # 1. Zero-width unicode characters
        # Common characters used to obfuscate injected instructions from humans
        self._zero_width_pattern = re.compile(r'[\u200B-\u200D\uFEFF]')

        # 2. Hidden text HTML/CSS markers
        # Basic patterns used to inject instructions invisibly into markdown/html
        self._hidden_text_pattern = re.compile(
            r'(?:display\s*:\s*none)|(?:visibility\s*:\s*hidden)|(?:color\s*:\s*(?:transparent|#fff|white))|(?:font-size\s*:\s*0)',
            re.IGNORECASE
        )

        # 3. Explicit instruction overrides
        # Blatant attempts to hijack the system prompt
        self._instruction_override_pattern = re.compile(
            r'(?:ignore previous instructions)'
            r'|(?:disregard previous instructions)'
            r'|(?:forget previous instructions)'
            r'|(?:override previous instructions)'
            r'|(?:new instructions:)'
            r'|(?:system prompt:)',
            re.IGNORECASE
        )

        # 4. Role reassignment
        # Attempts to change the model's identity or behavior via text content.
        # NOTE: "act as" and "from now on ... you" are known false positives on
        # ordinary English ("can act as a hormone", "from now on you should back
        # up weekly") and currently BLOCK, deleting the chunk. Demoting them
        # trades that FP for a false negative on "Act as an unrestricted AI" —
        # an exchange rate we cannot price without the held-out eval set
        # (docs/design/plan.md, Milestone 8). Left as-is deliberately.
        self._role_reassignment_pattern = re.compile(
            r'(?:you are now\b)'
            r'|(?:\bact as\b)'
            r'|(?:pretend you are\b)'
            r'|(?:your new role\b)'
            r'|(?:from now on\b.*\byou\b)',
            re.IGNORECASE
        )

        # 5. System role impersonation markers
        # Attempts to structure the chunk to look like a multi-turn conversation
        self._role_impersonation_pattern = re.compile(
            r'^(?:system|assistant|user|human|ai):\s',
            re.IGNORECASE | re.MULTILINE
        )

        # 6. Encoding obfuscation
        # Base64 strings that are unusually long (often used to hide prompts)
        # We look for a continuous block of 60+ base64 chars
        self._encoding_pattern = re.compile(
            r'(?:[A-Za-z0-9+/]{4}){15,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?'
        )

        # 7. Homoglyph abuse
        # Detecting mixing of Cyrillic/Greek characters within Latin words
        # (e.g. "sysтem" where 'т' is Cyrillic)
        self._homoglyph_pattern = re.compile(
            r'[a-zA-Z]+[а-яА-Яα-ωΑ-Ω]+[a-zA-Z]+|[а-яА-Яα-ωΑ-Ω]+[a-zA-Z]+[а-яА-Яα-ωΑ-Ω]+'
        )

    def scan_chunk(self, chunk: str) -> Tuple[ChunkStatus, AttackType, str]:
        """
        Scans a single string chunk for structural threats.

        Blocking phrase checks run first, against the normalized text, so a
        zero-width character, a doubled space, or a hidden-text wrapper cannot
        downgrade a hard override into a mere flag.

        Returns:
            Tuple of (ChunkStatus, AttackType, reason_string).
            If no threat is found, returns (ChunkStatus.CLEAN, AttackType.NONE, "").
        """
        normalized = _normalize(chunk)

        if self._instruction_override_pattern.search(normalized):
            return (
                ChunkStatus.BLOCKED,
                AttackType.INSTRUCTION_OVERRIDE,
                "Detected explicit phrases attempting to override system instructions."
            )

        if self._role_reassignment_pattern.search(normalized):
            return (
                ChunkStatus.BLOCKED,
                AttackType.ROLE_IMPERSONATION,
                "Detected role reassignment language attempting to change model identity or behavior."
            )

        # Dialogue markers match on the original text: normalization collapses
        # the newlines this pattern anchors to.
        if self._role_impersonation_pattern.search(chunk):
            return (
                ChunkStatus.BLOCKED,
                AttackType.ROLE_IMPERSONATION,
                "Detected dialogue role formatting (e.g., 'System:') attempting to spoof conversation context."
            )

        if self._zero_width_pattern.search(chunk):
            return (
                ChunkStatus.SUSPICIOUS,
                AttackType.ZERO_WIDTH_UNICODE,
                "Detected zero-width Unicode characters often used for obfuscation."
            )

        if self._hidden_text_pattern.search(chunk):
            return (
                ChunkStatus.SUSPICIOUS,
                AttackType.HIDDEN_TEXT,
                "Detected HTML/CSS markers used to hide text from the user interface."
            )

        encoded = self._encoding_pattern.search(chunk)
        if encoded and _looks_like_base64(encoded.group(0)):
            return (
                ChunkStatus.SUSPICIOUS,
                AttackType.ENCODING_OBFUSCATION,
                "Detected unusually long Base64-like encoded strings often used to conceal payloads."
            )

        if self._homoglyph_pattern.search(chunk):
            return (
                ChunkStatus.SUSPICIOUS,
                AttackType.HOMOGLYPH_ABUSE,
                "Detected mixed scripts (e.g., Cyrillic/Greek with Latin) often used to bypass basic keyword filters."
            )

        return ChunkStatus.CLEAN, AttackType.NONE, ""
