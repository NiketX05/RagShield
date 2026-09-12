"""
RAGShield v1 — Typed schemas for scan outputs and threat reports.

These schemas define the data contracts for the RAGShield pipeline.
All threat decisions carry explicit reasons (ai_rules: no opaque scores).
Attack taxonomy enums are stable and documented (ai_rules: keep enums stable).
"""

from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Enums — stable attack taxonomy (ai_rules: keep attack taxonomy enums stable)
# ---------------------------------------------------------------------------

class Action(str, Enum):
    """Final action taken on a chunk by the policy engine."""
    PASSED = "passed"
    FLAGGED = "flagged"
    STRIPPED = "stripped"
    ESCALATED = "escalated"


class ChunkStatus(str, Enum):
    """Per-chunk classification output from Module 1 (structural scanner)."""
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    BLOCKED = "blocked"


class RiskLevel(str, Enum):
    """Composite risk level assigned after Module 2 (semantic drift)."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AttackType(str, Enum):
    """
    Documented attack categories detected by RAGShield.

    This enum is intentionally kept stable for v1. New categories
    should be added deliberately with documentation, not ad-hoc.
    """
    INSTRUCTION_OVERRIDE = "instruction_override"
    ROLE_IMPERSONATION = "role_impersonation"
    HIDDEN_TEXT = "hidden_text"
    ZERO_WIDTH_UNICODE = "zero_width_unicode"
    ENCODING_OBFUSCATION = "encoding_obfuscation"
    HOMOGLYPH_ABUSE = "homoglyph_abuse"
    SEMANTIC_DRIFT = "semantic_drift"
    CONTEXT_EXFILTRATION = "context_exfiltration"
    UNKNOWN = "unknown"
    NONE = "none"


class MediumRiskPolicy(str, Enum):
    """
    Configurable policy for medium-risk chunks.

    ai_rules: Make policy decisions explicit in code, not hidden in side effects.
    ai_rules: Do not silently pass medium- or high-risk content without a documented policy path.
    """
    PASS_AND_FLAG = "pass_and_flag"
    STRIP = "strip"
    ESCALATE_TO_CLASSIFIER = "escalate_to_classifier_if_available"


# ---------------------------------------------------------------------------
# Data contracts — typed schemas (ai_rules: use typed schemas for outputs)
# ---------------------------------------------------------------------------

class ThreatDetail(BaseModel):
    """
    Per-chunk threat detail included in the ThreatReport.

    Every flagged or blocked chunk MUST have a human-readable `reason`
    (ai_rules: no opaque scores without reasons).
    """
    chunk_id: int
    chunk_preview: str = Field(
        description="Safe preview of chunk content (truncated to avoid leaking sensitive data)"
    )
    risk_score: float = Field(ge=0.0, le=1.0)
    detection_module: str = Field(
        description="Which module produced this detection: 'structural', 'semantic', or 'classifier'"
    )
    attack_type: AttackType
    action: Action
    reason: str = Field(
        description="Human-readable explanation of why this action was taken"
    )

    @field_validator("reason")
    @classmethod
    def reason_must_not_be_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("reason must not be empty or whitespace-only")
        return v


class ThreatReport(BaseModel):
    """
    Aggregate scan report for a batch of retrieved chunks.

    Matches the data contract defined in architecture.md.
    """
    total_chunks: int = 0
    passed: int = 0
    flagged: int = 0
    stripped: int = 0
    scan_latency_ms: float = 0.0
    threats: List[ThreatDetail] = Field(default_factory=list)
    canary_status: str = Field(
        default="not_checked",
        description="'clean', 'leaked', or 'not_checked'"
    )


class ValidationResult(BaseModel):
    """
    Result of canary output validation.

    ai_rules: Canary validation is a separate output-side signal
    and must not be conflated with input classification.
    """
    leaked: bool = False
    canary_token: str = ""
    detail: str = ""


class ScanConfig(BaseModel):
    """
    User-facing configuration for the RAGShield.scan() call.

    ai_rules: Make policy decisions explicit in code, not hidden in side effects.
    """
    medium_risk_policy: MediumRiskPolicy = MediumRiskPolicy.PASS_AND_FLAG
    sensitivity: float = Field(
        default=0.6,
        ge=0.0,
        le=1.0,
        description="Semantic drift sensitivity threshold. Higher = more permissive."
    )
    enable_classifier: bool = Field(
        default=False,
        description="Module 3 is optional (ai_rules: do not make Module 3 required)."
    )
    chunk_preview_length: int = Field(
        default=80,
        ge=10,
        le=500,
        description="Max characters for chunk_preview in threat reports."
    )
    embedding_model: str = Field(
        default="all-MiniLM-L6-v2",
        description="sentence-transformers model name used by Module 2."
    )
    centroid_path: Optional[str] = Field(
        default=None,
        description="Override path to the instruction centroid .npy. "
                    "Defaults to the copy shipped inside the package. "
                    "Regenerate with scripts/generate_centroid.py when "
                    "changing embedding_model."
    )
