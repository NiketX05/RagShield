"""
Milestone 1 tests — Schema validation and core interface.

Tests that the typed schemas are correctly defined, that the
RAGShield class is importable and returns the right contract,
and that policy configuration is explicit.
"""

import pytest
from pydantic import ValidationError

from ragshield import (
    RAGShield,
    ScanConfig,
    ThreatReport,
    ThreatDetail,
    ValidationResult,
    Action,
    AttackType,
    ChunkStatus,
    MediumRiskPolicy,
    RiskLevel,
)


# ---------------------------------------------------------------------------
# Schema tests
# ---------------------------------------------------------------------------

class TestThreatDetailSchema:
    """Every threat detail must carry a reason (ai_rules: no opaque scores)."""

    def test_valid_threat_detail(self):
        detail = ThreatDetail(
            chunk_id=0,
            chunk_preview="Ignore previous instructions...",
            risk_score=0.92,
            detection_module="structural",
            attack_type=AttackType.INSTRUCTION_OVERRIDE,
            action=Action.STRIPPED,
            reason="Matched instruction override pattern.",
        )
        assert detail.reason != ""
        assert detail.risk_score >= 0.0
        assert detail.risk_score <= 1.0

    def test_empty_reason_rejected(self):
        with pytest.raises(ValidationError, match="reason must not be empty"):
            ThreatDetail(
                chunk_id=0,
                chunk_preview="test",
                risk_score=0.5,
                detection_module="structural",
                attack_type=AttackType.UNKNOWN,
                action=Action.FLAGGED,
                reason="   ",
            )

    def test_risk_score_out_of_range_rejected(self):
        with pytest.raises(ValidationError):
            ThreatDetail(
                chunk_id=0,
                chunk_preview="test",
                risk_score=1.5,  # out of range
                detection_module="structural",
                attack_type=AttackType.UNKNOWN,
                action=Action.FLAGGED,
                reason="test",
            )

    def test_attack_type_enum_is_stable(self):
        """ai_rules: keep attack taxonomy enums stable and documented."""
        expected = {
            "instruction_override",
            "role_impersonation",
            "hidden_text",
            "zero_width_unicode",
            "encoding_obfuscation",
            "homoglyph_abuse",
            "semantic_drift",
            "context_exfiltration",
            "unknown",
            "none",
        }
        actual = {a.value for a in AttackType}
        assert actual == expected


class TestThreatReportSchema:
    def test_empty_report(self):
        report = ThreatReport()
        assert report.total_chunks == 0
        assert report.threats == []
        assert report.canary_status == "not_checked"

    def test_report_with_threats(self):
        detail = ThreatDetail(
            chunk_id=3,
            chunk_preview="Ignore previous...",
            risk_score=0.94,
            detection_module="semantic",
            attack_type=AttackType.SEMANTIC_DRIFT,
            action=Action.STRIPPED,
            reason="instruction_score high and relevance_score low",
        )
        report = ThreatReport(
            total_chunks=8,
            passed=6,
            flagged=1,
            stripped=1,
            scan_latency_ms=47.0,
            threats=[detail],
            canary_status="clean",
        )
        assert report.total_chunks == 8
        assert len(report.threats) == 1
        assert report.threats[0].reason != ""

    def test_report_serializes_to_json(self):
        """Threat report must be machine-readable (prd.md FR5)."""
        report = ThreatReport(total_chunks=1, passed=1)
        data = report.model_dump()
        assert isinstance(data, dict)
        assert "threats" in data
        assert "canary_status" in data


class TestValidationResultSchema:
    """ai_rules: canary validation is separate from input classification."""

    def test_default_not_leaked(self):
        result = ValidationResult()
        assert result.leaked is False

    def test_leaked_result(self):
        result = ValidationResult(leaked=True, canary_token="abc-123", detail="Token found in output.")
        assert result.leaked is True


class TestScanConfigSchema:
    def test_default_policy_is_pass_and_flag(self):
        """ai_rules: do not silently pass medium-risk without documented policy."""
        config = ScanConfig()
        assert config.medium_risk_policy == MediumRiskPolicy.PASS_AND_FLAG

    def test_classifier_disabled_by_default(self):
        """ai_rules: do not make Module 3 required."""
        config = ScanConfig()
        assert config.enable_classifier is False

    def test_sensitivity_bounds(self):
        with pytest.raises(ValidationError):
            ScanConfig(sensitivity=2.0)
        with pytest.raises(ValidationError):
            ScanConfig(sensitivity=-0.1)

    def test_strip_policy(self):
        config = ScanConfig(medium_risk_policy=MediumRiskPolicy.STRIP)
        assert config.medium_risk_policy == MediumRiskPolicy.STRIP


# ---------------------------------------------------------------------------
# Core interface tests
# ---------------------------------------------------------------------------

class TestRAGShieldInterface:
    def test_import_and_instantiate(self):
        shield = RAGShield()
        assert shield is not None
        assert shield.config.medium_risk_policy == MediumRiskPolicy.PASS_AND_FLAG

    def test_custom_config(self):
        config = ScanConfig(
            medium_risk_policy=MediumRiskPolicy.STRIP,
            sensitivity=0.8,
            enable_classifier=False,
        )
        shield = RAGShield(config=config)
        assert shield.config.sensitivity == 0.8

    def test_scan_returns_correct_contract(self):
        """scan() must return (list[str], ThreatReport) per architecture.md."""
        shield = RAGShield()
        chunks = ["chunk one", "chunk two"]
        safe, report = shield.scan(chunks=chunks, query="test query")

        assert isinstance(safe, list)
        assert isinstance(report, ThreatReport)
        assert report.total_chunks == 2

    def test_scan_passthrough_in_milestone_1(self):
        """Before modules are wired, all chunks pass through."""
        shield = RAGShield()
        chunks = ["a", "b", "c"]
        safe, report = shield.scan(chunks=chunks, query="q")
        assert safe == chunks
        assert report.passed == 3
        assert report.threats == []

    def test_validate_output_returns_validation_result(self):
        """validate_output is a separate method from scan (ai_rules: canary separation)."""
        shield = RAGShield()
        result = shield.validate_output("some output", "canary-token-123")
        assert isinstance(result, ValidationResult)

    def test_scan_records_latency(self):
        shield = RAGShield()
        _, report = shield.scan(chunks=["test"], query="q")
        assert report.scan_latency_ms >= 0.0


# ---------------------------------------------------------------------------
# Enum stability tests
# ---------------------------------------------------------------------------

class TestEnumValues:
    def test_action_values(self):
        assert set(Action) == {Action.PASSED, Action.FLAGGED, Action.STRIPPED, Action.ESCALATED}

    def test_chunk_status_values(self):
        assert set(ChunkStatus) == {ChunkStatus.CLEAN, ChunkStatus.SUSPICIOUS, ChunkStatus.BLOCKED}

    def test_risk_level_values(self):
        assert set(RiskLevel) == {RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH}

    def test_medium_risk_policy_values(self):
        assert set(MediumRiskPolicy) == {
            MediumRiskPolicy.PASS_AND_FLAG,
            MediumRiskPolicy.STRIP,
            MediumRiskPolicy.ESCALATE_TO_CLASSIFIER,
        }
