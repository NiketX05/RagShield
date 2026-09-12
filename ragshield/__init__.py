"""
RAGShield v1 — Security middleware for RAG pipelines.

Protects the chunk injection point between retriever output and prompt assembly.
"""

from ragshield.core import RAGShield
from ragshield.modules.canary import generate_canary_token
from ragshield.schemas.threat_report import (
    Action,
    AttackType,
    ChunkStatus,
    MediumRiskPolicy,
    RiskLevel,
    ScanConfig,
    ThreatDetail,
    ThreatReport,
    ValidationResult,
)

__version__ = "1.0.0-dev"

__all__ = [
    "RAGShield",
    "generate_canary_token",
    "ScanConfig",
    "ThreatReport",
    "ThreatDetail",
    "ValidationResult",
    "Action",
    "AttackType",
    "ChunkStatus",
    "MediumRiskPolicy",
    "RiskLevel",
]

