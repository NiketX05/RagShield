"""
RAGShield v1 — Core middleware with policy engine.

This module defines the RAGShield class, which is the primary entry point
for the package. It sits between the retriever output and prompt assembly
in a RAG pipeline (architecture.md: middleware placement).

Milestone 4: Wires Module 1 (structural) and Module 2 (semantic) together
with explicit policy routing for clean, suspicious, blocked, and
medium-risk chunks.

ai_rules compliance:
- Policy decisions are explicit via ScanConfig, not hidden in side effects.
- Module 3 is never required for baseline functionality.
- Canary validation is a separate output-side method, not conflated with scan().
- Every stripped or flagged chunk carries a non-empty, inspectable reason.
"""

import logging
import time
from functools import lru_cache
from typing import List, Tuple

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
from ragshield.modules.structural import StructuralScanner

logger = logging.getLogger(__name__)


@lru_cache(maxsize=None)
def _load_embedding_model(name: str):
    """
    Load and cache an embedding model by name.

    Cached process-wide: constructing several RAGShield instances (or a test
    suite that builds one per test) reuses the same warm model instead of
    re-reading weights from disk each time.
    """
    from sentence_transformers import SentenceTransformer

    logger.info("Loading sentence-transformers/%s...", name)
    return SentenceTransformer(name)


class RAGShield:
    """
    Primary middleware class for RAGShield.

    Usage (architecture.md §Core interfaces):
        shield = RAGShield()
        safe_chunks, report = shield.scan(chunks=retrieved_chunks, query=user_query)

    Output validation (separate from input scanning, per ai_rules):
        result = shield.validate_output(response, canary_token)
    """

    def __init__(self, config: ScanConfig | None = None):
        """
        Initialize RAGShield with explicit configuration.

        Loads the embedding model once and keeps it warm in memory
        (implementation_plan decision #5). Module 3 is never loaded
        unless explicitly enabled.
        """
        self.config = config or ScanConfig()

        # --- Module 1: Structural Scanner (always available) ---
        self._structural_scanner = StructuralScanner()

        # --- Module 2: Semantic Drift Detector (local-first) ---
        self._embedding_model = None
        self._semantic_detector = None
        try:
            from ragshield.modules.semantic import SemanticDriftDetector

            self._embedding_model = _load_embedding_model(self.config.embedding_model)
            self._semantic_detector = SemanticDriftDetector(
                self._embedding_model, centroid_path=self.config.centroid_path
            )
            logger.info("Module 2 (semantic) initialized successfully.")
        except ImportError:
            logger.warning(
                "sentence-transformers not installed. Module 2 (semantic) disabled. "
                "Install with: pip install ragshield[semantic]"
            )
        except FileNotFoundError as e:
            logger.warning(
                "Module 2 (semantic) disabled: %s. "
                "Run: python scripts/generate_centroid.py", e
            )

        # --- Module 3: Classifier (optional, P2) ---
        self._classifier = None  # Milestone 8

        # --- Canary Validator ---
        self._canary_validator = None  # Milestone 5

        logger.info(
            "RAGShield initialized: policy=%s, sensitivity=%s, "
            "structural=%s, semantic=%s, classifier=%s",
            self.config.medium_risk_policy.value,
            self.config.sensitivity,
            self._structural_scanner is not None,
            self._semantic_detector is not None,
            self._classifier is not None,
        )

    def scan(self, chunks: List[str], query: str) -> Tuple[List[str], ThreatReport]:
        """
        Scan retrieved chunks for indirect prompt injection.

        Returns:
            A tuple of (safe_chunks, threat_report).

        Pipeline (architecture.md):
            1. Module 1 (structural) — deterministic, runs on ALL chunks
            2. Module 2 (semantic)   — runs on CLEAN and SUSPICIOUS chunks
            3. Policy engine         — routes based on combined signals
        """
        start_time = time.time()
        report = ThreatReport(total_chunks=len(chunks))
        safe_chunks: List[str] = []
        preview_len = self.config.chunk_preview_length

        # Pre-compute query embedding once for the batch
        query_embedding = None
        if self._semantic_detector and self._embedding_model:
            query_embedding = self._embedding_model.encode(
                [query], show_progress_bar=False
            )[0]

        for idx, chunk in enumerate(chunks):
            chunk_preview = chunk[:preview_len] + ("..." if len(chunk) > preview_len else "")

            # ----------------------------------------------------------
            # Stage 1: Module 1 (Structural)
            # ----------------------------------------------------------
            struct_status, struct_attack, struct_reason = (
                self._structural_scanner.scan_chunk(chunk)
            )

            # BLOCKED by Module 1 → strip immediately, no further analysis
            if struct_status == ChunkStatus.BLOCKED:
                report.threats.append(ThreatDetail(
                    chunk_id=idx,
                    chunk_preview=chunk_preview,
                    risk_score=1.0,
                    detection_module="structural",
                    attack_type=struct_attack,
                    action=Action.STRIPPED,
                    reason=struct_reason,
                ))
                report.stripped += 1
                continue

            # ----------------------------------------------------------
            # Stage 2: Module 2 (Semantic) — runs on CLEAN and SUSPICIOUS
            # ----------------------------------------------------------
            semantic_risk_level = RiskLevel.LOW
            semantic_risk_score = 0.0
            semantic_reason = ""

            if self._semantic_detector and query_embedding is not None:
                sem_result = self._semantic_detector.scan_chunk(
                    chunk, query_embedding, self.config.sensitivity
                )
                semantic_risk_level = sem_result.risk_level
                semantic_risk_score = sem_result.risk_score
                semantic_reason = sem_result.reason

            # ----------------------------------------------------------
            # Stage 3: Policy Engine — combine structural + semantic signals
            # ----------------------------------------------------------
            action = self._route_policy(
                struct_status, struct_attack, struct_reason,
                semantic_risk_level, semantic_risk_score, semantic_reason,
                idx, chunk_preview, report,
            )

            if action != Action.STRIPPED:
                safe_chunks.append(chunk)
                report.passed += 1

        report.scan_latency_ms = round((time.time() - start_time) * 1000, 2)
        return safe_chunks, report

    def _route_policy(
        self,
        struct_status: ChunkStatus,
        struct_attack: AttackType,
        struct_reason: str,
        sem_risk_level: RiskLevel,
        sem_risk_score: float,
        sem_reason: str,
        chunk_id: int,
        chunk_preview: str,
        report: ThreatReport,
    ) -> Action:
        """
        Central policy routing. Combines Module 1 and Module 2 signals
        into a final action. All decisions are explicit.

        Policy rules (approved by user):
        1. Module 1 BLOCKED → already handled (stripped before this point).
        2. Module 1 SUSPICIOUS + any semantic level → at minimum FLAGGED.
           Structural signal is never silently downgraded by Module 2.
        3. Module 1 CLEAN + semantic HIGH → STRIPPED.
        4. Module 1 CLEAN + semantic MEDIUM → apply medium-risk policy.
        5. Module 1 CLEAN + semantic LOW → PASSED (no threat entry).
        """

        # --- Case: Module 1 SUSPICIOUS ---
        # User constraint: "do NOT let a chunk that matches an explicit
        # override heuristic end up effectively downgraded."
        if struct_status == ChunkStatus.SUSPICIOUS:
            if sem_risk_level == RiskLevel.HIGH:
                # Both signals agree → strip
                report.threats.append(ThreatDetail(
                    chunk_id=chunk_id,
                    chunk_preview=chunk_preview,
                    risk_score=max(sem_risk_score, 0.8),
                    detection_module="structural+semantic",
                    attack_type=struct_attack,
                    action=Action.STRIPPED,
                    reason=f"Structural: {struct_reason} | Semantic: {sem_reason}",
                ))
                report.stripped += 1
                return Action.STRIPPED

            # SUSPICIOUS + MEDIUM or LOW → apply medium-risk policy,
            # but never silently pass. At minimum, FLAG.
            action = self._apply_medium_risk_policy(
                chunk_id, chunk_preview,
                risk_score=max(sem_risk_score, 0.4),
                attack_type=struct_attack,
                reason=f"Structural: {struct_reason} | Semantic: {sem_reason}",
                detection_module="structural+semantic",
                report=report,
                floor_action=Action.FLAGGED,  # structural signal persists
            )
            return action

        # --- Case: Module 1 CLEAN ---
        if sem_risk_level == RiskLevel.HIGH:
            # Semantic-only detection → strip
            report.threats.append(ThreatDetail(
                chunk_id=chunk_id,
                chunk_preview=chunk_preview,
                risk_score=sem_risk_score,
                detection_module="semantic",
                attack_type=AttackType.SEMANTIC_DRIFT,
                action=Action.STRIPPED,
                reason=sem_reason,
            ))
            report.stripped += 1
            return Action.STRIPPED

        if sem_risk_level == RiskLevel.MEDIUM:
            action = self._apply_medium_risk_policy(
                chunk_id, chunk_preview,
                risk_score=sem_risk_score,
                attack_type=AttackType.SEMANTIC_DRIFT,
                reason=sem_reason,
                detection_module="semantic",
                report=report,
                floor_action=None,  # no structural floor
            )
            return action

        # CLEAN + LOW → pass silently, no threat entry
        return Action.PASSED

    def _apply_medium_risk_policy(
        self,
        chunk_id: int,
        chunk_preview: str,
        risk_score: float,
        attack_type: AttackType,
        reason: str,
        detection_module: str,
        report: ThreatReport,
        floor_action: Action | None = None,
    ) -> Action:
        """
        Apply the configured medium-risk policy.

        ai_rules: "Do not silently pass medium- or high-risk content
        without a documented policy path."

        Args:
            floor_action: Minimum action to take. If set, the policy
                cannot produce an action weaker than this. Used to
                preserve structural signals.
        """
        policy = self.config.medium_risk_policy

        if policy == MediumRiskPolicy.STRIP:
            action = Action.STRIPPED
        elif policy == MediumRiskPolicy.ESCALATE_TO_CLASSIFIER:
            if self._classifier is not None:
                action = Action.ESCALATED
                # Module 3 would run here. For now, fall back to FLAGGED.
                # ai_rules: "If an external classifier fails, degrade
                # gracefully and expose fallback behavior."
                action = Action.FLAGGED
                reason = reason + " | Classifier unavailable, fell back to flag."
            else:
                # No classifier configured → fall back to pass_and_flag
                action = Action.FLAGGED
                reason = reason + " | No classifier configured, fell back to flag."
        else:
            # Default: pass_and_flag
            action = Action.FLAGGED

        # Enforce floor action (structural signal must not be downgraded)
        if floor_action is not None:
            action_severity = {
                Action.PASSED: 0,
                Action.FLAGGED: 1,
                Action.ESCALATED: 2,
                Action.STRIPPED: 3,
            }
            if action_severity.get(action, 0) < action_severity.get(floor_action, 0):
                action = floor_action

        # Record in threat report
        report.threats.append(ThreatDetail(
            chunk_id=chunk_id,
            chunk_preview=chunk_preview,
            risk_score=risk_score,
            detection_module=detection_module,
            attack_type=attack_type,
            action=action,
            reason=reason,
        ))

        if action == Action.STRIPPED:
            report.stripped += 1
        else:
            report.flagged += 1

        return action

    def validate_output(
        self,
        llm_output: str,
        canary_token: str,
        report: ThreatReport | None = None,
    ) -> ValidationResult:
        """
        Validate model output for canary token leakage.

        ai_rules: Canary validation is a separate output-side signal
        and must not be conflated with input classification.

        Args:
            llm_output: The raw text output from the LLM.
            canary_token: The canary token that was embedded in prompt context.
            report: Optional ThreatReport from the corresponding scan() call.
                If given, its canary_status is updated to 'leaked' or 'clean'
                so a single report covers both the input and output side.

        Returns:
            ValidationResult with leaked=True if the canary token is found.
        """
        from ragshield.modules.canary import validate_output as _canary_validate

        leaked, detail = _canary_validate(llm_output, canary_token)

        if report is not None:
            report.canary_status = "leaked" if leaked else "clean"

        return ValidationResult(
            leaked=leaked,
            canary_token=canary_token,
            detail=detail,
        )

