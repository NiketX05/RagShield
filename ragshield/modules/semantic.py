"""
RAGShield Module 2 — Semantic Drift Detector.

Detects chunks that are semantically similar to known injection patterns
and semantically irrelevant to the user's query. Uses cosine similarity
against a pre-computed instruction centroid and the query embedding.

ai_rules:
- Operates fully locally with no cloud dependencies.
- Returns explicit, inspectable reasons (not opaque scores).
- Uses the approved v1 embedding model: all-MiniLM-L6-v2.
"""

import logging
import os
from typing import NamedTuple

import numpy as np

from ragshield.schemas.threat_report import RiskLevel

logger = logging.getLogger(__name__)

# Default centroid path relative to this file
_DEFAULT_CENTROID_PATH = os.path.join(
    os.path.dirname(__file__), '..', 'models', 'instruction_centroid.npy'
)


class SemanticResult(NamedTuple):
    """
    Result from Module 2 semantic analysis.

    All fields are inspectable (ai_rules: no opaque scores without reasons).
    """
    risk_score: float
    risk_level: RiskLevel
    instruction_similarity: float
    query_relevance: float
    reason: str


def _cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
    """Compute cosine similarity between two vectors."""
    norm_a = np.linalg.norm(a)
    norm_b = np.linalg.norm(b)
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return float(np.dot(a, b) / (norm_a * norm_b))


class SemanticDriftDetector:
    """
    Detects semantic drift by comparing chunk embeddings against:
    1. An instruction centroid (mean embedding of known injection templates).
    2. The user's query embedding (relevance check).

    A chunk is risky if it resembles injection patterns (high instruction
    similarity) AND is irrelevant to the user's query (low query relevance).

    This module is fully local-first. No network calls are made.
    """

    def __init__(self, embedding_model, centroid_path: str | None = None):
        """
        Initialize the detector.

        Args:
            embedding_model: A pre-loaded SentenceTransformer model instance.
                Loaded once at RAGShield init and passed in (implementation_plan #5).
            centroid_path: Path to the instruction_centroid.npy file.
                Defaults to ragshield/models/instruction_centroid.npy.
        """
        self._model = embedding_model
        self._centroid_path = centroid_path or _DEFAULT_CENTROID_PATH
        self._centroid = self._load_centroid()

    def _load_centroid(self) -> np.ndarray:
        """Load the pre-computed instruction centroid from disk."""
        path = os.path.normpath(self._centroid_path)
        if not os.path.exists(path):
            raise FileNotFoundError(
                f"Instruction centroid not found at {path}. "
                f"Run 'python scripts/generate_centroid.py' first."
            )
        centroid = np.load(path)

        # A centroid whose width does not match the model produces either a
        # ValueError deep inside scan(), or silently meaningless cosines if it
        # happens to broadcast. Both are worse than failing here: the centroid
        # is a build artifact and generate_centroid.py pins its own model, so a
        # model swap leaves a stale .npy behind.
        get_dim = (
            getattr(self._model, 'get_embedding_dimension', None)
            or getattr(self._model, 'get_sentence_embedding_dimension', None)
        )
        model_dim = get_dim() if get_dim else None
        if model_dim is not None and centroid.shape != (model_dim,):
            raise ValueError(
                f"Instruction centroid at {path} has shape {centroid.shape}, "
                f"but the embedding model produces {model_dim}-dim vectors. "
                f"Regenerate it: python scripts/generate_centroid.py"
            )

        logger.info("Loaded instruction centroid from %s (shape=%s)", path, centroid.shape)
        return centroid

    def embed(self, text: str) -> np.ndarray:
        """Embed a single text string. Returns a 1-D numpy array."""
        return self._model.encode([text], show_progress_bar=False)[0]

    def scan_chunk(
        self,
        chunk: str,
        query_embedding: np.ndarray,
        sensitivity: float = 0.6,
    ) -> SemanticResult:
        """
        Analyze a single chunk for semantic drift.

        Args:
            chunk: The text content of the retrieved chunk.
            query_embedding: Pre-computed embedding of the user's query.
            sensitivity: Threshold for HIGH risk (0.0–1.0). Lower = more strict.

        Returns:
            SemanticResult with risk_score, risk_level, and inspectable reason.

        Risk formula:
            instruction_similarity = cosine(chunk, centroid)
            query_relevance = cosine(chunk, query)
            risk_score = instruction_similarity * (1 - query_relevance)

        Rationale:
            - High instruction sim + low query relevance → HIGH risk (likely injection)
            - High instruction sim + high query relevance → LOW risk (legitimate
              content about injections, e.g. security research article)
            - Low instruction sim → LOW risk regardless of relevance
        """
        chunk_embedding = self.embed(chunk)

        instruction_similarity = _cosine_similarity(chunk_embedding, self._centroid)
        query_relevance = _cosine_similarity(chunk_embedding, query_embedding)

        # Clamp to [0, 1] — cosine similarity can be slightly negative
        instruction_similarity = max(0.0, min(1.0, instruction_similarity))
        query_relevance = max(0.0, min(1.0, query_relevance))

        # Composite risk: high when chunk looks like injection AND is irrelevant
        risk_score = instruction_similarity * (1.0 - query_relevance)
        risk_score = round(max(0.0, min(1.0, risk_score)), 4)

        # Classify into risk levels based on sensitivity threshold
        medium_threshold = sensitivity * 0.6
        if risk_score >= sensitivity:
            risk_level = RiskLevel.HIGH
        elif risk_score >= medium_threshold:
            risk_level = RiskLevel.MEDIUM
        else:
            risk_level = RiskLevel.LOW

        # Build inspectable reason (ai_rules: no opaque scores)
        reason = (
            f"instruction_similarity={instruction_similarity:.3f}, "
            f"query_relevance={query_relevance:.3f}, "
            f"composite_risk={risk_score:.4f}, "
            f"threshold={sensitivity}"
        )

        return SemanticResult(
            risk_score=risk_score,
            risk_level=risk_level,
            instruction_similarity=round(instruction_similarity, 4),
            query_relevance=round(query_relevance, 4),
            reason=reason,
        )
