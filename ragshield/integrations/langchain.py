"""
RAGShield LangChain Integration.

Provides a thin wrapper around RAGShield to seamlessly filter LangChain
Document objects. Extracts page_content for scanning and maps the results
back to the original Document objects, preserving metadata.

ai_rules:
- Keep the integration thin, explicit, and easy to audit.
- Do not hide the core scan() contract.
"""

from typing import List, Tuple, Any

from ragshield.core import RAGShield
from ragshield.schemas.threat_report import Action, ThreatReport


class LangChainShield:
    """
    LangChain integration for RAGShield.

    Wraps the core RAGShield instance to operate directly on LangChain
    Document objects.

    Usage:
        shield = LangChainShield(RAGShield(config))
        safe_docs, report = shield.scan_documents(retrieved_docs, query)
    """

    def __init__(self, shield: RAGShield):
        """
        Initialize the LangChain integration with a configured RAGShield instance.

        Args:
            shield: An instantiated RAGShield object.
        """
        self._shield = shield

    def scan_documents(
        self, documents: List[Any], query: str
    ) -> Tuple[List[Any], ThreatReport]:
        """
        Scan a list of LangChain Document objects for indirect prompt injection.

        Extracts the `page_content` from each Document, passes the raw text
        to RAGShield.scan(), and then reconstructs a list of safe Document
        objects based on the results.

        Args:
            documents: List of LangChain Document objects.
            query: The user's original query string.

        Returns:
            A tuple of (safe_documents, threat_report).
            safe_documents contains the original Document objects (including
            metadata) that were not stripped by the policy engine.
        """
        if not documents:
            # Fast path for empty lists, ensuring we return an empty report
            _, report = self._shield.scan([], query)
            return [], report

        # Extract text content for scanning
        # Using getattr to avoid a hard dependency on langchain-core in the type hint
        chunks = []
        for doc in documents:
            if hasattr(doc, 'page_content'):
                chunks.append(doc.page_content)
            else:
                raise ValueError(
                    "Expected LangChain Document objects with a 'page_content' attribute."
                )

        # Run core scan
        _, report = self._shield.scan(chunks, query)

        # Map results back by index, not by content. Every stripped chunk is
        # reported with the index it had in `chunks`, so this stays exact for
        # duplicate documents and survives any future normalization or
        # redaction of the text inside scan().
        stripped_ids = {
            t.chunk_id for t in report.threats if t.action == Action.STRIPPED
        }
        safe_documents = [
            doc for idx, doc in enumerate(documents) if idx not in stripped_ids
        ]

        return safe_documents, report
