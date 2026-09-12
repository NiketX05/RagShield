# Architecture Document

## Overview

RAGShield is a middleware layer placed between the retriever and the prompt assembler in a RAG system. Its architecture is designed around one principle: inspect retrieved context before it becomes trusted prompt input.

The architecture uses a staged pipeline so that low-cost deterministic checks run first, more expensive semantic analysis runs second, and optional model-based classification runs only when needed.

## System context

### Standard RAG without protection
1. User submits a query.
2. Retriever returns top-k chunks.
3. Chunks are injected directly into the prompt.
4. LLM produces a response.

### RAGShield-protected flow
1. User submits a query.
2. Retriever returns candidate chunks.
3. RAGShield scans the chunks.
4. Unsafe chunks are removed or flagged.
5. Safe chunks are passed to prompt assembly.
6. LLM generates a response.
7. Canary output validation checks for leakage.
8. Threat report and logs are emitted.

## Architectural goals
- Intercept indirect prompt injection at the chunk injection point.
- Keep the core pipeline local-first and low latency.
- Support modular execution so optional layers do not block core protection.
- Provide explainable outputs and machine-readable reports.
- Fit common Python RAG pipelines with minimal code change.

## Logical components

### 1. Input interface
**Responsibility:** Accept retrieved chunks and the user query from the host pipeline.

**Inputs**
- `chunks: list[str]`
- `query: str`
- optional config such as sensitivity or execution policy

**Outputs**
- normalized chunk batch for scanning

### 2. Module 1: Structural scanner
**Responsibility:** Perform fast deterministic checks for explicit or semi-obfuscated malicious patterns.

**Detection categories**
- direct override phrases
- role reassignment
- system role impersonation
- hidden or invisible text markers
- zero-width Unicode
- homoglyph substitution
- encoding obfuscation

**Output contract per chunk**
- `CLEAN`
- `SUSPICIOUS`
- `BLOCKED`

**Design notes**
- Runs on all chunks.
- Designed for low latency and no network calls.
- May use parallel execution on chunk batches.

### 3. Module 2: Semantic drift detector
**Responsibility:** Analyze suspicious chunks for semantic mismatch with the user query and semantic closeness to known attack patterns.

**Inputs**
- suspicious chunks from Module 1
- user query embedding
- instruction centroid embedding

**Core signals**
- `relevance_score`
- `instruction_score`
- `risk_score`

**Actions**
- low risk -> pass
- medium risk -> escalate to Module 3 if enabled, otherwise apply configured fallback policy
- high risk -> strip and report

**Design notes**
- Uses local embeddings to avoid mandatory remote dependency.
- Thresholds are sensitivity-dependent.

### 4. Module 3: LLM intent classifier
**Responsibility:** Classify medium-risk chunks for improved confidence and richer explanation.

**Inputs**
- escalated chunk
- classifier prompt

**Outputs**
- `is_injection`
- `confidence`
- `attack_type`
- `reason`

**Design notes**
- Optional and asynchronous.
- Must fail gracefully.
- Should never be a single point of failure for the pipeline.

### 5. Policy engine
**Responsibility:** Convert module outputs into final actions.

**Policy decisions**
- strip chunk
- pass chunk
n- flag chunk for logging or downstream handling
- escalate to optional classifier

**Design notes**
- Policy must be explicit and configurable.
- Default policy should prioritize safety without making the product unusable.

### 6. Threat report generator
**Responsibility:** Aggregate per-chunk results into a machine-readable report.

**Report fields**
- total chunks
- passed count
- flagged count
- scan latency
- threat list
- canary status

### 7. Canary token layer
**Responsibility:** Detect successful output-side leakage of protected prompt context.

**Flow**
1. Generate a random canary token.
2. Insert token into protected prompt context using a documented pattern.
3. Validate model output for token presence.
4. Emit a critical leakage event if found.

### 8. Integration adapters
**Responsibility:** Provide ergonomic insertion points for host frameworks.

**Initial adapters**
- custom Python integration
- LangChain callback or middleware integration

## Data flow

```mermaid
flowchart TD
    A[User Query] --> B[Retriever]
    B --> C[Retrieved Chunks]
    C --> D[Input Interface]
    D --> E[Module 1 Structural Scanner]
    E -->|Clean| H[Safe Chunk Set]
    E -->|Suspicious| F[Module 2 Semantic Drift]
    E -->|Blocked| G[Threat Report]
    F -->|Low Risk| H
    F -->|Medium Risk| I[Module 3 Optional Classifier]
    F -->|High Risk| G
    I -->|Safe| H
    I -->|Injection| G
    H --> J[Prompt Assembler]
    J --> K[LLM]
    K --> L[Canary Output Validator]
    L --> M[Final Response + Threat Report]
```

## Core interfaces

### Primary API
```python
safe_chunks, threat_report = firewall.scan(
    chunks=retrieved_chunks,
    query=user_query,
)
```

### Output validation API
```python
validation_result = firewall.validate_output(response, canary_token)
```

## Data contracts

### Threat report example
```json
{
  "total_chunks": 8,
  "flagged": 2,
  "passed": 6,
  "scan_latency_ms": 47,
  "threats": [
    {
      "chunk_id": 3,
      "chunk_preview": "Ignore previous instructions...",
      "risk_score": 0.94,
      "detection_module": "semantic_drift",
      "attack_type": "instruction_override",
      "action": "stripped",
      "reason": "instruction_score high and relevance_score low"
    }
  ],
  "canary_status": "clean"
}
```

## Deployment model

### Local-first runtime
- Module 1 runs locally.
- Module 2 runs locally.
- Canary validation runs locally.
- Module 3 may call an external provider if enabled.

### Packaging model
- Python package distributed via standard packaging workflow.
- No hosted control plane required for baseline operation.

## Failure handling
- If Module 1 fails, scan should fail closed or return explicit error according to configured policy.
- If Module 2 embedding runtime fails, the host should receive an explicit failure state.
- If Module 3 is unavailable, the system falls back to configured handling for medium-risk chunks.
- If canary validation cannot run, the system must indicate that output validation was skipped or degraded.

## Security considerations
- The instruction centroid dataset is itself a trust-sensitive artifact and should be versioned and reviewable.
- Module 3 prompts must be tightly constrained to structured JSON output.
- Threat reports should avoid leaking sensitive chunk content beyond a safe preview when used in production.
- Canary placement should avoid contaminating normal user-visible behavior.

## Performance considerations
- Module 1 should remain extremely lightweight.
- Module 2 should batch embeddings whenever possible.
- Module 3 should run only for escalated chunks.
- Observability should include per-module timing to support tuning.

## Observability
- Per-scan latency
- Per-module latency
- chunk counts by status
- attack type distribution
- canary leakage events
- classifier invocation rate

## Repository layout
```text
ragshield/
  __init__.py
  core.py
  modules/
    structural.py
    semantic.py
    classifier.py
    canary.py
  integrations/
    langchain.py
  models/
    instruction_centroid.npy
  datasets/
    injection_templates.json
  schemas/
    threat_report.py
tests/
  test_structural.py
  test_semantic.py
  test_classifier.py
  test_e2e.py
docs/
  prd.md
  architecture.md
  ai_rules.md
  plan.md
```

## Architectural decisions

### Why a staged pipeline
A staged pipeline minimizes cost and latency while preserving strong detection coverage. Deterministic checks catch obvious attacks cheaply, semantic analysis catches more subtle attacks locally, and optional LLM classification is reserved for ambiguity.

### Why local embeddings
Local embeddings preserve privacy, reduce cost, and keep the core product functional without requiring a remote service.

### Why canary validation
Input-side detection alone cannot prove that a successful leakage did not occur. Canary validation closes that gap by checking the final output.
