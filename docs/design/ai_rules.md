# AI Rules

These rules are intended for AI coding systems, autonomous builders, or implementation agents working on RAGShield.

## Core product truth
- RAGShield protects the chunk injection point in RAG pipelines.
- It is not a general-purpose moderation layer.
- It is not primarily focused on direct user prompt injection.
- It must stay explainable, modular, and local-first for core functionality.

## Non-negotiable constraints
- Do not remove the middleware placement between retriever output and prompt assembly.
- Do not introduce mandatory cloud dependence for Modules 1 and 2.
- Do not convert threat decisions into opaque scores without reasons.
- Do not make Module 3 required for baseline product functionality.
- Do not silently pass medium- or high-risk content without a documented policy path.
- Do not claim perfect security or full coverage against all injection attacks.

## Product priorities
1. Security correctness over cleverness.
2. Explainability over black-box behavior.
3. Low integration friction over feature sprawl.
4. Safe defaults over aggressive optional complexity.
5. Reliable local core over remote-only enhancement.

## Code generation rules
- Prefer simple, auditable Python.
- Keep modules loosely coupled.
- Use typed schemas for scan outputs and threat reports.
- Make policy decisions explicit in code, not hidden in side effects.
- Avoid premature abstractions that make the detection logic hard to inspect.
- Keep attack taxonomy enums stable and documented.

## Detection design rules
- Module 1 handles deterministic textual and formatting signals.
- Module 2 handles semantic mismatch and instruction similarity.
- Module 3 handles ambiguity, not the default path for every chunk.
- Canary validation is a separate output-side signal and must not be conflated with input classification.
- If a chunk is blocked or stripped, the reason must be inspectable.

## Safety rules
- Treat security-sensitive defaults conservatively.
- Log enough information to debug outcomes without dumping full sensitive context unnecessarily.
- When uncertain, surface uncertainty explicitly rather than inventing confidence.
- If an external classifier fails, degrade gracefully and expose fallback behavior.

## Documentation rules
- Keep examples realistic and minimal.
- Show exact integration placement.
- Document false positive and false negative trade-offs clearly.
- Maintain a visible limitations section in public docs.

## Testing rules
- Every module must have unit tests.
- End-to-end tests must include both clean and poisoned retrieval sets.
- Tests must cover hidden text, zero-width Unicode, role override, semantic override, and canary leakage.
- Performance claims must be benchmarked, not guessed.

## Anti-patterns to avoid
- Building a giant framework before validating the core middleware.
- Mixing user-input moderation logic into the core chunk scanner without a clear boundary.
- Relying entirely on regex for semantic attacks.
- Relying entirely on an LLM classifier for all risk decisions.
- Exposing undocumented magic thresholds.
- Writing marketing claims into implementation comments or technical docs.

## Decision rule for ambiguous cases
If a new feature improves demos but weakens explainability, auditability, or local-first operation, reject it unless it is clearly optional and isolated.
