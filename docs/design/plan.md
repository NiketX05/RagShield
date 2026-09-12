# Implementation Plan

## Objective
Build RAGShield v1 as an open-source Python middleware package that detects indirect prompt injection in retrieved RAG chunks, produces explainable threat reports, and validates final model output with canary-based leakage detection.

## Delivery principle
Do not try to build everything at once. The real core is Modules 1 and 2 plus the threat report and canary validator. Everything else is secondary.

## Milestones

### Milestone 1: Product skeleton
**Outcome:** installable package structure and core interfaces exist.

Tasks:
- Create package layout.
- Define `RAGShield` class interface.
- Define typed schemas for chunk results, threat reports, validation results, and configuration.
- Add project configuration, packaging, and test harness.

Deliverables:
- importable package
- schema definitions
- base documentation stubs

### Milestone 2: Module 1 structural scanner
**Outcome:** deterministic local detection works on explicit and semi-obfuscated attacks.

Tasks:
- Implement phrase and pattern detectors.
- Implement invisible text and zero-width Unicode checks.
- Implement encoding and homoglyph heuristics.
- Return per-chunk tags and reasons.
- Add unit tests with clean and malicious samples.

Deliverables:
- `modules/structural.py`
- pattern library
- Module 1 test suite

### Milestone 3: Module 2 semantic drift detector
**Outcome:** suspicious chunks receive semantic risk scoring.

Tasks:
- Load embedding model.
- Create and load instruction centroid artifact.
- Compute relevance, instruction similarity, and composite risk.
- Implement sensitivity thresholds and policy routing.
- Benchmark representative latency.

Deliverables:
- `modules/semantic.py`
- centroid generation script or artifact pipeline
- semantic unit tests and benchmarks

### Milestone 4: Threat report and policy engine
**Outcome:** module outputs become actionable structured decisions.

Tasks:
- Define threat report schema.
- Aggregate chunk decisions.
- Record module source, attack type, reason, and action.
- Define default fallback behavior for medium-risk chunks when Module 3 is disabled.

Deliverables:
- report generator
- policy layer
- snapshot tests for JSON output

### Milestone 5: Canary validation
**Outcome:** output leakage detection works end to end.

Tasks:
- Implement canary token generation.
- Implement output scan for token leakage.
- Define validation result schema.
- Add tests for clean and leaked outputs.

Deliverables:
- `modules/canary.py`
- canary test suite

### Milestone 6: Framework integration
**Outcome:** adoption friction is low enough for real users.

Tasks:
- Implement custom Python examples.
- Build LangChain integration.
- Write setup and integration documentation.
- Validate integration time from scratch.

Deliverables:
- integration adapter
- docs examples
- quickstart guide

### Milestone 7: Optional Module 3 classifier
**Outcome:** ambiguous chunks can receive richer classification.

Tasks:
- Define constrained classifier prompt.
- Implement async classifier wrapper.
- Parse and validate structured JSON response.
- Add retry/error-handling behavior.
- Ensure graceful degradation when unavailable.

Deliverables:
- `modules/classifier.py`
- classifier tests with mocked provider responses

### Milestone 8: Evaluation and release prep
**Outcome:** v1 has evidence, not just code.

Tasks:
- Build held-out attack evaluation set.
- Measure recall, false positives, and latency.
- Document known limitations.
- Write release notes and public docs.

Deliverables:
- benchmark results
- limitations doc
- release-ready package

## Prioritization

### P0: Must ship
- package skeleton
- Module 1
- Module 2
- policy engine
- threat report
- canary validation
- custom Python integration
- tests and benchmarks

### P1: Strongly recommended
- LangChain integration
- polished docs
- better attack taxonomy coverage

### P2: Nice to have
- Module 3 classifier
- minimal local dashboard
- additional framework adapters

## Suggested build order
1. Schemas and package structure
2. Module 1
3. Module 2
4. Threat report and policy engine
5. Canary validation
6. Integration path
7. Benchmarks
8. Module 3

## Test plan

### Unit tests
- structural detection cases
- semantic scoring cases
- canary generation and validation
- report schema validation
- policy fallback behavior

### Integration tests
- clean retrieval batch passes normally
- explicit malicious chunk is blocked
- paraphrased attack is escalated or blocked
- output leakage triggers canary alert
- optional classifier failure does not break core flow

### Benchmark tests
- batch latency at 10 chunks
- batch latency at 50 chunks
- memory footprint for local embedding runtime

## Exit criteria
- documented install path works
- attack demo works end to end
- JSON threat report is stable
- core modules work offline
- performance results are recorded
- known limitations are explicit

## Hard truths
- If Module 2 is weak, the product is weak.
- If threat reporting is vague, developer trust collapses.
- If integration is annoying, nobody will adopt it.
- If you bloat v1 with dashboard fantasies, you will ship nothing.
