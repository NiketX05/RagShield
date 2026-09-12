# Product Requirements Document

## Product overview

**Product name:** RAGShield  
**Version:** 1.0  
**Date:** April 2026

RAGShield is an open-source security middleware package for retrieval-augmented generation (RAG) systems. It scans retrieved document chunks before they are injected into the LLM prompt, identifies potential indirect prompt injection attempts, removes or flags unsafe chunks, and validates model output for evidence of context leakage.

RAGShield exists to protect the layer that most current guardrail tools ignore: the retrieved context itself.

## Problem statement

In a standard RAG pipeline, the retriever returns document chunks that are injected into the prompt as trusted context. If a malicious actor poisons a document in the knowledge base, the LLM may treat attacker-controlled instructions as legitimate context. This creates a structural security flaw: the attack enters through retrieval, not through the user's query.

Most existing tools focus on direct prompt injection at the user input layer or moderation at the output layer. They do not reliably inspect retrieved chunks at the point of prompt assembly, which leaves RAG systems exposed to indirect prompt injection via PDFs, web pages, spreadsheets, internal wikis, resumes, and other indexed content.

## Core insight

**Existing tools scan what the user typed. RAGShield scans what the LLM reads.**

## Target users

### Primary users
- AI application engineers building RAG systems with LangChain, LlamaIndex, or custom orchestration.
- Platform engineers responsible for securing internal or customer-facing LLM features.
- Security-minded developer teams that need an open-source, explainable control layer for document-based injection risk.

### Secondary users
- Hackathon teams and prototype builders who need lightweight RAG protection without enterprise tooling.
- Researchers benchmarking indirect prompt injection defenses.

## User pain points
- Retrieved content is implicitly trusted even when it may contain attacker instructions.
- Existing guardrails do not clearly address indirect prompt injection at the chunk level.
- Teams lack explainable threat reports showing why a chunk was blocked or flagged.
- Developers need security controls that are easy to integrate and do not require major pipeline rewrites.
- Teams need a way to verify whether an attack succeeded end-to-end, not just whether input looked suspicious.

## Goals

### Product goals
- Detect and block high-confidence indirect prompt injection attempts in retrieved chunks before prompt assembly.
- Flag medium-confidence chunks with actionable reasons for investigation or optional secondary classification.
- Preserve safe, relevant context with low integration friction.
- Provide a developer-friendly threat report for observability and debugging.
- Detect successful context leakage attempts using output-side canary validation.
- Work locally for core functionality without mandatory external API dependence.

### Success goals for v1
- Developer can integrate the package into an existing RAG pipeline in under 10 minutes.
- Core protection works fully offline for Modules 1 and 2 plus canary output validation.
- The package supports LangChain and custom Python RAG pipelines at launch.
- The system achieves useful detection performance on representative attack scenarios with measurable latency bounds.

## Non-goals
- RAGShield v1 will not attempt to solve all prompt injection classes across the entire application stack.
- RAGShield v1 will not replace retriever quality, access controls, or full enterprise policy engines.
- RAGShield v1 will not guarantee perfect detection against novel or adaptive attacks.
- RAGShield v1 will not provide a full SOC platform, SIEM integration layer, or enterprise admin console.
- RAGShield v1 will not fully handle multilingual, image-only, or deeply adversarial embedding attacks beyond documented limitations.

## Core use cases

### Use case 1: Secure retrieved chunks before LLM invocation
As an AI engineer, I want retrieved chunks scanned before prompt assembly so that malicious instructions embedded in documents are not passed into the model as trusted context.

### Use case 2: Understand why content was flagged
As a developer, I want a structured threat report with reasons, scores, and actions so that I can debug false positives and understand attack behavior.

### Use case 3: Detect successful leakage after model response
As a security-conscious builder, I want output-side canary validation so that I can detect when an attack successfully causes protected context to leak.

### Use case 4: Integrate with minimal refactoring
As a product engineer, I want to add RAGShield between retrieval and prompt assembly with minimal code changes so that adoption friction is low.

## User journey

### Developer setup flow
1. Developer installs the package.
2. Developer initializes a `RAGShield` instance with a selected sensitivity mode.
3. Developer inserts `scan()` between retriever output and prompt assembly, or uses a supported framework integration.
4. Developer receives `safe_chunks` and `threat_report`.
5. Developer passes safe chunks into the prompt builder.
6. Developer optionally validates model output using the canary layer.
7. Developer reviews threat reports and tuning settings if false positives or misses appear.

### End-user runtime flow
1. End user submits a normal question.
2. Retriever returns candidate chunks.
3. RAGShield analyzes the chunks.
4. Unsafe chunks are removed or flagged according to the configured policy.
5. Safe chunks proceed to prompt assembly.
6. LLM generates a response.
7. Output validation checks for canary leakage.
8. Logs or alerts record scan results and any critical leakage event.

## v1 scope

### In scope
- Python package for insertion between retriever and prompt builder.
- Structural detection module for explicit and semi-obfuscated attacks.
- Semantic drift detection module based on relevance and instruction similarity.
- Optional LLM-based intent classifier for medium-risk chunks.
- Threat report output with chunk-level reasons and actions.
- Canary token generation and output leakage validation.
- LangChain integration and custom Python integration.
- Local/offline support for Modules 1 and 2 and canary validation.

### Out of scope for v1
- Full enterprise dashboard with role-based access control.
- Native support for every orchestration framework.
- Full multilingual coverage.
- Vision-based document understanding for image-only injection payloads.
- Auto-remediation workflows beyond stripping, flagging, and reporting.
- Cloud-hosted policy management service.

## Functional requirements

### FR1: Chunk scanning entry point
The product must accept a list of retrieved chunks and the associated user query as input to the primary scanning interface.

**Acceptance criteria**
- The API accepts `chunks: list[str]` and `query: str`.
- The scan operation returns sanitized chunk output and a structured threat report.
- The scan interface is documented with at least one custom Python example.

### FR2: Structural scanner
The product must inspect all retrieved chunks for explicit instruction-override and obfuscation signals before prompt assembly.

**Acceptance criteria**
- The scanner detects explicit override phrases, role reassignment patterns, role impersonation markers, invisible text indicators, zero-width Unicode, homoglyph abuse, and common encoding obfuscation patterns.
- Each chunk receives one of the tags `CLEAN`, `SUSPICIOUS`, or `BLOCKED`.
- High-confidence malicious chunks are excluded from the safe output set.

### FR3: Semantic drift detector
The product must evaluate suspicious chunks using semantic comparison against the user query and a known instruction centroid.

**Acceptance criteria**
- The system computes relevance and instruction similarity for suspicious chunks.
- The system produces a configurable composite risk score.
- The system supports low, medium, and high sensitivity modes.
- Risk thresholds determine whether chunks pass, escalate, or are stripped.

### FR4: Optional LLM intent classifier
The product may classify medium-risk chunks using an external LLM to improve confidence and explainability.

**Acceptance criteria**
- Module 3 is optional and can be disabled without breaking the core pipeline.
- Medium-risk chunks can be sent to the classifier asynchronously.
- The classifier returns structured JSON including injection status, confidence, attack type, and reason.
- Failure in Module 3 does not prevent Modules 1 and 2 from functioning.

### FR5: Threat reporting
The product must provide a structured threat report for each scan batch.

**Acceptance criteria**
- The report contains total chunks, passed count, flagged count, scan latency, canary status, and per-threat details.
- Each flagged threat includes chunk identifier or preview, detection module, action taken, and reason.
- The report format is machine-readable and documented.

### FR6: Canary output validation
The product must support output-side validation using a canary token embedded in protected prompt context.

**Acceptance criteria**
- The package can generate a random canary token per request or per session.
- The validation step can detect whether the token appears in model output.
- Leakage is surfaced as a high-severity signal in the returned result or logs.

### FR7: Integration ergonomics
The product must be easy to integrate into common Python RAG workflows.

**Acceptance criteria**
- A developer can integrate the package in a custom Python flow with one documented code path.
- LangChain integration is available in v1.
- Integration docs explain where the package sits in the RAG pipeline.

### FR8: Performance bounds
The product must operate within practical latency limits for interactive RAG applications.

**Acceptance criteria**
- Module 1 target latency for a 10-chunk batch is <= 5 ms on a typical local CPU environment.
- Module 2 target latency for a 10-chunk batch is <= 100 ms on CPU.
- Full pipeline target latency with Module 3 enabled for a representative 10-chunk batch is <= 600 ms under nominal conditions.
- Latency must be measurable and reported in test results.

### FR9: Explainability and tuning
The product must provide enough information for developers to tune sensitivity and debug outcomes.

**Acceptance criteria**
- Sensitivity mode is configurable.
- Threat reports expose human-readable reasons.
- The docs explain trade-offs between false positives and false negatives.

## Non-functional requirements
- Core Modules 1 and 2 must function offline after installation.
- The library must be open-source and packaged for Python distribution.
- The product must not require a hosted vendor service for baseline protection.
- The product should maintain low dependency overhead for core local operation.
- The system should fail safely when optional classifier services are unavailable.

## Product requirements by component

### Module 1: Structural scanner
Purpose: catch naive and semi-obfuscated attacks quickly using deterministic local signals.

Requirements:
- Run on every chunk.
- Support parallel execution for chunk batches.
- Detect visible and hidden textual injection indicators.
- Mark chunks as clean, suspicious, or blocked.

### Module 2: Semantic drift detector
Purpose: identify paraphrased or semantically suspicious injections missed by regex-style rules.

Requirements:
- Run on suspicious chunks from Module 1.
- Use local embeddings.
- Compare chunk relevance to the user query and similarity to an instruction centroid.
- Produce a configurable risk score and action.

### Module 3: LLM intent classifier
Purpose: improve confidence and human-readable explanation on medium-risk chunks.

Requirements:
- Be optional.
- Run asynchronously.
- Return structured JSON.
- Label attack type.

### Canary layer
Purpose: validate whether protected context leaked into the final output.

Requirements:
- Generate canary tokens.
- Inject or expose a documented pattern for placement in protected prompt context.
- Validate model output for token appearance.
- Raise a critical leakage signal on match.

## Key attack scenarios
- Knowledge base poisoning via hidden text in uploaded PDFs.
- Internal wiki poisoning via malicious instructions embedded in indexed documentation.
- Resume or HR document manipulation using hidden instructions.
- Public web crawling ingestion of hidden or obfuscated instructions.
- Context exfiltration attempts that request system prompt or previous conversation exposure.

## Assumptions
- The host application uses a chunk-based retrieval pipeline.
- Developers can insert middleware between retrieval output and prompt assembly.
- Retrieved chunks are available as text or can be preprocessed into text.
- Users accept that security tuning will involve a precision-recall trade-off.
- A representative attack template dataset can be curated for the initial centroid.

## Dependencies
- Python runtime and packaging ecosystem.
- Sentence-transformers or equivalent embedding runtime for Module 2.
- Optional LLM API provider for Module 3.
- OCR or extraction tooling for invisible-text detection where applicable.
- Framework-specific integration hooks for orchestration libraries such as LangChain.

## Risks
- False positives may remove useful context and degrade answer quality.
- False negatives may allow sophisticated injections to pass.
- Thresholds may overfit to the initial attack dataset.
- Non-English or multimodal attacks may evade detection in v1.
- Developers may misconfigure the placement of the package in their pipeline.
- Canary leakage detection confirms some successful exfiltration patterns, but not all possible compromise modes.

## Mitigations
- Expose configurable sensitivity modes.
- Provide transparent threat reports and examples.
- Document limitations clearly.
- Keep Module 3 optional so users can trade cost for confidence.
- Publish evaluation results on held-out attack scenarios.
- Add a safe default integration path in docs.

## Success metrics

### Security metrics
- Attack recall: minimum 85%, strong target 92%.
- False positive rate on clean chunks: maximum 10%, strong target 5%.
- Coverage across major attack categories: minimum 5 categories, strong target all 8 identified categories.
- False negative rate on indirect injection: maximum 20%, strong target 10%.

### Performance metrics
- Module 1 + 2 latency on a 10-chunk batch: maximum 150 ms, strong target 50 ms.
- Full pipeline latency with all modules on a 10-chunk batch: maximum 600 ms, strong target 300 ms.

### Adoption metrics
- Integration time for a new developer: maximum 10 minutes, strong target under 5 minutes.
- Time to first protected LangChain integration: under 10 minutes using documentation.

### Trust and usability metrics
- Threat report includes actionable reasons for 100% of flagged chunks.
- Developers can identify which module triggered a strip or flag event for 100% of reported threats.

## Release criteria for v1
- Core Python package is installable and documented.
- Modules 1 and 2 operate locally and return deterministic outputs for test cases.
- Canary validation works end-to-end.
- LangChain integration is available.
- Representative benchmark and attack demo results are recorded.
- Known limitations are documented publicly.

## Open questions
- Should LlamaIndex support be included in v1 or immediately after launch?
- Should threat reporting remain JSON-first only, or ship with a minimal local dashboard?
- Should canary tokens be generated per request, per session, or both?
- Should the default policy strip medium-risk chunks when Module 3 is unavailable, or merely flag them?
- What benchmark dataset will be used publicly for trust and reproducibility?

## Appendix: High-level solution summary
RAGShield inserts a three-stage security pipeline between retrieval and prompt assembly. Module 1 uses deterministic signals to catch obvious or semi-obfuscated injection attempts. Module 2 uses semantic drift scoring to identify suspicious content that is irrelevant to the user query but similar to known instruction attacks. Module 3 optionally uses a low-cost LLM classifier to improve confidence and labeling for medium-risk cases. A canary output validator then checks whether protected prompt context leaked into the final model output.
