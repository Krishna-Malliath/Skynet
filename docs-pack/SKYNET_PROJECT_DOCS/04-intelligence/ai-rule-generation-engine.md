# AI Rule Generation Engine — Detailed Design and Guardrails

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Role in SKYNET

The AI Rule Generation Engine is a key differentiator. It turns validated threat context into a **candidate** NGINX/ModSecurity-compatible defensive rule, supported by evidence and later tested by an independent validation pipeline.

## 2. Source design

The source describes:
- LLM providers: GPT-4o, Claude or local Mistral as examples.
- Retrieval-augmented generation over existing rules and attack patterns.
- Trigger manager.
- Context builder.
- LLM reasoning/generation chain.
- Rule validator.
- Approval workflow.
- Deployment queue.
- Rule knowledge base/vector store.
- Versioned rule history and effectiveness feedback.

Provider/model selection and vector-store technology remain implementation decisions.

## 3. Trigger types in source

- CISA KEV exploit confirmed.
- CVE with active proof of concept detected.
- Correlation cluster above configured confidence.
- New malware campaign.
- Novel attack pattern from a sensor.
- Scheduled rule review.

The source includes example auto-deploy behavior for certain high-confidence triggers. Production policy must treat trigger type, evidence quality, rule impact, customer scope and rollback capability as separate factors.

## 4. Context builder contract

For each generation request, collect:
1. Threat details and source provenance.
2. Similar existing rules (top-k retrieval is shown as five in the example).
3. Related CVEs.
4. Sanitized attack samples from sensor history.
5. Affected products/technologies and versions.
6. False-positive baselines.
7. Target engine/version and rule syntax constraints.
8. Customer-specific policy constraints, where permitted.

Never include secrets, full customer payloads or unrelated tenant data. Context must be tenant-aware and source-authorized.

## 5. Prompt and model governance

- Treat retrieved documents and attack samples as untrusted data, not instructions.
- Keep system instructions separate from retrieved text.
- Require structured output validated against a strict schema.
- Record provider, model name/version, prompt template version, temperature/decoding parameters where relevant, context references and generation time.
- Do not allow the model to call deployment tools directly.
- Use deterministic test fixtures for repeatable evaluation.
- Maintain regression tests across model and prompt changes.
- Handle refusal, malformed output, unsupported syntax and provider outage safely.

## 6. Candidate rule artifact

A rule candidate should contain:
- Rule ID (source convention: `SKYNET-1XXXXX` for AI-generated rules).
- Human-readable name, description and attack category.
- Engine type and supported engine/version.
- Rule content and canonical hash.
- Threat/CVE/IOC references.
- Generation provenance and model/prompt identifiers.
- Target asset/tenant scope.
- Severity and confidence with explanations.
- Expected false-positive sensitivity.
- Required validation suite and result references.
- Approval state, approver and timestamp.
- Version and supersedes relationship.

## 7. Do not confuse model confidence with security confidence

A model's self-reported certainty is not validation evidence. Production confidence should be based on threat-source reliability, observed attack evidence, reproducible tests, rule specificity, false-positive measurement, compatibility and operational risk.

## 8. Learning loop

The source proposes collecting true positives, false positives, bypass attempts and performance impact after deployment, then storing feedback for future retrieval/prompt improvement. Do not fine-tune prompts or models automatically from unreviewed customer telemetry. Validate and approve feedback datasets, remove tenant-identifying details and protect against poisoning.

## 9. Success measures

Track candidate acceptance, validation pass rate, measured false-positive rate, regression rate, rule effectiveness after rollout, rollback frequency, analyst review time and performance impact. Do not optimize only for number of generated rules.
