# Quality Engineering, Test Strategy and Acceptance

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Testing objectives

SKYNET must prove both that it detects intended threats and that it does not disrupt legitimate customer traffic. Quality gates must cover software correctness, security, privacy, resilience, performance and operational recoverability.

## 2. Test layers

### Unit tests

Test domain logic, validation, normalization, confidence scoring, permissions, rule state transitions, parsers, serializers, cache behavior and error handling.

### Integration tests

Test FastAPI with PostgreSQL/Redis, Celery jobs, Redis Streams consumers, external provider adapters using fixtures, MinIO/S3-compatible artifact handling, Vault integration and signed bundle generation/verification.

### Contract tests

Validate REST/OpenAPI, websocket event schemas, sensor event payloads, rule-bundle schema and internal stream event compatibility.

### End-to-end tests

Cover organization onboarding, user authentication/MFA, asset registration, WAF telemetry, IOC lookup, CVE ingestion, correlation, candidate generation, validation, approval, canary deployment, agent acknowledgement, rollback and report export.

### Security tests

Test authentication, authorization, IDOR, tenant isolation, SSRF, injection, secret exposure, unsafe deserialization, prompt injection, signature verification, replay and privilege escalation.

### WAF efficacy tests

Maintain two curated corpora:
- Known-good requests representing legitimate applications and edge cases.
- Known-bad requests representing supported attack classes.

Measure false-positive and true-positive rates by rule, application profile and engine version. Record sample size and corpus version.

### Mobile tests

Test VPN start/stop, Android process recreation, DNS parsing, local cache, offline behavior, network transitions, IPv4/IPv6, encrypted ClientHello visibility limits, battery consumption, notification behavior and privacy disclosure.

## 3. Test environments and data

Use synthetic or sanitized fixtures. Never copy live customer payloads into ordinary development tests. Keep a separate restricted process for approved security regression samples. Label test data by source, expected result and allowed use.

## 4. Test automation tools

The exact tool choices are OPEN. Candidate tool categories include pytest and coverage for Python, Playwright for web workflows, Android instrumented/unit tests for Kotlin, Semgrep for SAST, dependency/container scanners and OWASP ZAP against authorized staging.

## 5. Release gates

A release must not pass if:
- critical or high security findings remain without documented accepted risk;
- tenant isolation or privilege tests fail;
- migration tests fail;
- rule signature verification can be bypassed;
- production deployment rollback is untested;
- critical user workflows are broken;
- observability and alerting are absent for new critical paths.

## 6. Defect management

Classify by severity, affected version, exploitability, customer impact, data impact, workaround, owner and target fix. Link incidents and vulnerabilities to root-cause analysis and regression tests.
