# SKYNET WAF Node, Python Agent and Customer-Side Installation

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Purpose

A SKYNET WAF node is installed in customer infrastructure in front of a protected web application. The architecture uses NGINX as reverse proxy, ModSecurity v3 with OWASP CRS and custom SKYNET rules, and a Python sidecar/agent for supporting functions and Cloud Brain communication.

## 2. Source-defined functions

- Request filtering through ModSecurity/OWASP CRS and custom rules.
- Rate limiting backed by Redis.
- Bot detection.
- Threat-intelligence lookups.
- IP reputation checks.
- Telemetry reporting to Cloud Brain.
- Rule polling approximately every 60 seconds in the source example.
- Telemetry reporting approximately every 10 seconds in the source example.
- Local rule/blocklist cache.
- Local management API.

Polling/reporting intervals are architecture examples and must be configurable and benchmarked before production.

## 3. Node layout in source

```text
Customer server
  /etc/nginx/
    nginx.conf
    modsecurity/modsecurity.conf
    modsecurity/crs/
    modsecurity/skynet/
    sites-enabled/
  /opt/skynet/
    agent/agent.py
    agent/rule_sync.py
    agent/telemetry.py
    cache/
  /var/log/skynet/
```

## 4. Installation lifecycle

1. Verify supported operating system, kernel, network, ports and existing web server configuration.
2. Authenticate organization and create/authorize an asset registration.
3. Install pinned, verified NGINX/ModSecurity/CRS and SKYNET agent packages/images.
4. Create least-privilege service account and file permissions.
5. Configure NGINX and ModSecurity using generated, validated configuration.
6. Run local syntax checks and a safe health test.
7. Register the node and establish a unique revocable sensor identity.
8. Fetch and verify initial signed baseline rules.
9. Start the agent and enable telemetry.
10. Confirm node heartbeat, request path and dashboard state.

## 5. Request decision path

The conceptual agent example checks IP reputation, evaluates dynamic rules, reports detections, applies rate limiting and reports clean requests for baseline learning. The exact interception/hook between NGINX/ModSecurity and the Python agent is not defined. This is a critical OPEN design item.

Do not put a network round-trip to the Cloud Brain in the synchronous request path unless latency, timeout, outage and fail-open/fail-closed behavior are deliberately specified. Local cached decisions should be available for resilience.

## 6. Rule synchronization

- Poll or receive update notification.
- Download a signed bundle over authenticated TLS.
- Verify Ed25519 signature, target compatibility, sequence/version, expiry and revocation state.
- Stage rules in a temporary location.
- Run ModSecurity/NGINX syntax validation and local regression smoke tests.
- Atomically activate the new bundle where supported.
- Verify worker health and response behavior.
- Report applied version and diagnostics.
- Roll back locally if activation fails or health thresholds are breached.

## 7. Customer safety

- Preserve backups of customer config before installation and upgrades.
- Detect conflicting reverse proxies or existing WAFs.
- Never overwrite customer configuration silently.
- Provide dry-run and uninstall paths.
- Restrict local agent management API to localhost or a protected socket by default.
- Avoid storing customer application secrets in the agent.
- Provide a local emergency disable/bypass procedure that is audited where possible.

## 8. Supported deployment matrix (OPEN)

Define and test operating systems, architectures, NGINX/ModSecurity versions, container runtime support, cloud providers, Kubernetes ingress compatibility, reverse-proxy modes, TLS termination arrangements and customer-managed versus SKYNET-managed updates.
