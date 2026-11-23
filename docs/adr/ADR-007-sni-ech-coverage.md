# ADR-007: SNI/ECH visibility, coverage definition and disclosure

Status: Accepted (owner sign-off pending). Addresses R-07 as a definition and a rule; no coverage has been measured. "Decided" is not "verified".

## Context
SNI-based inspection of the TLS ClientHello can be reduced by Encrypted ClientHello (ECH), DoH/DoT and QUIC. Coverage claims that ignore this would be misleading.

## Decision
What is and is not inspectable:
- WAF node (web/server protection): the WAF terminates TLS for the protected site, so it sees plaintext HTTP (method, path, headers, body). This is NOT affected by ECH, because ECH hides the server name from on-path observers, not from the server that holds the certificate.
- SNI/host-based DNS or host decisions (`dns_block` rules, any on-path SNI reading): only a supplement. They see nothing when ECH is used, when DNS is encrypted and not under our control, or for traffic that is not routed through a component we run. They are never the sole control behind a claim.
- No traffic outside the protected assets' own ingress is inspected, and Android protection is out of scope (ADR-006).

Coverage metric (to be implemented when events carry a host/SNI field): for a window and org, `coverage(type) = events of type with a populated host/SNI field / all events of that type`, reported per event type (`http_request`, `dns`, `tls_handshake`) and per asset. Report the number, the window and the sample size.

Disclosure text for customers (draft): "SKYNET inspects HTTP traffic that reaches your protected sites after TLS is terminated at the SKYNET WAF. Domain/SNI based blocking is best effort: it cannot see destinations hidden by Encrypted ClientHello or encrypted DNS. SKYNET does not inspect traffic that does not pass through your SKYNET WAF."

Rule: no coverage claim (marketing, UI, reports, sales) beyond a number measured by the metric above for that customer or a stated test fleet; unmeasured means "not claimed".

## Alternatives
1. Claim "full TLS visibility": false under ECH. Rejected.
2. Block ECH (strip ECH config via DNS): intrusive, breaks clients, not our traffic to alter. Rejected for v1.
3. Terminate TLS everywhere: only possible for assets we front (that is the WAF case).

## Consequences
Honest scope. Dashboard cannot show a coverage percentage until the host field exists.

## What changed in code/tests
Nothing. I checked the option of a `coverage` object on `/dashboard/overview`: `attack_events` has `destination_url` (path only, host is stripped) and no host/SNI column, and the sensor schema (`EventIn`) has no such field, so there is nothing to count. Implementing it would need a model field, a migration and a sensor contract change, which is more than the small, safe change the task allowed. Documented as future.

## What stays open
Host/SNI field in the event contract and migration; the metric endpoint; measurement; legal review of the disclosure text; owner sign-off.
