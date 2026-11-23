# ADR-006: Android VPN packet engine is descoped from v1

Status: Deferred by decision (owner sign-off required). Addresses R-06 by descoping; nothing is built or verified.

## Context
The Android section of the architecture is conceptual pseudocode for a VPN-service packet engine. Incorrect forwarding or privacy behaviour (leaks, broken connectivity, battery drain, handling of user traffic) would harm users and cannot be validated from pseudocode.

## Decision
- The Android VPN/packet engine is NOT part of v1 and nothing is built for it.
- No product, UI, website, sales or documentation text may claim Android protection, VPN filtering, DNS filtering or "protected device" status until every requirement below is met and signed off.
- Android assets may still exist as a record type (`asset_type=mobile_agent`) for inventory only; it carries no protection claim.

## Requirements before ANY Android protection claim
1. Packet engine design: TUN read/write loop, IPv4/IPv6, TCP/UDP/ICMP forwarding, DNS handling, MTU/fragmentation, per-app routing, fail-open vs fail-closed policy, IPv6 and DoH/DoT/ECH handling (see ADR-007), reconnection and network switching.
2. Device matrix: Android versions and OEM builds (battery managers), tested on real devices, with a pass/fail table.
3. Privacy review: what leaves the device, retention, consent screens, Play Store data-safety and VPN-policy compliance, local-only processing where possible.
4. Battery and performance tests: measured drain and latency overhead on the device matrix, with thresholds.
5. Leak tests: DNS/IPv6/WebRTC leak tests and fail behaviour when the service is killed.
6. Security review of the device credential and enrolment flow (device JWT, org key; see ADR-004).

## Alternatives
1. Build from the pseudocode: rejected, unverifiable and risky.
2. DNS-only (Private DNS / DoH profile) instead of a VPN: simpler, a candidate for a later ADR; still needs the privacy review.
3. Ship a claim "beta": rejected, claims must follow measured evidence.

## Consequences
v1 is web/WAF/server protection only. Roadmap items for Android move to a later phase.

## What changed in code/tests
Nothing.

## What stays open
Everything above, plus the owner's explicit sign-off of the descoping.
