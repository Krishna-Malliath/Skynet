# Android Mobile Security Agent — Product and Engineering Specification

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Product role

The Android agent is a VPN-based traffic metadata inspection and protection client. It feeds distributed intelligence while applying local DNS protection. It is not designed to decrypt HTTPS payloads or act as a full packet-content inspection proxy.

## 2. Source technology stack

- Kotlin.
- Android `VpnService`.
- Jetpack Compose and Material 3.
- MVVM + Clean Architecture.
- Foreground service and WorkManager.
- Room local database.
- Retrofit + OkHttp + Kotlin Coroutines.
- Hilt dependency injection.
- Firebase Cloud Messaging for notifications.
- Firebase Crashlytics for crash diagnostics.

## 3. Modules

```text
app/
  core/data/          # repositories and data sources
  core/domain/        # entities and use cases
  core/presentation/  # ViewModels
  vpn/                # VPN service, TUN reader, DNS and TLS metadata parsers
  threat/             # local threat cache, sync worker, evaluator
  network/            # Cloud Brain API client, telemetry and auth
  ui/home/            # protection status
  ui/threats/         # threat log
  ui/network/         # network information
  ui/settings/        # settings and privacy
  ui/onboarding/      # first-run setup
  notification/       # security alerts
```

## 4. Data visible to the agent

The source states that, without root, the agent can inspect DNS queries, HTTPS destination IP addresses, TLS ClientHello SNI, ports, protocols and connection frequency/volume patterns. It explicitly excludes HTTPS payload content.

Treat SNI availability as conditional: modern encrypted ClientHello/ECH, protocol variations and OS/network behavior can limit visibility. The source does not resolve these cases; document observed coverage and never promise domain visibility for every encrypted connection.

## 5. Core workflows

### Onboarding

1. Explain what network metadata is inspected and what is not inspected.
2. Explain Android's VPN permission and that only one active VPN is normally available to a user profile.
3. Authenticate user/device and register the mobile sensor.
4. Request VPN permission with clear consent.
5. Download an initial signed threat cache/configuration.
6. Start local protection and display real protection state.
7. Provide an immediate pause/stop control and explain its consequences.

### DNS protection

- Check local threat cache first.
- If needed and permitted by privacy/settings, query the Cloud Brain.
- Classify malicious, phishing or C2 domains for block; suspicious domains for warning; otherwise allow, following policy.
- Use secure upstream DNS/DoH as configured.
- Cache results with expiry and provenance.
- Preserve safe forwarding when cloud connectivity is unavailable, according to user-selected fail-open/fail-closed policy (OPEN).

### TLS metadata inspection

Parse SNI from ClientHello only where available. Do not perform TLS MITM or install a custom CA as part of this design. Forward non-blocked traffic without modifying encrypted application payloads.

### Telemetry

Batch metadata events. Minimize data; do not upload full payloads. Include sensor identity, timestamp, event type and outcome. Apply retry/backoff and local queue bounds.

## 6. Mobile screens

- Home: protection enabled/paused, VPN state, last sync, current network, recent warnings.
- Threats: time, domain/indicator, category, severity, decision, source and explanation.
- Network: DNS mode, local connection summary, privacy details.
- Settings: protection policy, notification settings, data sharing consent, diagnostics export, account/device controls.
- Onboarding: consent, VPN permission, sign-in and sensor registration.

## 7. Security and privacy

- Store tokens in Android Keystore-backed storage.
- Use certificate-validated TLS; define pinning only with a key-rotation and recovery plan.
- Protect local database and backups according to data sensitivity.
- Avoid collecting full URLs or identifiers unless justified and consented.
- Provide clear opt-in for cross-customer intelligence sharing.
- Do not log raw DNS contents or authentication headers to crash reports.
- Require signed policy/blocklist updates and anti-replay checks (PROPOSED).

## 8. Engineering and release concerns

Test VPN lifecycle across process death, reboot, network handoff, captive portals, airplane mode, dual-stack IPv4/IPv6, battery saver, OEM background restrictions and competing VPN apps. Define minimum Android API, supported devices, app-store policy review and privacy disclosures (OPEN).

The source's illustrative `VpnService` pseudocode is conceptual; it must not be used as production packet-forwarding code without a complete networking implementation and device testing.
