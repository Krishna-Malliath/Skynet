# Customer Lifecycle, Onboarding, Billing and Entitlements

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Customer lifecycle

The source establishes organization plans (free, pro, enterprise), account users, asset registration, settings, team management and billing. Phase 1 names Stripe as the billing integration. The full commercial operations model remains to be designed.

Recommended customer lifecycle:

`prospect → signup → organization created → verification → first admin/MFA → plan/entitlement assigned → asset registered → WAF installed → telemetry verified → first rule workflow → active customer → renewal/upgrade/downgrade → suspension/cancellation → data export/deletion`.

## 2. Onboarding workflow

1. Create organization and verify ownership/contact channel.
2. Create first organization admin and enforce MFA.
3. Explain the platform's scope, telemetry collection and privacy policy.
4. Select plan and show limits/entitlements.
5. Register protected website/server/API asset.
6. Generate short-lived enrollment token.
7. Install and register WAF node.
8. Verify heartbeat, rule sync and telemetry receipt.
9. Run a safe baseline test and show the dashboard.
10. Explain alert response, deployment approval and rollback controls.

Mobile onboarding is a separate consent-first flow in the Android specification.

## 3. Plans and entitlements

Source draft pricing/limits:

| Plan | Source example |
|---|---|
| Free | 1 website, basic rules, community intelligence |
| Pro | 5 websites, AI rules, advanced intelligence; $29/month example |
| Business | 25 websites, priority support; $99/month example |
| Enterprise | Team/unlimited-oriented offer; $299/month example in Phase 2 |

These are illustrative product hypotheses, not approved pricing. Validate costs and customer research before publishing.

Define entitlements as data-driven capabilities: max assets, users, event retention, feed access, AI generations, reports, mobile seats, API rate limits, integrations, support tier, SSO and deployment features. Enforce entitlements server-side and log changes.

## 4. Billing lifecycle

- Checkout and payment provider redirect/hosted flow.
- Webhook signature validation and idempotent event handling.
- Subscription creation/update/cancellation.
- Invoice/payment state synchronization.
- Grace period and failed-payment behavior.
- Proration, refunds and credits.
- Tax/VAT/GST and regional currency treatment.
- Plan migration and entitlement update.
- Cancellation, export and deletion process.

Do not store payment-card numbers or CVC in SKYNET. Use the payment provider's hosted or tokenized payment mechanism.

## 5. Billing administration

Tenant admins can view plan, usage, invoices and payment state. Platform finance/support roles can resolve billing issues with separate permissions and audit. Billing access must not grant access to security telemetry.

## 6. Usage metering

Define authoritative usage events and aggregation for protected assets, event volume, AI generation, mobile seats, storage, retention and reports. Ensure retries do not double-charge. Make usage visible before limits are reached.

## 7. Cancellation and offboarding

Define immediate versus end-of-period suspension, WAF behavior after subscription lapse, local rule retention, key revocation, sensor deregistration, data export, deletion timelines and backup expiry. Never abruptly remove protection from a customer node without an explicit product and contract policy.
