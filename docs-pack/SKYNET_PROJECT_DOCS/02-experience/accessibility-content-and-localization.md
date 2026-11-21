# Accessibility, Content Design and Localization

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Purpose

Security products must communicate risk clearly. A confusing warning can cause an operator to deploy the wrong rule, ignore a real threat or misunderstand the protection status. Content quality is therefore a safety and security requirement.

## 2. Content rules

- Separate facts, inferences, recommendations and actions.
- Attribute threat information to its source and show observation time.
- Explain confidence in plain language and expose the contributing evidence.
- Distinguish “detected”, “blocked”, “challenged”, “allowed”, “suspected” and “confirmed”.
- Do not use “protected” as an absolute claim; state what component and coverage period the status represents.
- Explain AI-generated summaries and rules as machine-generated outputs.
- Show the reason, scope and reversibility of high-impact actions.
- Provide actionable error messages without revealing secrets or internal stack traces.

## 3. Accessibility

**OPEN:** formal target not selected in the source. **PROPOSED:** WCAG 2.2 AA for the web dashboard and accessible Android controls.

Requirements include keyboard navigation, focus visibility, semantic headings, screen-reader names, high contrast, scalable text, reduced motion, accessible tables, chart summaries and non-color status indicators.

## 4. Localization

The source does not specify languages or regional formatting. Define supported locales, date/time zone behavior, number formats, language fallback, translated security terminology and whether reports must preserve source-language evidence. Store timestamps in UTC and render in the user's chosen timezone (PROPOSED).

## 5. UX copy examples

Prefer: “Rule validation passed 4 of 5 checks. Performance impact remains unmeasured.”
Avoid: “Rule is safe.”

Prefer: “Agent last reported 18 minutes ago. Current deployment status is unknown.”
Avoid: “Agent is protected.”

Prefer: “This change will apply rule SKYNET-100042 to 12 production nodes.”
Avoid: “Deploy now?”
