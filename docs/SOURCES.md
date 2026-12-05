# Breach Desk source registry · policy v0.1

Policy review date is 2026-12-04. This registry records project decisions. A provider’s published help page describes a capability. Account entitlement, permitted purpose, data retention and disclosure rights require separate evidence. A pending decision disables the relevant operation.

## Permitted operations

| Source | Lookup and display | Retention and caching | Export and redistribution | Scope and recheck |
| --- | --- | --- | --- | --- |
| BZ-001 synthetic fixture | Read and display repository-generated samples locally | Keep synthetic manifest in Git. Discard the test database after each run. | Synthetic manifest, generated technical timeline and redacted executive brief on the public review branch. The runtime checks per-source export rights. | Offline test purpose. Fixture snapshots define a comparable recheck of the same mailbox and rule. |
| Native Hostinger Email | Live lookup and display pending verified product, grant and approved manual intake | Retention and cache policy pending | Export and redistribution pending | Explicitly authorized assets only. Verify the accessible current-configuration surface, timestamp and completeness manually. |
| Titan | Generic manual evidence path proposed. Live lookup and display pending product review. | Pending | Pending | Verify capabilities and recheck surface independently for Titan. |
| Have I Been Pwned | Disabled, purpose and plan review pending | Disabled | Disabled | Recheck capability pending product and entitlement review. |
| LeakCheck Public | Disabled, metadata candidate for a later phase | Disabled | Disabled | Validate rate limits, precision, attribution and rights before designing a recheck. |
| XposedOrNot | Disabled, commercial-use approval pending | Disabled | Disabled | Recheck eligibility pending rights review. |
| Hudson Rock | Disabled, contract review pending | Disabled | Disabled | Recheck eligibility pending contract and supported surface. |
| ProxyNova / COMB | Excluded from acquisition and display | Excluded | Excluded | Outside approved purpose. |

The sole approved plan is offline synthetic development and review. Attribution for test records identifies the fixture, collection surface, evidence reference and collection time. Live providers have no approved plan or attribution template in this phase. Before enabling a live operation, record its source-policy version, approving authority, allowed purpose and plan, attribution text and link, cache lifetime, retention period, permitted recipients, and a review or expiry date.

## Evidence examined

**Verified from public documentation.** Native Hostinger Email action logs can show forwarder creation, action details and status. The access logs show mailbox access context such as time, IP, status and protocol. The project has not inspected an operator account. Native product availability, time zone, privileges, stable event identity, export and current-rule inspection remain account-specific questions. [Hostinger action logs](https://www.hostinger.com/support/5996075-how-to-check-action-logs-for-hostinger-email/) · [Hostinger access logs](https://www.hostinger.com/support/5760253-how-to-check-the-access-logs-for-hostinger-email/)

**Designed for the pilot.** Manual intake will record what an analyst collected on an authorized provider surface, preserving source and collection times, scope, completeness and evidence reference. A successful login supplies context. A fresh complete inspection after removal can establish absence of the specified rule on that surface. Delivery of messages requires its own evidence.

**Observed in Phase 1.** Synthetic records exercised the reviewed-manual intake identity and the authorized, human-collected configuration check. The acceptance package includes actual browser downloads from this run. Live collection and retention still require per-source approval. [Acceptance evidence](phase-1-report.md)

The handoff identifies these starting points for later contract review. No entitlement or reuse right has been verified for these providers. [HIBP terms](https://haveibeenpwned.com/TermsOfUse) · [LeakCheck documentation](https://docs.leakcheck.io/overview) · [XposedOrNot terms](https://xposedornot.com/terms) · [Hudson Rock terms](https://www.hudsonrock.com/tos)

## Separate consumer portal

The static consumer portal links directly to Have I Been Pwned for email breach checks and enrollments. It sends a five-character hash prefix to the freely available Pwned Passwords range endpoint only when the user requests a password check. Suffix matching stays in the browser and the site does not retain the result or republish any provider records. Staff Desk provider permissions above continue to apply to its operational data. [Consumer data handling](consumer-portal.md) · [Public Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords)
