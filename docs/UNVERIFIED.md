# Open evidence and release gates

| Open question | Evidence required to close it | Earliest affected gate |
| --- | --- | --- |
| Which mail product and surfaces can an authorized responder access? | Record the hPanel product label, authorized operator privileges, action and access views, retention, timestamp conventions and current-configuration inspection method. Store real account evidence in the private operational system. | Live first-party intake |
| Can a specific removal be verified from that surface? | Fresh authorized inspection of the correct mailbox, exact destination match, complete listing, collection time after the action, and traceable evidence. Determine how to detect partial results. | Live first-party verification |
| Can records be imported programmatically? | Official supported interface and entitlement, stable source key or reviewed manual import identity, scope, revision, pagination and rate-limit semantics. | First live adapter |
| Who may delegate which actions and for how long? | Founder-approved named staff, explicit scope, limits, expiry and independent recovery. Define authorized grant administration before enabling writes. | Staff access |
| How will origin and identity be enforced? | Select a Linux origin. Verify Cloudflare account and explicit operator restrictions, security-key enrollment and recovery, token validation and rotation, exact-origin write protection, private ingress and offboarding. | Staging and production |
| Does the application satisfy BZ-001 through its normal entry points? | Implement and run the Rust/Axum API, static Next.js shell, scoped worker and exports with synthetic evidence and AI disabled. Include concurrency, evidence revisions, idempotency, handoff and genuine recurrence. | First vertical slice |
| Can the service recover safely? | Encrypted backup, tested point-in-time restoration into isolation, reconciliation of revoked grants, deletions and ambiguous delivery, measured recovery objectives. | Operations |
| What live evidence is allowed in storage or exports? | Approved per-source policies, encryption and key custody, evidence retrieval rules, retention, deletion ledger and export redaction tests. | Live intake and production |
| What is the production repository and release policy? | Confirm a private operational location, publication and licensing decision, secret handling and review of release contents. Public review authorization covers this synthetic Phase 0 branch. | Production packaging |

**Observed here.** The named repository was public and contained one tracked README at the baseline. The local native database gate and synthetic fixture results are recorded in the [Phase 0 report](phase-0-report.md).
