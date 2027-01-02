# Stage 6 — Verify, Refine and Decide Deployment

## 6.1 Verification table

The results below are design-time tabletop or prototype results, not operational evidence. A “Pass” means the
specified response was testable on paper or in the offline prototype. “Not run live” means production telemetry,
clinical systems, vendor access and external feeds were not available.

| Requirement ID | Test condition | Test / expected result | Status | Evidence required for pilot |
|---|---|---|---|---|
| AR-05, PIR-4 | **Normal:** Simulate repeated patient-portal scans without service degradation | Correlate WAF and access telemetry, assign to the portal owner, and create a scoped observation. Do not block broadly based on scanning alone. | **Walkthrough pass** | Sanitized alert, ticket, analyst note, WAF sample, latency baseline |
| AR-01–AR-04, PIR-1, PIR-3 | **Emergency:** A relevant ransomware advisory appears for the legacy PACS host | Triage as P1, verify PACS product/version and local exposure, notify clinical engineering, and approve the least disruptive mitigation. Confirm reporting clock and downtime procedure. | **Conditional pass** | Advisory, asset/version evidence, exposure record, clinical approval, rollback and restore records |
| AR-06, AR-08, AR-09, PIR-2, PIR-5 | **Simultaneous:** Phishing surge coincides with a scheduled vendor-support session | Prioritize by patient impact, validate both campaign and vendor ticket/session, constrain suspicious access, preserve logs, and follow the incident escalation roster. | **Partial** | Exercise timeline, queue backlog, contact-tree result, access logs, response times |
| AR-07, TR-03 | **Failure:** Intelligence parser fails or receives malformed indicators | Fail safely: reject the input, log the failure, retain TLP/source metadata, and use the manual advisory process. Never isolate or patch an IoMT or clinical system automatically. | **Pass — prototype behavior** | 10-test unit run, parser logs, fallback ticket, clinical-system health record |
| AR-11, AR-01–AR-04 | **Recovery:** Restore representative HIS/PACS/pharmacy services and reconcile records | Restore within approved RTO/RPO, verify backup integrity and transaction/image/order reconciliation, and obtain clinical-owner sign-off. | **Fail — evidence gap** | Timed restore, immutable-backup proof, reconciliation report, clinical sign-off |
| Legal escalation, PIR-3 | **Emergency/failure:** Suspected reportable incident occurs after hours | Record the discovery timestamp and evidence, activate the named incident manager, and complete the legal/privacy/CERT-In escalation decision within the applicable reporting clock. | **Partial** | Tested call tree, timestamped decision log, notification checklist, contact acknowledgment |
| Threat register and scoring | **Normal:** Validate sorted threat scoring and indicator aging | The prototype scores 1–25 risk values correctly, rejects invalid inputs, sorts TR-01 first, holds future or untrusted indicators, and expires stale indicators. | **Pass — 10/10 tests** | Unit-test log and a sample triage result |

## 6.2 Evidence-based improvements

1. **Complete clinical recovery verification.** Assign IT operations, HIS/PACS/pharmacy owners and clinical engineering
   to restore representative services. Record RTO, RPO, immutability, reconciliation and clinical sign-off. A production
   pilot must not expand until any missed target is redesigned or its exception is formally approved.
2. **Test workload and after-hours escalation concurrently.** Run a timed exercise combining phishing, vendor-session
   abuse and at least one portal or PACS alert. If P1 actions cannot be started within the target or evidence collection
   cannot be maintained, add on-call support or narrow the initial service scope.

## 6.3 Standards mapping

| Reference | Application in this design | Compliance status and evidence needed |
|---|---|---|
| ISO/IEC 27001:2022 Annex A 5.7 | PIRs, internal/external collection, processing, analysis, tailored dissemination and feedback support threat-intelligence risk treatment. | **Guidance applied; certification not demonstrated.** Requires an approved policy, information-source register, product and risk-ticket evidence, management review and documented effectiveness. |
| NIST CSF 2.0 | **GOVERN:** decision ownership and vendor oversight. **IDENTIFY:** asset and threat register. **PROTECT:** segmentation, MFA, access control and backup. **DETECT:** telemetry and alert analysis. **RESPOND:** containment, reporting and communication. **RECOVER:** restoration and improvement. | **Alignment assessed; implementation not demonstrated.** Requires current/target profiles, owner assignments, measured outcomes and incident/recovery records. |
| NIST SP 800-150 | TLP rules, trusted peer/community sharing, source handling, indicator sanitization and collection/feedback workflows implement sharing principles. | **Guidance applied; compliance not claimed.** Requires a sharing agreement, recipient controls, exchange examples, retention and trust records. |

## 6.4 SDG evaluation

| SDG | Action | Measured indicator |
|---|---|---|
| SDG 3 — Good Health and Well-being | Exercise safe downtime and recovery for HIS, pharmacy, laboratory, PACS and IoMT with clinical owners. | Percentage of scheduled critical-service recovery exercises meeting approved RTO/RPO with clinical sign-off; target ≥90% within 12 months. |
| SDG 9 — Industry, Innovation and Infrastructure | Segment clinical, IoMT and vendor paths; rank and remediate exposure for critical assets. | Percentage of critical assets with a named owner, current exposure status and tested segmentation/mitigation; target ≥95% within 12 months. |
| SDG 16 — Peace, Justice and Strong Institutions | Record incident decisions and reporting escalation; minimize patient data in shared intelligence. | Percentage of reportable-incident exercises meeting the applicable reporting timeline with documented accountable decisions; target 100% annually. |

## 6.5 Final deployment decision

**NO for unrestricted go-live; YES for a bounded, approval-gated pilot after prerequisites.**

This decision is supported by the Stage 1 threat and CIA requirements, Stage 2 tactical build-first priorities,
Stage 3 owned lifecycle and protected sharing, Stage 4 phishing-to-ransomware analysis, and Stage 5 preventive,
detective and responsive controls. The remaining blockers are evidence gaps: no production restore test, no
concurrent-event workload measurement, no named and tested after-hours roster, and no verified asset/vendor
inventory.

The pilot must remain read-only for indicators and advisory-based until owner approval, alert-quality review,
rollback testing and recovery evidence exist. This limits immediate cost and analyst workload while avoiding
automatic action that could reduce clinical availability.
