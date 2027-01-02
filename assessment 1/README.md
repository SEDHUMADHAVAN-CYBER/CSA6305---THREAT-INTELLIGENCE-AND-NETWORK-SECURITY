# Threat Intelligence-Driven Network Security Programme for a Multi-Specialty Hospital

**Course:** CSA63 – Threat Intelligence and Network Security
**Course outcome:** CO1 – Interpret security principles, network threats, and threat intelligence by designing an intelligence-driven security programme
**Assessment:** Individual, open-ended analysis and design | **Maximum:** 100 marks
**Student:** Sedhu Madhavan | **Registration number:** 192471037

**PDF submission:** [CSA6305 Threat Intelligence Assessment](CSA6305-Threat-Intelligence-Assessment-Sedhu-Madhavan.pdf)

**Stage 6 deliverable:** [Verify, Refine and Decide Deployment](STAGE-6-VERIFICATION.md)

> **Scope and assumptions.** This is a proposed design for the supplied 600-bed hospital scenario, not an audit of a real hospital. No asset inventory, architecture diagrams, incident records, vendor contracts, or control-test evidence were supplied. Targets below are proposed service objectives to be approved with clinical owners and validated against current baselines. Do not treat the illustrative verification walkthrough as evidence of production readiness or regulatory compliance. Legal applicability and commencement dates must be checked with hospital counsel at implementation.

## Executive decision

**NO – do not approve unrestricted production go-live yet.** Approve a bounded, non-disruptive pilot after the prerequisites in Stage 6 are assigned and funded. The design prioritizes clinical availability and medication/data integrity, starts with a small tactical exposure-prioritization product, and uses an in-house analysis workflow supported by trusted sharing communities rather than a costly stand-alone feed. A pilot can proceed once the hospital validates asset ownership, clinical change controls, incident escalation, and safe rollback in tabletop and technical tests.

## Runnable prototype

The accompanying `threat_intel_cli.py` demonstrates two assessment workflows using only the Python standard library: likelihood × impact threat scoring and source/confidence/expiry-aware indicator triage. The prototype is offline and advisory: it never contacts external systems, blocks an indicator, patches a host, or changes clinical-device access. Sample indicators use documentation-only IP/domain values.

From the repository root, with Python 3.9 or newer:

```bash
python "assessment 1/threat_intel_cli.py" threats
python "assessment 1/threat_intel_cli.py" threats --zone DMZ
python "assessment 1/threat_intel_cli.py" score --likelihood 4 --impact 5
python "assessment 1/threat_intel_cli.py" triage "assessment 1/data/sample_indicators.json" --now 2026-06-01T00:00:00Z
python -B -m unittest discover -s "assessment 1/tests" -v
```

The triage result is `REVIEW_REQUIRED`, `HOLD`, or `EXPIRED`; even a high-quality, relevant indicator still requires an owner-approved decision. Input validation rejects unsupported indicators, unknown asset IDs, invalid grades, and timestamps without a timezone. The fixture and in-memory asset IDs are illustrative and must be replaced with an approved asset inventory before operational use.

## 1. Security requirements and threat profile

### 1.1 Assumptions and service objectives

1. HIS, PACS, laboratory, pharmacy, patient portal, e-mail, network services, and IoMT are business-critical; clinical owners retain authority over safety-impacting changes.
2. The security team consists of a security lead, an analyst, and a network/security engineer. IT operations, clinical engineering, privacy/legal, and vendors are consulted but are not assumed to be dedicated security staff.
3. There is no 24×7 in-house SOC. The on-call incident manager and clinical command/continuity process provide after-hours escalation. No automated intelligence action may isolate or patch a medical device without clinical engineering approval.
4. Availability objectives are design targets, measured monthly at the service boundary; planned maintenance and measurement exclusions must be agreed with service owners. RTO is the maximum target time to restore service; RPO is the maximum target data loss.
5. “High” classification means sensitive health/personal data or a service whose compromise could affect care. Least privilege, encryption, immutable backups, and change management are baseline assumptions to be verified, not claims that controls already exist.

### 1.2 Asset–CIA requirements

| Requirement ID | Asset / classification | Confidentiality target | Integrity target | Availability, recovery and measurement target |
|---|---|---|---|---|
| AR-01 | HIS, patient identity and clinical records — **Restricted / critical** | Role-based access; MFA for privileged/remote access; encrypt data in transit and at rest; quarterly access review; log access to sensitive records | Record and order changes attributable to a user; audit trail retained per approved schedule; daily database integrity/backup verification; medication/order reconciliation after recovery | ≥99.9% monthly service availability; RTO ≤1 h, RPO ≤15 min; quarterly recovery test with clinical sign-off |
| AR-02 | Pharmacy and medication systems — **Restricted / safety-critical** | Limit access to authorized pharmacy and care roles; encrypt interfaces and backups | Preserve prescription, dispensing, and dose data; reconcile transactions after failover; integrity check before return to service | ≥99.9% monthly availability; RTO ≤1 h, RPO ≤15 min; manual downtime process available at all times |
| AR-03 | Laboratory system and results — **Restricted / safety-critical** | Role-based access and protected lab interfaces | Validate result-to-patient association; log corrections; reconcile queued results after recovery | ≥99.9% monthly availability; RTO ≤2 h, RPO ≤30 min |
| AR-04 | PACS and legacy workstation — **Restricted / critical** | Restrict image access to clinical roles; secure transfer and storage | Preserve image and patient association; validate image-store consistency after restore | ≥99.5% monthly availability; RTO ≤4 h, RPO ≤1 h; isolate legacy host by allowlisted flows and document compensating controls |
| AR-05 | Patient portal and DMZ services — **Confidential / high** | Minimize exposed patient data; TLS; rate-limited authenticated access; no direct path from DMZ to clinical networks | Validate identity, authorization, and transaction logging; protect portal changes with reviewed deployment | ≥99.9% monthly availability; RTO ≤2 h, RPO ≤15 min; external exposure and critical patch review at least weekly |
| AR-06 | Staff e-mail and identity — **Confidential / high** | MFA for privileged/remote access; phishing-resistant MFA for admins where supported; restrict mailbox access and external forwarding | Preserve mailbox/audit logs and identity changes; verify backup/configuration integrity | ≥99.9% monthly availability; RTO ≤4 h; retain security logs in accordance with approved policy and applicable directions |
| AR-07 | IoMT: infusion pumps and bedside monitors — **Restricted / safety-critical** | Device identity and network access controls; no guest or direct internet access; vendor access time-bound and approved | Clinical engineering validates firmware/configuration and device alarm behavior; retain approved configuration baseline | Clinical owner defines device-specific downtime limit; network containment must preserve safe local operation; validate recovery on representative device before rollout |
| AR-08 | Clinical VLANs and data-centre network — **Sensitive / critical** | Segment and restrict east-west access; admin MFA and privileged access logging | Configuration backups; review/approve rule changes; authenticated time sources | Network-core target ≥99.99% monthly availability; restore known-good configuration ≤1 h; quarterly restore test |
| AR-09 | Branch VPNs and vendor remote support — **Confidential / high** | MFA, named accounts, least privilege, approved source and time windows; no shared vendor accounts | Record session/user, ticket, and change; validate signed configuration and session logs | Disable access promptly on request or incident; restore branch connectivity ≤2 h; test failover without bypassing segmentation |
| AR-10 | Guest Wi-Fi — **Public / untrusted** | No access to patient, staff, management, or device networks | Prevent guest-originated changes to internal services; maintain controller configuration integrity | Internet-only service objective set by facilities; isolate guest traffic and verify isolation quarterly |
| AR-11 | Security telemetry, backups and incident evidence — **Restricted / critical** | Limit access to named responders; encrypt stored and transferred evidence | Hash/record evidence on collection; synchronize time; protect backups against modification/deletion | Security logs available to responders; immutable/isolated backup copy; restore critical services to agreed RTO/RPO in recovery exercise |

These objectives do not override clinical judgment. During an incident, service owners choose safe downtime procedures; security responders preserve evidence and contain risk without making unapproved changes to care devices.

### 1.3 Threat classification and prioritization

**Method:** Likelihood (L) and impact (I) each use a 1–5 scale: 1 = rare/minor, 3 = plausible/material, 5 = expected or severe. Impact is the highest credible effect across patient safety, confidentiality, integrity, availability, and legal/business consequences. Risk score = L × I: **Critical 20–25**, **High 12–19**, **Medium 6–11**, **Low 1–5**. Scores are initial design judgments, not measured frequencies. Re-score quarterly and after material incidents or changes.

Threat classes: **passive** observes or intercepts without changing data; **active** attempts to disrupt, modify, or fabricate. One threat can have multiple classes and CIA effects.

| Threat ID / rank | Zone and threat; class | Affected asset(s) | Threat category | CIA / impact | L×I |
|---|---|---|---|---|---:|
| TR-01 / 1 | Clinical VLAN / ransomware introduced through a phished staff identity and spreads to reachable clinical or data-centre systems; **active** | HIS, pharmacy, lab, PACS, shared services | Fabrication (phishing), modification and interruption | A: care records/services unavailable; I: records may be altered or recovery state uncertain; C: data may be exposed. Delayed care and medication/result errors are credible | 4×5=20 **Critical** |
| TR-02 / 2 | Vendor remote-support credential/session compromise; **active**, with possible **passive** observation | IoMT, PACS, clinical VLAN, branch systems | Interception, modification, interruption, fabrication | I/A: unsafe device configuration or service loss; C: patient/system data exposure; patient safety and third-party risk | 3×5=15 **High** |
| TR-03 / 3 | IoMT compromise or unsafe/unapproved firmware/configuration change; **active** | Infusion pumps, monitors, IoMT segment | Modification, interruption, fabrication | I/A: unreliable alarms or delivery/monitoring; possible direct patient harm; C: device data exposure | 3×5=15 **High** |
| TR-04 / 4 | Portal scanning followed by exploitation or denial of service; **active** | Patient portal, DMZ, identity/data services | Interruption, modification, fabrication; interception if data exposed | A: patient access unavailable; C/I: personal data or account/transaction integrity affected; privacy and trust impact | 4×4=16 **High** |
| TR-05 / 5 | Phishing, credential theft, mailbox abuse, or fraudulent billing instruction; **active** | E-mail, identity, administrative LAN, patient/billing data | Fabrication, interception, modification | C/I: data disclosure or fraudulent change; A: accounts disrupted; financial, privacy, and operational impact | 4×4=16 **High** |
| TR-06 / 6 | Lateral movement between guest, admin, clinical, and data-centre zones due to misconfiguration; **active** | Guest Wi-Fi, admin LAN, clinical VLANs, data centre | Interruption, modification, fabrication; interception | C/I/A across connected systems; broadens impact of a single foothold and can interrupt care | 3×5=15 **High** |
| TR-07 / 7 | Branch VPN interception or compromised branch endpoint; **passive and active** | Branch clinics, shared HIS/lab services | Interception, modification, interruption, fabrication | C: patient-data exposure; I/A: remote orders/results or clinical workflow altered/disrupted | 3×4=12 **High** |
| TR-08 / 8 | Legacy PACS workstation remains unpatched; exploitation or malware; **active** | PACS workstation and reachable imaging services | Modification, interruption, fabrication; possible interception | I/A: image review/diagnosis delay or untrusted image association; C: records exposure | 4×4=16 **High** |
| TR-09 / 9 | Passive capture of inadequately protected traffic or credentials on an untrusted segment; **passive** | Guest Wi-Fi, VPN, admin/clinical flows | Interception | C: credentials or patient information exposed; enables later active misuse | 3×4=12 **High** |
| TR-10 / 10 | Security telemetry, backups, or evidence tampered with or unavailable during response; **active** | Log platform, backup repositories, incident evidence | Modification, interruption, fabrication | I/A: recovery and investigation unreliable; compliance reporting may be delayed or incomplete | 3×4=12 **High** |

**Zone coverage:** DMZ—TR-04; e-mail/admin—TR-01, TR-05; clinical VLAN/data centre—TR-01, TR-06, TR-08, TR-10; IoMT—TR-02, TR-03; branch VPN/vendor access—TR-02, TR-07; guest Wi-Fi—TR-06, TR-09. Exposure must be confirmed by inventory and rule review rather than inferred from the scenario.

### 1.4 Safety, privacy and legal requirements

- **Patient safety and continuity:** downtime plans for HIS, medication, laboratory, imaging, and monitoring are clinical-owned and exercised. A security block, patch, or isolation action that could change device behavior requires clinical engineering/change approval and a safe rollback.
- **Privacy and accountability:** minimize patient data in intelligence products; prefer indicators and sanitized incident patterns over records or identifiers. Apply purpose limitation, access controls, retention, and documented disclosure decisions under the DPDP Act 2023 and applicable rules/commencement provisions as confirmed by counsel.
- **CERT-In:** maintain a named point of contact, accurate clock synchronization, and a documented triage/escalation path. CERT-In Directions of 28 April 2022 require specified cyber incidents to be reported within six hours of noticing them or being brought to notice and require ICT logs to be retained securely for a rolling 180 days within Indian jurisdiction. Counsel and the CERT-In point of contact must confirm current scope, reporting channel, and incident classification; intelligence collection does not delay reporting.
- **Privacy-preserving sharing:** incident notification is approved by the incident manager/privacy or legal lead; disclose the minimum necessary information through an approved channel. Preserve evidence and chain-of-custody records.

## 2. Intelligence requirements and products

### 2.1 Priority intelligence requirements (PIRs)

| PIR | Answerable question / time horizon | Consumer | Decision enabled | Priority / review |
|---|---|---|---|---|
| PIR-1 | Which currently exploited vulnerabilities affect the exposed portal, legacy PACS workstation, or reachable clinical infrastructure, and what safe mitigation exists? | CISO, network team, clinical engineering | Emergency change, segmentation/virtual patch, clinical-owner-approved remediation order | P1; daily during active exploitation, otherwise weekly |
| PIR-2 | What phishing lures, sender/domain patterns, and credential-abuse indicators are targeting healthcare staff or our organization? | SOC/IT, e-mail administrator, HR awareness lead | Quarantine messages, block confirmed senders/URLs, reset affected credentials, targeted awareness | P1; daily triage, weekly trend |
| PIR-3 | What ransomware behaviors and access paths are reported at comparable hospitals, and which of our controls or assets are exposed? | CISO, SOC, IT operations, board for material changes | Prioritize containment readiness, backup checks, identity hardening, and exercises | P1; weekly and immediately on relevant campaign |
| PIR-4 | Are portal scans routine reconnaissance or correlated with a known campaign, exploitation attempt, or service degradation? | SOC, network team, application owner | Tune rate limits/WAF/monitoring, preserve logs, escalate incident severity | P1; daily; real-time alert for service impact |
| PIR-5 | Which vendor accounts, support paths, and remote tools have access to clinical/IoMT zones, and what abuse indicators or access anomalies exist? | Clinical engineering, network team, procurement/vendor manager | Suspend or constrain a session, require reapproval, review contract/access | P1; before each access window and monthly review |
| PIR-6 | Which peer-hospital or sector incidents reveal defensive lessons that apply to our services without sharing personal or sensitive operational data? | CISO, board, continuity leads | Change risk posture, investment, or downtime exercise priorities | P2; monthly and event-driven |

### 2.2 Product types and industry applications

| Type | Hospital-specific product, format and contents | Audience / cadence | IT-industry application |
|---|---|---|---|
| **Strategic** – longer-horizon risk, capability, and investment implications; little raw indicator detail | Two-page **Healthcare Threat & Resilience Brief**: top trends, hospital exposure, patient-care/business implications, risk appetite and decisions required | Board/CISO; quarterly, plus material-event brief within one business day | Executive risk briefings, cyber-risk governance, security investment prioritization |
| **Tactical** – adversary methods, campaigns, vulnerabilities, and defensive patterns | **Clinical Exposure & Campaign Bulletin**: affected assets, CVE/exposure validation, exploit evidence, TTPs, confidence/source grades, safe mitigations, owner and due date; PDF/ ticket/dashboard | CISO, SOC, network team, clinical engineering; weekly, urgent addendum when needed | Vulnerability prioritization, threat-informed defense, control-gap management |
| **Operational** – near-term indicators and actions for active events | **Validated Indicator/Incident Note**: indicator, source, first/last seen, confidence, expiry, context, action, rollback and related detection; ticket/SIEM/e-mail-gateway change request | SOC and network team; event-driven, reviewed every shift/day during active incident | Phishing defence, SIEM/EDR detection, firewall/WAF rules, incident response |

### Design Decision 1 — build first: tactical exposure and campaign bulletin

Build the **tactical bulletin first**, with a narrow operational urgent-alert path for confirmed indicators. The known unpatched PACS workstation, repeated portal scans, and peer-hospital ransomware make exposure-based action more valuable than collecting a large undifferentiated feed. A weekly prioritized list can direct limited staff to assets that are both exposed and clinically important, while giving clinical engineering a controlled approval step.

| Option | Team effort / cost | Risk reduction and limitations | Decision |
|---|---|---|---|
| Strategic-first | Low technical processing burden; inexpensive | Useful for governance but too slow/granularly detached from active PACS and portal exposure | Defer as a quarterly derivative |
| Tactical-first | Moderate analyst effort; can use vendor advisories, CERT-In, public sources, and internal inventory | Directly prioritizes patch/mitigation and segmentation; depends on accurate asset/owner inventory | **Select**; weekly product plus urgent escalation |
| Operational-first as the only product | High ongoing validation and tuning burden | Fast action for active threats, but raw IOC churn and false positives can consume three-person team; indicators alone miss exposure and TTPs | Keep urgent workflow, not sole build-first product |

## 3. Threat intelligence lifecycle

### 3.1 Lifecycle and responsibilities

Roles: **SL** = security lead (programme owner and incident liaison); **IA** = intelligence analyst (collection, normalization, analysis); **NE** = network/security engineer (telemetry, validation, controlled deployment). **CISO** sets priorities and accepts residual risk; clinical engineering, IT service owners, privacy/legal, and vendors approve changes within their remit.

```mermaid
flowchart LR
    D[1. Direction & planning<br/>PIRs, owners, decisions] --> C[2. Collection<br/>internal + external sources]
    C --> P[3. Processing<br/>normalize, deduplicate, protect]
    P --> A[4. Analysis<br/>validate, score, relate to assets]
    A --> X[5. Dissemination<br/>products to named consumers]
    X --> F[6. Feedback<br/>utility, false positives, outcomes]
    F --> D
    A -->|urgent validated finding| X
    X -->|approved actions| K[Controls, tickets, briefings, incident response]
    K -->|telemetry and results| C
```

### 3.2 Phase plan

| Phase / target time | Owner | Inputs and tools | Method and outputs |
|---|---|---|---|
| Direction/planning — 30-minute weekly review; quarterly PIR refresh | SL; CISO approves priorities | PIR register, asset/owner inventory, incidents, clinical calendar, risk register | Assign question, decision owner, deadline, handling level, and success measure. Output: approved collection plan and PIR backlog. Reprioritize immediately for care-impacting events. |
| Collection — daily automated intake; weekly manual review | IA; NE supplies telemetry | Internal: e-mail gateway, SIEM/firewall/WAF/VPN alerts, asset/vulnerability inventory, service desk, vendor-access records, backup status. External: CERT-In advisories, vendor PSIRTs, trusted ISAC/peer sharing, reputable public reporting, carefully selected commercial/open feeds | Collect only sources mapped to PIRs; record source, time, provenance, permitted use, and TLP. No patient records collected for feed enrichment. Output: access-controlled raw queue. |
| Processing — same business day; urgent item within 1 hour of receipt | IA | Secure case/ticket workspace, parsers, approved TIP/SIEM or controlled spreadsheet if tooling is unavailable | Normalize timestamps to UTC, indicator type and canonical value, asset/CVE identifiers, source and TLP; deduplicate; validate syntax; enrich against owned asset inventory; attach expiry/retention. Quarantine malformed or unsafe content. Output: normalized, provenance-preserving records. |
| Analysis — P1 within 4 business hours; other items within 3 business days | IA with NE; service owner consulted | Normalized records, CMDB, exposure scans, logs, vulnerability data, source history | Assess relevance/exposure, source reliability and information credibility separately; correlate observations, consider alternative explanations, estimate impact/urgency, identify safe control and rollback. Output: confidence-rated finding, caveats, owner, recommended decision, and expiry. |
| Dissemination — urgent validated item immediately; routine weekly | SL approves high-impact; IA distributes | Standard templates, ticketing, SIEM/e-mail/WAF change process, board pack | Deliver the minimum required detail to named consumers. Strategic brief quarterly; tactical bulletin weekly; operational note event-driven. Record recipient, decision, delivery time, acknowledgement, and handling label. |
| Feedback — response acknowledgement within 2 business days; monthly metrics; quarterly review | SL; consumers respond | Ticket closure, alert quality, clinical engineering feedback, exercises, recipient survey | Measure actionability, false-positive rate, missed exposures, time-to-decision, and safety impact. Retire stale indicators and revise PIR/source list; escalate unacknowledged safety-critical tasks. Output: updated PIRs, source ratings, and improvement actions. |

**Processing safeguards:** preserve source text/links and original timestamps; normalize in a separate field rather than overwriting evidence; deduplicate by canonical value plus source and observation window; never promote an indicator to a block rule solely because it appears in a feed. Validate against local telemetry and asset criticality. Keep provenance and expiry so an action can be audited and rolled back.

### Design Decision 2 — build, buy, or share

Use a **small in-house capability and join a vetted healthcare/sector sharing community**, supplemented by free authoritative advisories. Do not begin with a large commercial feed purchase. Sharing improves sector context and is low-cost, while internal analysis is essential to determine whether intelligence applies to the actual portal, PACS, VPN, and devices. A low-cost commercial trial may be considered later only if measured coverage gaps justify it.

| Approach | Benefits | Costs / risks | Hospital decision |
|---|---|---|---|
| Build fully in-house | Tailored to local assets and clinical risks | High staffing, engineering, and 24×7 coverage burden; unrealistic for three analysts/security staff | Reject as a stand-alone model |
| Buy broad commercial feed | Broad coverage and possible integrations | Subscription/integration cost; alert volume, overlap, and context gaps; does not replace asset mapping or clinical approval | Defer; evaluate with a time-limited, measurable trial only |
| Share with trusted community + focused internal analysis | Low cost, healthcare-relevant context, reciprocal defensive learning | Membership/handling rules, uneven data quality, disclosure risk; still needs validation | **Select**, with CERT-In/vendor advisories and in-house correlation |

### 3.3 Sharing and protection rules

Apply **TLP 2.0** labels at creation and retain received labels. TLP controls distribution; it is not a classification system or substitute for privacy/legal review.

| TLP label | Hospital handling |
|---|---|
| TLP:RED | Named recipients only; no onward sharing. Use for tightly limited, high-sensitivity briefings. |
| TLP:AMBER+STRICT | Hospital organization only; do not share with vendors/partners absent explicit originator permission. |
| TLP:AMBER | Share only with staff/clients who need it to protect themselves or their organization; external sharing only within permitted scope. |
| TLP:GREEN | Share within the relevant community; do not post publicly. Confirm community membership and originator restrictions. |
| TLP:CLEAR | May be shared publicly, subject to privacy, copyright, and other applicable restrictions. |

For CERT-In, use the designated point of contact and approved reporting channel, provide timely factual incident details, and preserve evidence. For peer hospitals, exchange sanitized indicators, defensive TTPs, and lessons under an agreed community protocol; exclude patient identifiers, credentials, internal topology, and vendor secrets unless specifically necessary and authorized. Validate recipient, purpose, TLP, and legal basis before disclosure. Do not upload sensitive logs to a public or unapproved feed.

## 4. Threat scenario: ransomware initiated by phishing

### 4.1 Scenario and path

Selected because staff phishing and ransomware at peer hospitals are observed, ransomware has severe availability consequences, and the known PACS exposure could amplify disruption. The likely adversary is a financially motivated criminal group or affiliate; attribution is not required for containment and is not asserted from these facts.

```mermaid
flowchart LR
    S[Peer-hospital campaign<br/>or lure intelligence] --> M[1. Targeted message reaches staff mailbox]
    M --> U[2. User opens attachment/link<br/>or discloses credentials]
    U --> I[3. Identity/mailbox misuse<br/>or endpoint foothold]
    I --> L[4. Attempted privilege increase<br/>and lateral access]
    L --> D[5. Reachable clinical/shared services<br/>and vulnerable PACS host]
    D --> R[6. Data theft and/or ransomware<br/>disrupts systems]
    R --> P[7. Clinical downtime procedures,<br/>containment and recovery]
    T[Controls + validated intelligence] -. reduce likelihood / limit spread .-> M
    T -. detect and contain .-> I
    T -. protect recovery .-> R
```

This is a plausible attack path, not a claim that every step occurred or that any particular actor is responsible. Relevant ATT&CK concepts include phishing (T1566), user execution (T1204), valid-account abuse (T1078), lateral movement, and data encryption for impact (T1486). Technique names guide defensive questions; they do not prove attribution.

### 4.2 CIA, existing-control assessment and intelligence decisions

The scenario gives no confirmed controls beyond network zones and a vendor access model; the table distinguishes assumed design controls from verified controls.

| Step | CIA / patient impact | Existing or assumed control and limitation | Intelligence-driven decision |
|---|---|---|---|
| Phishing lure reaches staff | C/I: credentials or sensitive content exposed; enables fraudulent orders/payments | E-mail gateway and awareness are plausible but unverified; generic filtering may miss novel lures | Peer/CERT-In campaign details enable targeted mailbox search, sender/domain block after validation, focused clinical/billing warning, and review of delivered messages |
| User interaction or credential misuse | C/I: mailbox and identity abuse; potential privacy incident | MFA is a proposed requirement, not confirmed; MFA reduces password-only abuse but does not stop every session/token or social-engineering case | Alert on campaign-related sign-ins and mailbox rule changes; revoke sessions/reset credentials based on evidence; preserve relevant logs |
| Endpoint foothold and attempted lateral movement | A/I: endpoint or services disrupted/modified | Segmentation is specified as zones but no rule effectiveness is proven; endpoint detection coverage unknown | Match reported behaviors to telemetry; restrict confirmed malicious host and high-risk paths with IT/clinical approval; hunt for related activity |
| Movement toward legacy PACS/clinical services | A/I: image review and clinical workflows delayed; C: records at risk | PACS workstation is unpatched; patch compatibility and clinical windows unknown | Tactical bulletin prioritizes its exposure, compensating allowlisting/segmentation, vendor-approved patch test, and time-bound exception rather than unsafe emergency patch |
| Encryption/data theft and recovery | A/C/I: service unavailable, possible disclosure, integrity uncertain; care and reporting consequences | Backups and recovery objectives are proposed, not tested; reachable or mutable backups may fail | Peer incident lessons trigger immutable backup verification and restore exercise; incident manager evaluates CERT-In reporting and privacy obligations promptly |

### 4.3 Decision 3 — why this scenario

Phishing-to-ransomware is selected over isolated portal scanning because it connects observed phishing, peer-hospital ransomware, identity, clinical availability, and the unpatched PACS workstation in one testable path. Getting the decision wrong can delay medication, lab results, image review, or monitoring workflows. Conversely, indiscriminate isolation or blocking can itself interrupt care. Patient data must not be copied into threat-sharing products; use minimized indicators and access-controlled evidence. Clinical command owns downtime care decisions; security owns technical containment within approved safety boundaries.

## 5. Intelligence-driven control strategy

| Threat / CIA | Preventive controls | Detective controls | Responsive controls and actionable intelligence output | Consumer / trade-off |
|---|---|---|---|---|
| Phishing / identity abuse (TR-01, TR-05); C/I/A | MFA; mail authentication and filtering; disable risky forwarding; least privilege; targeted awareness; tested endpoint protection | E-mail gateway detections; sign-in anomalies; mailbox-rule/identity changes; report-button workflow | Validated sender/domain/URL block request with expiry; targeted hunt query; affected-account session revoke/reset; incident ticket and awareness notice | E-mail admin, SOC, HR; false-positive blocks can delay legitimate clinical/billing messages—provide review and rollback |
| Ransomware/lateral spread (TR-01, TR-06); A/I/C | Clinical/admin/guest segmentation; restrict admin protocols; privileged access management; tested immutable/offline backups; application control where supported | Endpoint and server behavior alerts; unusual authentication/file-change patterns; backup deletion/configuration alerts | Isolate confirmed endpoint after clinical impact check; preserve evidence; block validated indicators; restore from tested clean backup; trigger downtime/incident plan | SOC, IT operations, clinical command; isolation may disrupt workflows; prohibit autonomous isolation of clinical devices |
| Portal exploitation or denial of service (TR-04); A/C/I | WAF/rate limits; secure configuration and patch management; DMZ isolation; DDoS provider escalation plan; least-data exposure | WAF/access logs, error and latency baselines, synthetic availability checks, correlated scan patterns | Time-limited rate-limit/block rule; notify portal owner/provider; preserve logs; fail over or publish approved downtime notice | Network team, application owner, communications; overly broad rate limits can block patient access; test thresholds and rollback |
| Vendor/IoMT compromise (TR-02, TR-03); I/A/C | Named vendor accounts, MFA, approved jump path, time-bound access, session recording where lawful, device allowlisting, network isolation | Session/ticket mismatch, access outside window, new destinations, device configuration/firmware deviations | Suspend vendor session after clinical coordination; revoke named credential; block specific path; clinical engineering validates device state and recovery | Clinical engineering, network team, vendor manager; disruptive isolation may affect device safety; require clinical approval and manual-care fallback |
| Unpatched PACS and integrity/recovery risk (TR-08, TR-10); A/I/C | Asset owner register; risk-based patch/mitigation window; compensating controls; protected backups and configuration baselines | Vulnerability/exposure scans, change drift, backup restore verification, PACS integrity/reconciliation checks | Prioritized patch ticket with exploit evidence and safe-test/rollback plan; temporary segmentation/allowlist; restore/reconcile with radiology owner | Clinical engineering, radiology IT, network team; patch can break legacy compatibility; controlled lab or representative-device test first |

### Source reliability and analytic confidence

Use two separate assessments: **Admiralty/NATO-style source reliability** (A = reliable, B = usually reliable, C = fairly reliable, D = not usually reliable, E = unreliable, F = cannot be judged) and **information credibility** (1 = confirmed independently, 2 = probably true, 3 = possibly true, 4 = doubtful, 5 = improbable, 6 = cannot be judged). Record the original source and corroboration. These grades are analytic aids, not mathematical probabilities.

| Source example | Initial source / information grade | Confidence and limits |
|---|---|---|
| CERT-In or affected vendor advisory | A1/A2 depending on specificity and independent validation | High for the advisory's stated affected products; local exposure still needs asset/version confirmation |
| Hospital's own authenticated telemetry | A1 for directly observed event, subject to sensor coverage and clock integrity | High for what the sensor recorded; absence of telemetry is not proof of absence |
| Trusted healthcare sharing-community report | B2 pending corroboration | Medium; campaign descriptions/indicators may be incomplete, stale, or not applicable locally |
| Reputable public reporting | B2/C2 depending on sourcing | Medium; attribution and impact estimates can change; avoid treating reporting as a block instruction |
| Anonymous social post or unverified IOC list | F4/F6 | Low; may be false, poisoned, duplicated, or context-free; do not automate blocking |

Indicators have lifetimes. Store first/last-seen, source, confidence, and expiry; review operational indicators at least daily while active and remove/expire them when stale. Hashes, domains, and IPs can be shared infrastructure or benign; validate against local context, use scoped rules, monitor false positives, and provide a rollback. TTPs and exposure context often remain useful longer than an isolated indicator.

### Intelligence-to-control flow

```mermaid
flowchart LR
    S[Internal telemetry + CERT-In + vendors + trusted peers] --> P[Process<br/>normalize, deduplicate, label, expire]
    P --> A[Analyze<br/>source grade + confidence + asset exposure]
    A --> D{Decision owner and safety review}
    D -->|Approved| O[Actionable output<br/>ticket, rule request, patch priority, awareness]
    D -->|Insufficient evidence| H[Hold, collect more evidence, do not block]
    O --> C[Prevent / detect / respond controls]
    C --> M[Measure outcomes<br/>coverage, alert quality, service impact]
    M --> F[Feedback to PIRs, source ratings and analysis]
    F --> S
```

## 6. Verify, refine and decide deployment

### 6.1 Verification plan and design-time walkthrough

The following is a **paper/tabletop walkthrough** against the proposed requirements. No production configuration, live incident, external report, recovery, or clinical-device test was supplied or executed. Therefore, “walkthrough pass” means the design has a defined expected response; it does not mean the requirement has been operationally verified. Evidence fields name artifacts to collect during a real test.

| Requirement | Test condition | Expected result / design-time walkthrough result | Evidence to collect in pilot | Status |
|---|---|---|---|---|
| AR-05, PIR-4 | Normal: simulated portal scan with no service degradation | SOC correlates WAF/access telemetry; app owner receives scoped observation; no broad block based on scan alone. **Walkthrough: pass**—decision path defined | Sanitized alert, analyst note, ticket acknowledgement, latency baseline | Not run live |
| AR-01, AR-02, AR-03, AR-04; PIR-1, PIR-3 | Emergency: peer-hospital ransomware advisory affects an exposed, unpatched legacy PACS host | Triage within P1 target; validate product/version/exposure; clinical engineering approves mitigation; no unsafe auto-patch; CISO/incident lead considers reporting and downtime process. **Walkthrough: conditional pass**—owner and safe-change gates defined, inventory and patch test absent | Asset/version evidence, advisory, risk ticket, clinical approval, rollback and restore-test record | Not run live |
| AR-06, AR-08, AR-09; PIR-2, PIR-5 | Simultaneous events: phishing surge during scheduled vendor remote-support window | Triage prioritizes patient impact; distinguish vendor ticket/session; constrain suspicious access; no shared account; preserve logs; urgent cases escalated without exceeding three-person capacity. **Walkthrough: partial**—roles defined, no timed capacity exercise or after-hours coverage proof | Exercise timeline, contact tree, access/session logs, ticket queue and backlog metrics | Not run live |
| AR-07, TR-03 | Failure: intelligence parser/feed unavailable or malformed indicators received | Fail safely: no automatic rule deployment; analyst uses trusted advisory/manual process; parser failure logged; care systems unaffected; source and TLP retained. **Walkthrough: pass**—manual fallback specified | Parser error, rejected-record sample, fallback ticket, device/network health | Not run live |
| AR-11, AR-01–AR-04 | Recovery: restore a representative clinical service and verify records/images/orders | Restore within each approved RTO/RPO; compare integrity/reconciliation; clinical owner signs service return; preserve incident evidence and reporting timeline. **Walkthrough: fail / evidence gap**—targets exist but no restore evidence was provided | Timed restore, backup immutability proof, reconciliation checks, clinical sign-off, evidence log | Not run live |
| Legal escalation, PIR-3 | Suspected reportable incident after hours | Point of contact is reachable; incident manager records discovery time, scope, evidence, counsel/privacy decision, and CERT-In escalation clock. **Walkthrough: partial**—deadline recognized, no named tested roster or exercise record | Call-tree result, timestamped decision log, draft/approved notification checklist | Not run live |

### 6.2 Evidence-based improvements

1. **Close the recovery proof gap before production approval.** The recovery walkthrough failed because targets alone do not prove backup isolation, recovery time, or clinical data integrity. Assign IT operations and clinical owners to test representative HIS/PACS/pharmacy restores, measure actual RTO/RPO, reconcile data, and remediate any miss before expanding the pilot.
2. **Prove workload and after-hours escalation under concurrent events.** The simultaneous-event walkthrough was only partial because three-person capacity and on-call response were not tested. Run a timed phishing-plus-vendor-access tabletop, record queue age/decision times, validate the escalation roster, then adjust alert thresholds or arrange contracted after-hours support if P1 targets cannot be met.

### 6.3 Standards and framework mapping

This is **alignment guidance**, not a statement of certification, conformity, or demonstrated compliance. Evidence, scope, risk treatment, management review, and independent assessment would be required for a compliance claim.

| Reference | Relevant design mapping | Evidence needed to demonstrate implementation |
|---|---|---|
| ISO/IEC 27001:2022 Annex A **5.7 Threat intelligence** | Defined PIRs and consumers; collect, process, and analyze internal/external threat information; communicate relevant findings for risk treatment; lifecycle feedback | Approved threat-intelligence policy/process; source register and reviews; product samples; risk/treatment tickets; evidence of effectiveness and continual improvement within an ISMS |
| NIST CSF 2.0 | **GOVERN:** roles, risk strategy, third-party oversight; **IDENTIFY:** asset inventory and risk assessment; **PROTECT:** access control, awareness, data security; **DETECT:** continuous monitoring and analysis; **RESPOND:** incident management, reporting and communications; **RECOVER:** recovery execution and improvement | Current/target profiles, assigned owners, outcome measures, test records, incident and recovery evidence; CSF is an outcome framework, not certification |
| NIST SP 800-150, *Guide to Cyber Threat Information Sharing* | Defines sharing objectives, participants, sources, processes, handling, trust, and use of shared cyber threat information; supports the TLP/community rules and feedback process | Community agreement, sharing protocol, source/recipient controls, sanitized exchange examples, handling and retention records; guidance does not establish legal authority or compliance by itself |

### 6.4 SDG contribution

| SDG | Hospital action | Measurable indicator |
|---|---|---|
| **SDG 3 – Good Health and Well-being** | Exercise clinical downtime and safe recovery for HIS, pharmacy, lab, PACS, and IoMT with clinical owners | Percentage of scheduled critical-service recovery exercises meeting approved RTO/RPO and receiving clinical sign-off; target ≥90% within 12 months, with all misses tracked |
| **SDG 9 – Industry, Innovation and Infrastructure** | Segment clinical/IoMT/vendor paths and prioritize exposed critical assets using threat intelligence | Percentage of critical assets with named owner, current exposure status, and tested segmentation/mitigation; target ≥95% within 12 months |
| **SDG 16 – Peace, Justice and Strong Institutions** | Maintain accountable incident decisions, privacy-minimized sharing, and timely reporting escalation | Percentage of reportable-incident exercises in which the named contact and documented escalation decision meet the applicable reporting timeline; target 100% in annual exercise |

### 6.5 Final engineering decision

**NO for unrestricted go-live at this time; YES to a bounded pilot after prerequisites.** The threat register identifies critical and high risks with direct safety, privacy, and availability consequences. PIRs and the tactical bulletin translate those risks into prioritized exposure and campaign decisions sized for a three-person team. The lifecycle assigns owners, timelines, protected sharing, and feedback. The ransomware scenario shows how validated intelligence can change a PACS mitigation, phishing response, segmentation, and recovery decision without claiming attribution. The control strategy covers prevention, detection, and response across phishing/ransomware, portal, vendor/IoMT, and legacy PACS risks.

The remaining blocker is verification, not the lack of a commercial feed: the recovery and concurrent-event walkthroughs have no operational evidence, key inventory/control assumptions are unconfirmed, and after-hours escalation is untested. Before pilot go-live:

1. Name service and clinical owners; validate the asset/remote-access inventory and PACS remediation plan.
2. Approve a clinical-safe change, containment, data-handling, and rollback procedure; verify a representative backup restore and service reconciliation against approved targets.
3. Exercise the reporting contact tree and simultaneous-event workload; document who can approve urgent action after hours.
4. Start with read-only collection and ticket-based recommendations. Enable scoped enforcement only after owner approval, rollback testing, and a false-positive review; do not autonomously block or patch IoMT/clinical systems.

| Required redesign / gate | Expected security effect | Expected availability effect | Expected cost and workload effect |
|---|---|---|---|
| Validate owners, asset versions, vendor paths, and PACS exposure | Reduces blind spots and directs remediation to confirmed exposure | Avoids unplanned PACS changes; testing and fixes use approved clinical windows | Inventory effort for IT, clinical engineering, and the analyst; no feed purchase required |
| Demonstrate restore, reconciliation, and safe rollback against approved RTO/RPO | Improves confidence that clean recovery and integrity checks work | Requires planned exercise time; reduces expected outage duration and unsafe return to service | Moderate one-time service-owner and operations effort; recovery tooling cost only if a real gap is found |
| Prove after-hours escalation and simultaneous-event capacity | Shortens decision delays and clarifies incident/reporting accountability | Enables timely containment while preserving clinical-owner approval | Tabletop effort; if existing roster cannot meet targets, additional on-call/contract support may add recurring cost |
| Keep initial enforcement approval-gated and test alert quality | Prevents unvalidated indicators from causing broad disruption | Protects clinical availability through scoped changes and rollback | Avoids expensive automation initially but retains manual analyst review; workload should be measured during pilot |

This sequence keeps initial cost and staff burden bounded, reduces the chance that security action itself interrupts care, and produces evidence for a later board decision on broader go-live. If recovery objectives or staffing targets cannot be met, redesign the service scope or obtain additional operational support before expanding; do not represent a paper design as implemented compliance.
