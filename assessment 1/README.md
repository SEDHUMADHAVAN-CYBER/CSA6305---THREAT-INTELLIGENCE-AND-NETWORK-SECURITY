# CSA63 – Threat Intelligence and Network Security

## Assessment 1: Threat Intelligence Programme Design

**Course outcome:** CO1 – Interpret security principles, network threats, and the role of threat intelligence by designing an intelligence-driven security programme.

**Assessment type:** Individual, open-ended security analysis and design
**Maximum marks:** 100
**Primary Bloom's levels:** K5 – Evaluate; K6 – Create/Design

## Scenario

Design a threat intelligence-driven network security programme for a 600-bed multi-specialty hospital. The hospital operates a main campus and two branch clinics connected by site-to-site VPNs. Its critical systems include a Hospital Information System (HIS), radiology PACS, laboratory and pharmacy systems, a patient portal, staff e-mail, and connected infusion pumps and bedside monitors. Vendors use remote-support access.

The hospital has a three-member security team and a limited budget, while clinical services must remain available 24×7. Recent activity includes phishing targeting clinical and billing staff, repeated scans against the public patient portal, ransomware affecting peer hospitals, and an unpatched legacy PACS workstation.

### Given environment

- **Network zones:** clinical VLANs, administrative LAN, DMZ, IoMT segment, guest Wi-Fi, and data centre.
- **Legal context:** Information Technology Act 2000, Digital Personal Data Protection Act 2023, and CERT-In Directions (2022).
- **Intelligence consumers:** board and CISO; SOC analysts and network team; clinical engineering.
- **Core concepts:** CIA triad; passive and active threats; interception, interruption, modification, and fabrication; strategic, tactical, and operational intelligence; intelligence lifecycle.

State any additional assumptions used in the design.

## Required report structure

Organize the report in this order:

1. **Security requirements and threat profile:** classify critical assets and define measurable confidentiality, integrity, and availability requirements. Build a zone-based, prioritized threat register that maps threats to assets, CIA impact, patient safety, and legal/privacy obligations.
2. **Intelligence requirements and products:** define answerable priority intelligence requirements (PIRs) and their consumers. Compare strategic, tactical, and operational products by audience, format, cadence, and industry application. Justify which product type to build first for a three-person team.
3. **Threat intelligence lifecycle:** specify direction/planning, collection, processing, analysis, dissemination, and feedback, including owners, tools, inputs, outputs, and timelines. Include a lifecycle diagram, build/buy/community decision, and sharing and protection rules using Traffic Light Protocol (TLP), CERT-In, and peer-hospital sharing.
4. **Threat scenario analysis:** select and trace a realistic ransomware-through-phishing, IoMT compromise, or patient-portal denial-of-service scenario. Identify likely adversary and techniques, affected CIA properties, control strengths and gaps, and where intelligence changes a decision. Explain patient-safety and responsible-data-handling implications.
5. **Intelligence-driven control strategy:** map at least three threat types to preventive, detective, and responsive controls, CIA properties, actionable outputs, owners, and delivery channels. Assess source reliability and confidence (for example, Admiralty/NATO grading), including intelligence limitations. Include an intelligence-to-control flow diagram.
6. **Verification and refinement:** test normal, emergency, simultaneous-event, failure, and recovery cases against requirement IDs. Record expected results and evidence, propose two evidence-based improvements, map the design to ISO/IEC 27001:2022 Annex A 5.7, NIST CSF 2.0, and NIST SP 800-150, and distinguish guidance alignment from demonstrated compliance. Evaluate SDG 3, SDG 9, and SDG 16 with an action and measurable indicator for each. End with a justified YES/NO go-live recommendation.

## Expected deliverables

- Asset–CIA requirements table and prioritized threat register.
- PIR table and strategic/tactical/operational product matrix.
- Intelligence lifecycle phase table and diagram; build/buy/community decision; sharing rules.
- Scenario attack-path diagram and intelligence-decision table.
- Threat-to-control table and intelligence-to-control flow diagram.
- Verification table, two improvements, standards mapping, SDG table, and deployment recommendation.

Use tables and clearly labelled diagrams throughout. Support decisions with technical reasoning and measurable targets. A list of tools, standards, or controls without explaining how they apply to this hospital is not sufficient.
