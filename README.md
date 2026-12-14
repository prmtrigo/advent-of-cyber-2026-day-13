# Day 13 — SOC Operations, SIEM Alert Triage & Incident Escalation

## 📌 Overview & Scenario
Following a town-wide blackout in Wareville that left the bank, hospital, and school offline, McSkidy operated from the **Security Operations Centre (SOC)** on backup power to investigate an alert raised by the **Grid Training Centre** (`GRID-TRAIN-01`). Using the **Wareville Watch** SIEM interface, the objective of this challenge is to understand SOC alert triage workflows, distinguish between host and network log sources, separate expected maintenance from anomalous behavior through contextual correlation, and write a disciplined, evidence-based hand-off note when escalating a security lead.

## 🛠️ Tools & Concepts Used
* **Tools & Interfaces:** Wareville Watch (SIEM & Alert Triage Dashboard)
* **Concepts:** SOC L1 Alert Triage, SIEM Log Ingestion & Correlation, Host vs. Network Log Sources, Telemetry Hierarchy (`Event` $\rightarrow$ `Log` $\rightarrow$ `Alert` $\rightarrow$ `Incident`), Baseline & Maintenance Context Verification, Timeline Analysis, Evidence-Based Shift Hand-Offs

---

## 🔍 Investigation & Walkthrough

### Step 1: Understanding Telemetry & SIEM Foundations
Established the baseline workflow for centralizing visibility across Wareville's infrastructure:
* **Log Sources:** Correlated **Host logs** (endpoint activity such as sign-ins and file access on laptops/servers) with **Network logs** (traffic records from firewalls, proxies, and DNS servers like `TOWN-DNS-01`).
* **Network Record Anatomy:** Verified normal baseline traffic (`08:02`, Source: `SCHOOL-LAPTOP-03`, Destination: `school.wareville.local`, Action: `Allowed`) to distinguish routine firewall decisions from anomalies.
* **SIEM Pipeline:** Reviewed how log forwarders ingest raw **events** into stored **logs**, how **detection rules** promote noteworthy patterns into **alerts** (a question requiring analyst validation, not a final verdict), and how only verified evidence elevates an alert into a confirmed **incident**.

### Step 2: Contextual Triage — Filtering False Positives (`HOUSE-GENERATOR`)
Evaluated an initial alert at `08:05` (`Source: MCSKIDY-SOC`, `Destination: HOUSE-GENERATOR`, `Alert: Generator controller accessed`):
* Cross-referenced the alert against the **maintenance schedule**, which confirmed a planned daily generator status check at `08:05` matching both source and destination.
* Classified the alert as **Expected activity** and closed it with documented justification so subsequent SOC shifts have clear context.

### Step 3: Timeline Investigation — `GRID-TRAIN-01` Heartbeat Loss
Investigated the critical `08:15` alert (`Grid controller heartbeat lost` on `GRID-TRAIN-01`) by reconstructing events chronologically and comparing destinations against the asset's approved allowlist (`updates.wareville.local` and `soc.wareville.local`):

| Time | Source | Destination | Result / Finding |
| :--- | :--- | :--- | :--- |
| `08:11` | `GRID-TRAIN-01` | `updates.wareville.local` | Allowed — **Approved** routine update destination |
| `08:12` | `TBFC-LAPTOP-07` | `GRID-TRAIN-01` | Test account sign-in — Contextual lead requiring further review, not proof of malicious action alone |
| `08:13` | `GRID-TRAIN-01` | `10.10.24.19` | Allowed (3 connections) — **Unapproved** raw IP address absent from the allowlist |
| `08:14` | `GRID-TRAIN-01` | `soc.wareville.local` | **Controller stopped sending its heartbeat** immediately following the unapproved outbound connections |

* Pinned the three connections to the unapproved IP (`10.10.24.19`) at `08:13` and the subsequent heartbeat loss at `08:14`.
* Selected **Escalate for investigation** rather than closing the alert or prematurely declaring a confirmed attack.

### Step 4: Writing an Evidence-Based Hand-Off Note
Assembled a concise shift hand-off separating verified observations from unproven speculation (avoiding unsupported attribution or unverified claims about the wider town blackout):
* **Affected Asset:** `GRID-TRAIN-01`
* **Key Observation:** Contacted an unapproved destination (`10.10.24.19`) three times immediately before its monitoring heartbeat stopped.
* **Next Action:** Escalate for further investigation (network traffic, host logs, and lateral movement checks).

Submitting the hand-off completed the patrol and revealed the final flag: `THM{EV1DENCE_B4_CL41MS}`.

---

## ✅ Challenge Answers

| Question | Answer |
| :--- | :--- |
| Which device started the normal connection? | `SCHOOL-LAPTOP-03` |
| Where was the connection going? | `school.wareville.local` |
| What is the platform that collects logs from across the network and applies detection rules to them? | `SIEM` |
| Logs that come from a device itself, such as a laptop or server, are which kind of log source? | `host` |
| What does a SIEM apply to the collected logs to decide what needs a person's attention? | `detection rules` |
| What do we call a stored record of one or more events? | `log` |
| Before any detection rule matches it, what do we call the single generator controller access at 08:05? | `event` |
| Which context showed that the generator alert was expected? | `maintenance schedule` |
| Does an alert alone confirm that an incident has happened? | `No` |
| Which destination was not approved for `GRID-TRAIN-01`? | `10.10.24.19` |
| What happened immediately after the repeated connections? | `The controller heartbeat stopped` |
| What should McSkidy do with the alert? | `Escalate for investigation` |
| At this point, is the grid activity a confirmed incident, or still a lead to investigate? | `lead` |
| Should the hand-off name who caused the activity? | `No` |
| Complete the patrol in Wareville Watch. What is the flag revealed on the case-closed screen? | `THM{EV1DENCE_B4_CL41MS}` |

---

## 🛡️ Mitigation & Defensive Takeaways
* **Maintain Asset & Allowlist Baselines:** Document expected communications, maintenance windows, and approved destinations for critical infrastructure controllers (such as `GRID-TRAIN-01`) so unauthorized outbound connections stand out immediately during triage.
* **Correlate Host & Network Telemetry:** Combine endpoint authentication logs with firewall/DNS traffic logs in the SIEM to reconstruct full attack timelines rather than evaluating single alerts in isolation.
* **Enforce Objective Escalation Standards:** Train SOC L1 analysts to distinguish confirmed facts from hypotheses in escalation hand-offs—documenting affected assets, timestamps, observed indicators, and recommended next steps without premature attribution.