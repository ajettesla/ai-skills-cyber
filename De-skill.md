---
name: de-skill
description: Find, write, translate, review, validate detection rules for SIEM and endpoint or cloud audit logs. All-rounder: searches existing rules across repos, extracts core detection logic, writes native rules (YARA-L primary for Google SecOps). Use for attack reports, ATT&CK techniques, raw log keyword searches, multiple event conditions, rule database lookup, field mapping, alerts, hunts and coverage gaps.
---

# Detection Engineering All-Rounder (DE-skill)

**Purpose**: End-to-end detection engineering workflow — search prior art → extract core logic → write native rule (YARA-L for Google SecOps) → validate. Fine-tuning is a separate skill.

## Workflow Overview

```
1. FIND EXISTING RULES          → multi-repo search, coverage matrix
2. EXTRACT CORE DETECTION LOGIC → behavior → chokepoints → observable events
3. WRITE NATIVE RULE (YARA-L)   → UDM mapping → rule → test cases
4. VALIDATE & HAND OFF          → gap table → analyst response guide
```

## When to Use This Skill

| Request Type | This Skill Delivers |
|---|---|
| "Is there a detection for X?" | Coverage matrix + best matches + gaps |
| "Find Sigma/KQL/SPL rule for X" | Verified rules with logic, references, queries |
| "Do we have coverage for T1xxx?" | ATT&CK-mapped coverage assessment |
| "Write a YARA-L rule for X" | Evidence-backed native rule + test plan |
| "Translate this rule to YARA-L" | Condition-by-condition equivalence + losses |
| "Review our coverage for X" | Findings by impact, affected conditions, smallest fix |

---

## GROUNDING MANDATE — NON-NEGOTIABLE

**Every assertion, condition, field mapping, coverage claim, and test result MUST carry a source reference ID.**

| What | Must Have |
|---|---|
| Rule condition | Evidence ID (SRC-xxx) linking to L1/L2/L3 source |
| Field mapping (raw → UDM) | Evidence ID + verification status (✓/✗) |
| Attack step / chokepoint | Cited passage (MITRE procedure, API doc, advisory section) |
| Coverage statement | Rule ID + source repo + classification rationale |
| Test result | Fixture ID (TEST-xxx) or test run ID |
| Gap / limitation | Evidence ID showing what was searched/verified |
| Design decision | Rationale + evidence that would change it |

**Evidence Hierarchy** (strongest → weakest):
- **L1 Specification** — API contract, schema, parser code (e.g., GCP Audit Log ref, Chronicle parser)
- **L2 Raw Event** — Actual emitted record (local sample, public dataset)
- **L3 Local Parsed** — What this installation queries (UDM event from SecOps)
- **L4 Rule-Derived** — From existing rule (lead only; must verify against L1-L3)

**Never write a condition without ≥L2 evidence.** L4 alone is a lead, not evidence.

**Output format**: Lead with rule verdict + test status. Then: searches → behavior-to-event evidence (with SRC IDs) → rule logic (with evidence_c1, evidence_c2 in meta) → tests (with TEST IDs) → gaps (with evidence) → source key (all URLs, doc sections, record IDs reused).

---

## QUICK NAVIGATION: WHICH SOURCE FOR WHICH TASK

| Task / Question | Go To Section | Primary Sources |
|---|---|---|
| **Search existing rules** for a technique/tool/platform | **Step 1** + **Source Catalog §A** | SigmaHQ, Elastic, Splunk, Sentinel, Chronicle, Panther, Wazuh, Datadog, LogPoint + 8 community Sigma + 8 KQL + 6 aggregators |
| **Find detection logic / attack patterns** for ATT&CK technique | **Step 2** + **Source Catalog §B** | MITRE ATT&CK/CAR, Picus AD Handbook, Tool Analysis (jpcertcc), mthcht Awesome Lists, Red Canary, Elastic Security Labs, OTRF Playbook |
| **Get raw attack samples** for testing/replay | **Step 4** + **Source Catalog §C** | OTRF Security Datasets, Mordor, Splunk attack_data, EVTX-ATTACK-SAMPLES, PCAP-ATTACK, malware-traffic-analysis.net |
| **Emulate attacks / run atomic tests** | **Step 4** + **Source Catalog §D** | Atomic Red Team, Stratus Red Team, MITRE Caldera, FlightSim, GOAD, LOLBAS/LOLOL Farm, Eventum |
| **Map raw logs → UDM / schema fields** | **Step 3** + **Source Catalog §E** | Chronicle parsers/, Event Log References (Windows, Cloud, Network, Firewall, Proxy, Web), GCP/AWS/Azure audit log docs |
| **Configure logging / audit policies** | **Source Catalog §F** | SwiftOnSecurity Sysmon, Olaf Hartong Sysmon-modular, Neo23x0 auditd, MS Audit Policy, Malware Archaeology, OWASP |
| **Convert rules between formats** | **Source Catalog §G** | Uncoder.io, Detection Studio, Sigma CLI |
| **Measure coverage / maturity** | **Source Catalog §H** | DeTT&CT, Detection Engineering Maturity Matrix, DML Model, MaGMa Framework, DRAPE Index |
| **Learn methodology / best practices** | **Source Catalog §I** | ADS Framework (Palantir), Zen of Security Rules, 30+ Good Reads articles, 4 Books, 7 Trainings |
| **Stay current (blogs, newsletters, podcasts)** | **Source Catalog §J** | FalconForce, Red Canary, Elastic, SpecterOps, Detection Weekly, Detect.FYI, 2 Podcasts, 3 Videos, DEATHcon |

---

## Step 1 — Find Existing Rules (Detection Logic Finder Integration)

Search **before designing**. Cover ≥3 distinct source families.

### Search Order (Expanded from Awesome-Detection-Engineer)

| Priority | Source Family | Repositories / Links | Search Tips |
|---|---|---|---|
| **1** | **User-provided collections** | Local repo, rule export, API | `gh api /repos/<org>/<repo>/contents/<path>` |
| **2** | **Platform-native libraries** | **Elastic**: [elastic/detection-rules](https://github.com/elastic/detection-rules/tree/main/rules) ([Explorer](https://elastic.github.io/detection-rules-explorer))<br>**Splunk**: [splunk/security_content](https://github.com/splunk/security_content/tree/develop/detections) ([Research](https://research.splunk.com/detections/))<br>**Sentinel**: [Azure/Azure-Sentinel/Detections](https://github.com/Azure/Azure-Sentinel/tree/master/Detections), [Solutions](https://github.com/Azure/Azure-Sentinel/tree/master/Solutions)<br>**Chronicle**: [chronicle/detection-rules](https://github.com/chronicle/detection-rules) (`rules/community/gcp/`, `parsers/`)<br>**Panther**: [panther-labs/panther-analysis](https://github.com/panther-labs/panther-analysis) (`rules/gcp/`)<br>**Wazuh**: [wazuh/wazuh/ruleset](https://github.com/wazuh/wazuh/tree/master/ruleset)<br>**Datadog**: [Default Rules](https://docs.datadoghq.com/security/default_rules/#all)<br>**LogPoint**: [Alert Rules](https://docs.logpoint.com/docs/alert-rules/en/latest/index.html)<br>**Falco**: [falcosecurity/rules](https://github.com/falcosecurity/rules) | `gh search code "<term>" --repo <owner>/<repo> --language <toml|yml|yaml>`<br>Elastic: `--language TOML`<br>Splunk: `--extension yml`<br>Chronicle: check `parsers/` for UDM mappings |
| **3** | **Vendor-neutral / community (Sigma)** | **Primary**: [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) → `rules/`, `rules-threat-hunting/`, `rules-emerging-threats/`<br>**Community collections**:<br>• [mdecrevoisier/SIGMA-detection-rules](https://github.com/mdecrevoisier/SIGMA-detection-rules)<br>• [Yamato-Security/hayabusa-rules/sigma](https://github.com/Yamato-Security/hayabusa-rules/tree/main/sigma)<br>• [tsale/Sigma_rules](https://github.com/tsale/Sigma_rules/tree/main)<br>• [joesecurity/sigma-rules](https://github.com/joesecurity/sigma-rules/tree/master/rules)<br>• [mthcht/ThreatHunting-Keywords-sigma-rules](https://github.com/mthcht/ThreatHunting-Keywords-sigma-rules/tree/main/sigma_rules/offensive_tools)<br>• [mbabinski/Sigma-Rules](https://github.com/mbabinski/Sigma-Rules/tree/main)<br>• [Inovasys-CS/EDI](https://github.com/Inovasys-CS/EDI/tree/main)<br>• [RussianPanda95/Sigma-Rules](https://github.com/RussianPanda95/Sigma-Rules)<br>**Other**: [Anvilogic Armory](https://github.com/anvilogic-forge/armory/tree/main/detections), [Sekoia](https://github.com/sekoiaio/community-rules), [Hayabusa](https://github.com/Yamato-Security/hayabusa), [detections.org](https://detections.org) | `gh api /repos/SigmaHQ/sigma/contents/rules/cloud/gcp --jq '.[].name'`<br>Search by technique ID: `site:github.com/SigmaHQ/sigma "T1098.004"` |
| **4** | **Aggregators / indexes** | **Detection.FYI**: [detect.fyi](https://detect.fyi/) — search by technique, log source, action<br>**Rulehound**: [rulehound.com/rules](https://rulehound.com/rules)<br>**DetectionCode**: [detectioncode.com](https://detectioncode.com/)<br>**Attack Rule Map**: [attackrulemap.com](https://attackrulemap.com/) — ATT&CK-mapped open-source rules<br>**KQL Search**: [kqlsearch.com](https://www.kqlsearch.com/) — multi-repo KQL<br>**ClankerUseCase**: [clankerusecase.com](https://clankerusecase.com) — 7,800+ MITRE-mapped (multi-format)<br>**SOC Prime**: [socprime.com](https://socprime.com/) — free + paid (reg required)<br>**SnapAttack**: [snapattack.com](https://snapattack.com/) — free + paid (reg required) | Search UI by ATT&CK tag, platform, log source<br>Follow links to original repo for raw rule |
| **5** | **Identity / cloud IAM** | **Forestall**: [forestall.io](https://forestall.io)<br>**FalconForce**: [FalconFriday](https://github.com/FalconForceTeam/FalconFriday/tree/master)<br>**Bert-JanP**: [Hunting-Queries-Detection-Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules/tree/main)<br>**GoXDR**: Various KQL collections<br>**SecurityAura**: [DE-TH-Aura](https://github.com/SecurityAura/DE-TH-Aura)<br>**Cyb3r Monk**: [Threat-Hunting-and-Detection](https://github.com/Cyb3r-Monk/Threat-Hunting-and-Detection/tree/main)<br>**0xAnalyst**: [DefenderATPQueries](https://github.com/0xAnalyst/DefenderATPQueries)<br>**SlimKQL**: [Hunting-Queries-Detection-Rules](https://github.com/SlimKQL/Hunting-Queries-Detection-Rules)<br>**cyb3rmik3**: [KQL-threat-hunting-queries](https://github.com/cyb3rmik3/KQL-threat-hunting-queries)<br>**reprise99**: [Sentinel-Queries](https://github.com/reprise99/Sentinel-Queries) | Search KQL repos for identity/cloud techniques (T1098, T1556, T1550, etc.) |
| **6** | **Threat-hunting / analytics** | **MITRE CAR**: [car.mitre.org](https://car.mitre.org/) + [coverage](https://car.mitre.org/coverage/)<br>**OTRF ThreatHunter-Playbook**: [threathunterplaybook.com](https://threathunterplaybook.com/)<br>**OTRF Security Datasets**: [github.com/OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets/tree/master/datasets)<br>**GCP Security Analytics**: [GoogleCloudPlatform/security-analytics](https://github.com/GoogleCloudPlatform/security-analytics) | CAR = implemented analytics with pseudocode<br>Playbook = analytics by technique<br>Datasets = test data |

### Search Method

1. **Map subject → ATT&CK technique + sub-technique** (e.g., T1098.004)
   - Technique IDs are the most reliable search key across repos
   - Check MITRE ATT&CK page "Detection" section for analytics/pseudocode
   - Check CAR (car.mitre.org) for implemented analytics

2. **Build keyword set**: technique ID, tool/binaries, CLI args, registry paths, API calls, event IDs, CVE IDs, log source names
   - Include vendor-specific terms: `setCommonInstanceMetadata`, `ssh-keys`, `sshKeys`, `gcloud compute project-info add-metadata`
   - Include cloud provider audit log operation names

3. **Search each source separately** (single combined query returns shallow results)
   - **SigmaHQ**: `site:github.com/SigmaHQ/sigma "T1098.004"` + check `rules/`, `rules-threat-hunting/`, `rules-emerging-threats/`
   - **Elastic**: `gh search code "gcp" "ssh" --repo elastic/detection-rules --language TOML` + check `rules/integrations/gcp/`
   - **Splunk**: `gh search code "gcp" "ssh" --repo splunk/security_content --extension yml` + check `detections/cloud/`
   - **Sentinel**: `gh search code "GCP" --repo Azure/Azure-Sentinel --extension yml` + check `Detections/`, `Hunting Queries/`
   - **Chronicle**: `gh search code "ssh" "compute" --repo chronicle/detection-rules` + check `rules/community/gcp/`, `parsers/`
   - **Panther**: `gh search code "gcp" "ssh" --repo panther-labs/panther-analysis`
   - **Detection.FYI**: Search UI by technique, log source, action
   - **SOC Prime TDM**: If accessible, search by ATT&CK tag
   - **Vendor blogs**: `site:redcanary.com "ssh" "gcp"`, `site:elastic.co/security-labs "gcp"`, `site:microsoft.com/threat-intelligence "GCP"`, `site:thedfirreport.com "ssh"`

4. **Fetch actual rule file** (raw GitHub URL) — never trust titles/snippets
   - Titles overstate coverage; rules get deprecated or moved
   - Note rule's status (stable/test/experimental/deprecated) and last-modified date

5. **Verify before recording** — for each candidate:
   - Read the full rule/query, not just the title
   - Check what it *actually* detects (condition, blind spots, bypasses)
   - Note data source requirements and whether typical environment has them
   - Record false positives listed and whether rule fits detection or hunting
   - Record license (DRL 1.1, Elastic License 2.0, Apache 2.0, MIT, commercial)

6. **Record for each candidate**:
   - Source, direct link, rule ID/name, language, status (stable/test/experimental/deprecated), last modified
   - ATT&CK tags, required telemetry, data source
   - False positives listed, fidelity hints, license
   - **Classification**: `adopt` | `adapt` | `hunt-lead` | `reject` + reason

7. **Group near-duplicates** — many repos port the same Sigma rule
   - Rank: best fit for user's platform → highest fidelity → most recently maintained

8. **If paywalled/no access**: List with link and note "content not accessible" — never reconstruct

### Coverage Matrix (output artifact)

| # | Rule | Source | Language | Status | Data Source | Fidelity | License | Classification |
|---|------|--------|----------|--------|-------------|----------|---------|----------------|

**Matrix Guidance**:
- **Fidelity**: HIGH (low FP, specific to attack) | MEDIUM (some FP, needs tuning) | LOW (hunt-only, high FP)
- **Classification**: 
  - `adopt` = use as-is (license permits, matches platform, maintained)
  - `adopt*` = use with conversion (e.g., Sigma → YARA-L via Uncoder.io/sigma-cli)
  - `adapt` = modify conditions for local environment
  - `hunt-lead` = too noisy for alert, use for hunting
  - `reject` = deprecated, wrong platform, false logic, license blocks reuse

**If no adequate rule exists** → proceed to Step 2 with "no match found" recorded.

---

## Step 2 — Extract Core Detection Logic

**Goal**: From ATT&CK technique / attack report / advisory, derive the minimal observable chokepoints that *must* occur for this attack path to succeed.

### 2.1 Reconstruct Attack Path (Defender's View)

| Phase | Starting State | Adversary Action | State Change | Observable Event(s) |
|---|---|---|---|---|
| Required step 1 | ... | ... | ... | Event code, API op, log entry |
| Required step 2 | ... | ... | ... | ... |
| Optional context | ... | ... | ... | ... |
| Follow-on | ... | ... | ... | ... |

- Cite exact passage for each step (advisory section, MITRE procedure example, API audit doc)
- Distinguish **attempt** vs **completion** vs **malicious intent evidence**
- Identify **legitimate workflow** producing same event (for FP analysis)
- **Mark hypotheses**: If a report describes only a possible mechanism, label `[HYPOTHESIS]` — explanation still to be checked

### 2.2 Identify Candidate Chokepoints

For each required step:

| Chokepoint | Why Necessary (confirmed/inferred) | Raw Event / Field | First Search Literal | Legitimate Look-alike | What Match Proves |
|---|---|---|---|---|---|
| C1 | ... | ... | `compute.projects.setCommonInstanceMetadata` | Admin adding keys for automation | Project-wide SSH key addition attempted |
| C2 | ... | ... | `ssh-keys` in metadata.items.key | ... | SSH key material present |

**Test necessity**: "Could the same outcome occur without this step?" If yes → not a chokepoint.

### 2.3 Select Best Alert Point

Given local visibility:
- **Earliest reliable chokepoint** with accessible logs
- **Separation power**: how well it distinguishes routine vs attack
- **Completion event** if attempt event is noisy (link via request ID, resource ID, correlation ID)
- **Multi-event correlation**: if single event is insufficient, define sequence (A then B within window)

### 2.4 Visibility Gaps

If required step produces no accessible record:
- Name the gap
- Indirect signal (e.g., downstream auth success, config drift)
- Limits of indirect signal

### 2.5 Document Evidence per Chokepoint (Evidence Contract)

For each chokepoint C1…Cn, record:

| Evidence ID | Source | Type | Details |
|---|---|---|---|
| SRC-001 | MITRE ATT&CK T1098.004 | Procedure example | "gcloud compute instances add-metadata" |
| SRC-002 | GCP Audit Log docs | API reference | `compute.projects.setCommonInstanceMetadata` |
| SRC-003 | Chronicle parser code | Parser mapping | `parsers/gcp_audit_log.json` lines 45-52 |
| SRC-004 | Local raw sample | Redacted record | `tenant=acme, time=2026-12-07T14:32:11Z, id=abc123` |

**Evidence types** (ranked):
1. **Specification (L1)** — product capability (API doc, schema, parser code) — *Strongest*
2. **Raw Event (L2)** — what one producer emitted (local sample, public dataset)
3. **Local Parsed Record (L3)** — what this installation can query (after parser)
4. **Rule-Derived (L4)** — from existing rule (lead until verified against 1-3) — *Weakest*

Always ask: "Does the cited evidence actually support that exact claim?"

### Sources for Detection Logic & Attack Patterns (Use in Step 2)

| Need | Source | Link | What You Get |
|------|--------|------|--------------|
| **MITRE ATT&CK procedures** | MITRE ATT&CK | [attack.mitre.org](https://attack.mitre.org/) | Technique procedures, detection notes |
| **Implemented analytics (pseudocode)** | MITRE CAR | [car.mitre.org](https://car.mitre.org/) | Analytics with data model, pseudocode, coverage |
| **AD attack detection logic** | Picus Security | [AD Handbook](https://www.picussecurity.com/hubfs/Threat%20Readiness%20-%20Active%20Directory%20Ebook%20-%20Q123/Picus-The-Complete-Active-Directory-Security-Handbook.pdf) | AD attacks + detection recommendations |
| **Tool execution logs (49 tools)** | jpcertcc | [ToolAnalysisResultSheet](https://jpcertcc.github.io/ToolAnalysisResultSheet) | Windows events generated by each tool |
| **Keywords, paths, tool artifacts** | mthcht Awesome Lists | [github.com/mthcht/awesome-lists/Lists](https://github.com/mthcht/awesome-lists/tree/main/Lists) | Keywords, file paths, registry keys per tool |
| **AD security reference** | adsecurity.org | [adsecurity.org](https://adsecurity.org/?page_id=4031) | AD attack descriptions + detection recs |
| **Kerberos detection logic** | Noah (Medium) | [Offensive Kerberos for DE](https://medium.com/@noah_h/offensive-kerberos-techniques-for-detection-engineering-16a81483f676) | Kerberos-specific detection engineering |
| **Real detection writeups** | Red Canary Blog | [redcanary.com/blog/?topic=threat-detection](https://redcanary.com/blog/?topic=threat-detection) | Production detection logic |
| **Deep-dive detection logic** | Elastic Security Labs | [elastic.co/security-labs/topics/detection-engineering](https://www.elastic.co/security-labs/topics/detection-engineering) | Behavior-to-event mappings |
| **Threat hunter playbook analytics** | OTRF Playbook | [threathunterplaybook.com](https://threathunterplaybook.com/) | Analytics by ATT&CK technique |
| **Cloud attack encyclopedia** | HackingTheCloud | [hackingthe.cloud](https://hackingthe.cloud) | Cloud TTPs for test case design |
| **LOLBAS commands for testing** | LOLBAS Project | [lolbas-project.github.io](https://lolbas-project.github.io/) | Living-off-the-land binaries + test commands |
| **LOLOL Farm** | lolol.farm | [lolol.farm](https://lolol.farm/) | LOLBAS collection with test commands |
| **rtt.secdude.de** | rtt.secdude.de | [rtt.secdude.de](https://rtt.secdude.de/) | Commands mapped to MITRE ATT&CK |

---

## Step 3 — Write Native Rule (YARA-L for Google SecOps)

### 3.1 Target Confirmation

- **Product**: Google SecOps (Chronicle) — YARA-L 2.0
- **Schema**: UDM (Unified Data Model) — [field list](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list)
- **Event types**: `GCP_AUDIT_LOG`, `GCP_API_CALL`, etc. — verify parser output
- **Rule type**: Event rule (single event) or Multi-event rule (sequence/correlation)

### 3.2 Locate Raw Records Before Committing to Conditions (Raw Log Worksheet)

**Before writing any condition, find the actual raw event.**

| Condition ID | Source & Collection | Search Layer & Literal | Why This Literal (Evidence ID) | Time, Tenant, Dataset | Raw Field, Value, Record Ref | Finding |
|---|---|---|---|---|---|---|
| C1 | GCP Cloud Audit Logs (Admin Activity) | `protoPayload.methodName:"compute.projects.setCommonInstanceMetadata"` | SRC-002 (API ref) | 2026-12-07, acme-prod, gcp_audit | `protoPayload.methodName` = "compute.projects.setCommonInstanceMetadata" | Found / Not seen / Inaccessible / Proposed |
| C2 | Same | `protoPayload.request.metadata.items.key:"ssh-keys"` | SRC-002 | Same | `protoPayload.request.metadata.items[0].key` = "ssh-keys" | Found / ... |

**Process**:
1. **Rarest operation name first** — `compute.projects.setCommonInstanceMetadata` is rarer than `ssh-keys`
2. **Try alternatives separately** — `sshKeys` (camelCase), `ssh-keys` (kebab-case)
3. **Inspect original record** — capture timestamp, producer, ID, action, result, actor, target, tenant, correlation ID
4. **Control search** — if empty, search known routine event from same producer (e.g., `compute.instances.insert`) to verify collection
5. **Compare raw → parsed** — same record in UDM; note mapping gaps (raw exists but parsed field absent)
6. **Build condition map** — demonstrate each predicate on same record, then combine with AND; alternatives with OR

### 3.3 UDM Field Mapping (from raw log → UDM)

| Raw Field (GCP Audit Log) | UDM Field | Type | Example Value | Verified? | Evidence ID |
|---|---|---|---|---|---|
| `protoPayload.methodName` | `metadata.description` | string | `compute.projects.setCommonInstanceMetadata` | ✓/✗ | SRC-003 |
| `protoPayload.request.metadata.items.key` | `target.resource.attribute.labels["metadata_key"]` | string | `ssh-keys` | ✓/✗ | SRC-003 |
| `protoPayload.authenticationInfo.principalEmail` | `principal.user.userid` | string | `attacker@evil.com` | ✓/✗ | SRC-003 |
| `resource.labels.project_id` | `target.resource.name` | string | `projects/123456789` | ✓/✗ | SRC-003 |
| `protoPayload.request.metadata.items.value` | `target.resource.attribute.labels["metadata_value"]` | string | `user:ssh-rsa AAAA...` | ✓/✗ | SRC-003 |
| `protoPayload.requestId` | `metadata.correlation_id` | string | `abc123-def456` | ✓/✗ | SRC-003 |

**If UDM mapping unknown**: 
1. Search existing Chronicle rules for same log type → copy UDM mappings
2. Check `github.com/chronicle/detection-rules/parsers/` for GCP audit log parser
3. Use [GCP Audit Log schema](https://cloud.google.com/logging/docs/audit#audit_log_entry) to map raw → expected UDM
4. Label rule `status = "experimental"` and add `udm_mapping_unverified = true` in meta
5. Document **verification search** to confirm field existence in local data

### 3.3 Rule Structure (YARA-L 2.0)

```yaral
rule <descriptive_name> {
  meta:
    author = "<name>"
    description = "<one sentence: what a match establishes>"
    mitre_technique = "Txxxx.xxx"
    severity = "HIGH|MEDIUM|LOW"
    status = "experimental|production"
    created = "YYYY-MM-DD"
    modified = "YYYY-MM-DD"
    references = ["<url1>", "<url2>"]
    # Evidence IDs for each condition
    evidence_c1 = "SRC-001"
    evidence_c2 = "SRC-002"
    # Rule design decisions
    unit_of_analysis = "event"  # event | entity | sequence | aggregate
    exclusion_ref_set = "authorized_ssh_key_automation"  # reference set name
    grouping_keys = "target.resource.name, principal.user.userid"
  
  events:
    $e.metadata.event_type = "GCP_AUDIT_LOG"
    $e.metadata.description = "compute.projects.setCommonInstanceMetadata"
    $e.target.resource.type = "project"
    // C1: SSH keys metadata key (evidence: SRC-002, SRC-003)
    (
      $e.target.resource.attribute.labels["metadata_key"] = "ssh-keys"
      or $e.target.resource.attribute.labels["metadata_key"] = "sshKeys"
    )
    // C2: SSH key material present (evidence: SRC-003)
    $e.target.resource.attribute.labels["metadata_value"] != ""
  
  condition:
    $e
  
  // Deduplication / grouping
  match:
    $e.target.resource.name, $e.principal.user.userid
  outcome:
    $risk_score = 80
}
```

### 3.4 Rule Design Checklist

- [ ] **One sentence** stating exactly what a match establishes
  - Example: "A match establishes that a principal modified project-wide SSH keys via the Compute Engine API, potentially enabling persistent unauthorized SSH access to all VMs in the project."
- [ ] **Unit of analysis**: event / entity / sequence / aggregate
- [ ] **Required conditions C1…Cn** with evidence IDs
- [ ] **Alternatives** (OR) documented with evidence
- [ ] **Exclusion scope**: known legitimate actors, service accounts, automation (reference set name)
- [ ] **Actor/target roles** defined (principal, target, intermediary)
- [ ] **Keys for join/correlation**: request ID, resource name, principal
- [ ] **Time window** (if multi-event) justified
- [ ] **Missing-value behavior**: `!= ""` vs `has_field()` vs `array_length()`
- [ ] **Alert grouping**: by project? principal? resource?
- [ ] **Counterexample** the logic might wrongly match
  - Example: Legitimate Terraform run adding SSH keys for new VM bootstrap
- [ ] **Relevant case** it could miss
  - Example: SSH keys added via instance-level metadata (not project-wide) — different API call
- [ ] **Removed conditions that add no supported distinction** — each condition must have evidence
- [ ] **Evidence traceability**: Every condition in `events:` has corresponding `evidence_cX = "SRC-XXX"` in `meta:`

### 3.4.1 Condition-to-Evidence Mapping Template (Required)

| Condition | Raw Field | UDM Field | Evidence ID | Evidence Level | Verified |
|---|---|---|---|---|---|
| C1: methodName = setCommonInstanceMetadata | `protoPayload.methodName` | `metadata.description` | SRC-002 | L1 (API ref) | ✓ |
| C2: metadata_key = ssh-keys | `protoPayload.request.metadata.items.key` | `target.resource.attribute.labels["metadata_key"]` | SRC-003 | L2 (raw sample) | ✓ |
| C3: metadata_value not empty | `protoPayload.request.metadata.items.value` | `target.resource.attribute.labels["metadata_value"]` | SRC-003 | L2 (raw sample) | ✓ |

**If any row has "Unverified" → rule status = experimental**, document verification search in meta.

### 3.5 If UDM Fields Unavailable → Fallback

1. Search existing Chronicle community rules for same log type → copy UDM mappings
2. Check `github.com/chronicle/detection-rules/parsers/` for GCP audit log parser
3. Use [Google Cloud Audit Log reference](https://cloud.google.com/logging/docs/reference/audit) to map raw → expected UDM
4. Label rule `status = "experimental"` and add `udm_mapping_unverified = true` in meta
5. Document **verification search** to confirm field existence in local data

### Sources for UDM Mapping & Event Log Schemas (Use in Step 3)

| Need | Source | Link | What You Get |
|------|--------|------|--------------|
| **Chronicle parsers (UDM mapping)** | Chronicle detection-rules | [github.com/chronicle/detection-rules/parsers](https://github.com/chronicle/detection-rules/tree/main/parsers) | Parser code showing raw → UDM field mapping |
| **GCP Audit Log schema** | Google Cloud | [cloud.google.com/logging/docs/audit](https://cloud.google.com/logging/docs/audit#audit_log_entry) | Raw log structure, field definitions |
| **GCP API reference** | Google Cloud | [compute/projects/setCommonInstanceMetadata](https://cloud.google.com/compute/docs/reference/rest/v1/projects/setCommonInstanceMetadata) | API request/response fields |
| **UDM field list** | Google SecOps | [UDM field list](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) | All UDM fields with types |
| **Windows Event Log reference** | HackTheLogs | [hackthelogs.com](https://www.hackthelogs.com/) | Event IDs, fields, descriptions |
| **Eventlog Compendium** | eventlog-compendium | [eventlog-compendium.streamlit.app](https://eventlog-compendium.streamlit.app/) | Interactive Windows event reference |
| **Ultimate Windows Security** | ultimatewindowssecurity.com | [securitylog/encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/default.aspx?i=j) | Deep-dive per event ID |
| **Sysmon Event IDs** | Microsoft Learn | [Sysmon events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events) | Sysmon event schemas |
| **Azure SigninLogs schema** | Microsoft Learn | [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) | Azure AD sign-in log fields |
| **Microsoft Defender XDR schemas** | Microsoft Learn | [Advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables) | Defender table schemas |
| **GitHub Audit Log events** | GitHub Docs | [Org audit log](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization) | GitHub audit event types |
| **Palo Alto PAN-OS log fields** | Palo Alto Docs | [Syslog field descriptions](https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions) | Firewall log fields |
| **FortiGate log fields** | Fortinet Docs | [Log message reference](https://docs.fortinet.com/document/fortigate/7.6.1/fortios-log-message-reference/357866/log-message-fields) | FortiGate log fields |
| **Cisco ASA/Umbrella/WSA/ESA** | Cisco Docs | Various | Network device log formats |
| **Suricata EVE JSON** | Suricata Docs | [EVE format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) | NIDS log format |
| **Zscaler log formats** | Zscaler Help | [Web/Firewall/DNS logs](https://help.zscaler.com/zia/nss-feed-output-format-web-logs) | Proxy/firewall logs |
| **AWS GuardDuty findings** | AWS Docs | [Finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html) | Cloud threat finding schema |
| **GCP Security Command Center** | Google Cloud | [Threat findings](https://cloud.google.com/security-command-center/docs/concepts-security-sources#threats) | GCP threat finding schema |
| **Nutanix audit logs** | Nutanix Portal | [Audit logs](https://portal.nutanix.com/page/documents/details?targetId=Prism-Central-Alert-Reference-vpc_7_6:tro-logs-vm-audits-pc-r.html) | HCI audit events |
| **GitLab audit events** | GitLab Docs | [Audit event types](https://docs.gitlab.com/user/compliance/audit_event_types/) | GitLab audit schema |

---

## Step 4 — Validate & Hand Off

### 4.1 Test Plan (before rule enablement)

| Test Case | Input | Expected | Engine/Version | Result | Evidence ID |
|---|---|---|---|---|---|
| Known positive (attack replay) | Atomic Red Team / manual `gcloud` | Match | SecOps | Pass/Fail | TEST-001 |
| Legitimate near match (admin adds keys) | Baseline audit logs | No match (or match + ref set exclusion) | SecOps | Pass/Fail | TEST-002 |
| Empty metadata value | Synthetic event | No match | SecOps | Pass/Fail | TEST-003 |
| Missing metadata_key field | Synthetic event | No match | SecOps | Pass/Fail | TEST-004 |
| Duplicate events | Same event 2x | Single alert (grouped) | SecOps | Pass/Fail | TEST-005 |
| Boundary time (ingestion delay) | Event at T, ingested at T+5m | Match within lookback | SecOps | Pass/Fail | TEST-006 |
| Alternative key name (sshKeys) | Synthetic event with camelCase | Match | SecOps | Pass/Fail | TEST-007 |
| Instance-level SSH key (different API) | `compute.instances.addMetadata` | No match | SecOps | Pass/Fail | TEST-008 |

**Test types** (distinct results):
1. **Paper walkthrough** — logic review, no engine
2. **Parser check** — ingest test event, verify UDM output matches expected fields
3. **Target-engine run** — staging rule in SecOps, execute against test data

**Test data sources**:
- **OTRF Security Datasets** — [github.com/OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets/tree/master/datasets) (public malicious/benign)
- **Atomic Red Team** — [github.com/redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team/tree/master/atomics) (replay via `gcloud` or API)
- **Stratus Red Team** — [github.com/DataDog/stratus-red-team](https://github.com/DataDog/stratus-red-team) (cloud atomics)
- **Mordor Dataset** — [github.com/UraSecTeam/mordor](https://github.com/UraSecTeam/mordor) (pre-recorded adversarial simulations)
- **Splunk Attack Data** — [github.com/splunk/attack_data](https://github.com/splunk/attack_data) (various attack datasets)
- **EVTX Attack Samples** — [github.com/sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (Windows event logs)
- **PCAP-ATTACK** — [github.com/sbousseaden/PCAP-ATTACK](https://github.com/sbousseaden/PCAP-ATTACK) (network captures)
- **Malware Traffic Analysis** — [malware-traffic-analysis.net](https://malware-traffic-analysis.net/) (PCAPs + malware)
- **NetreSec PCAPs** — [netresec.com/?page=PcapFiles](https://www.netresec.com/?page=PcapFiles) (public PCAP repos)
- **Synthetic events** — hand-crafted JSON matching raw schema
- **Historical baseline** — 30 days of production audit logs

**Emulation tools for generating test data**:
- **Atomic Red Team** — MITRE ATT&CK-mapped tests
- **Stratus Red Team** — Cloud-focused atomic tests (DataDog)
- **MITRE Caldera** — [caldera.mitre.org](https://caldera.mitre.org/) — Adversary emulation framework
- **Network Flight Simulator** — [github.com/alphasoc/flightsim](https://github.com/alphasoc/flightsim) — Malicious network traffic
- **APT Simulator** — [github.com/NextronSystems/APTSimulator](https://github.com/NextronSystems/APTSimulator) — System compromise simulation
- **Infection Monkey** — [github.com/guardicore/monkey](https://github.com/guardicore/monkey) — Adversary emulation platform
- **GOAD** — [github.com/Orange-Cyberdefense/GOAD](https://github.com/Orange-Cyberdefense/GOAD) — Vulnerable AD lab
- **Eventum** — [github.com/eventum-generator/eventum](https://github.com/eventum-generator/eventum) — Synthetic event streams with correlations
- **MalwLess (MST)** — [github.com/n0dec/MalwLess](https://github.com/n0dec/MalwLess) — Simulate compromise without processes
- **LOLBAS/LOLOL Farm** — Commands for testing TTPs

**Labs for hands-on validation**:
- **Splunk Attack Range** — [github.com/splunk/attack_range](https://github.com/splunk/attack_range)
- **PurpleLab** — [github.com/Krook9d/PurpleLab](https://github.com/Krook9d/PurpleLab)
- **BlueTeam.Lab** — [github.com/op7ic/BlueTeam.Lab](https://github.com/op7ic/BlueTeam.Lab)
- **Detection Lab** — [github.com/clong/DetectionLab](https://github.com/clong/DetectionLab/)
- **SOCLabs** — [soc-labs.top](https://www.soc-labs.top/en/) — Sigma, Splunk, Elastic, OpenSearch practice
- **Constructing Defense** — [course.constructingdefense.com](https://course.constructingdefense.com/constructing-defense)

### 4.2 Gap Table

| Affected Behavior | Gap Type | Impact | Evidence | Smallest Check/Fix |
|---|---|---|---|---|
| First-time SSH key addition | No baseline comparison | Misses initial compromise | SRC-003 | Add reference set of known-good keys per project |
| SSH key parsing (key type, username) | UDM field not parsed | Can't filter automated keys | SRC-007 | Request parser update or post-process in rule |
| Cross-project correlation | Single-project scope | Misses org-wide campaign | — | Multi-event rule with project grouping |
| Ingestion delay > lookback | Collection/routing | Missed detection | TEST-006 | Extend lookback or improve ingestion SLA |

**Gap types**: collection | parsing | logic | validation | response

### 4.3 Analyst Response Guide (for actionable alert)

| Field | Purpose |
|---|---|
| **Severity** | HIGH — persistent access to all VMs in project |
| **Confidence** | MEDIUM — legitimate admins do this; requires baseline |
| **Review Fields** | `principal.user.userid`, `target.resource.name`, `metadata_value` (extract keys), `metadata.description` |
| **First Verification** | Check if principal is in authorized-automation reference set; diff metadata_value against project baseline |
| **Legitimate Explanations** | Terraform/Ansible bootstrap, break-glass access, approved onboarding |
| **Owner / Review Date** | <team>, <YYYY-MM-DD> |

**Distinguish**: 
- **Hunt** = search requiring investigation (no auto-response)
- **Scheduled alert** = response path defined (enrichment → triage → containment)

### 4.4 Deliverables

1. **Coverage matrix** (Step 1 output) — each row has source URL, rule ID, classification rationale
2. **Attack reconstruction + chokepoint table** (Step 2) — each chokepoint has SRC-ID citing exact passage
3. **YARA-L rule** (Step 3) — `meta:` includes `evidence_c1`, `evidence_c2`...; condition-to-evidence table attached
4. **Test results** (Step 4.1) — each test case has TEST-ID, fixture reference, engine version, pass/fail
5. **Gap table** (Step 4.2) — each gap has evidence ID showing what was searched/verified
6. **Analyst response guide** (Step 4.3) — severity/confidence justified by evidence
7. **Source key** — all URLs, doc sections, record IDs, fixture IDs reused across artifacts (single source of truth)

---

## SOURCE CATALOG: COMPLETE REFERENCE (from Awesome-Detection-Engineer)

### §A Detection Rules — Platform Repositories (Step 1)

| Platform | Repository / Link | Key Paths | License |
|---|---|---|---|
| **Sigma (Primary)** | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | `rules/`, `rules-threat-hunting/`, `rules-emerging-threats/` | DRL 1.1 |
| **Elastic** | [elastic/detection-rules](https://github.com/elastic/detection-rules/tree/main/rules) | `rules/integrations/gcp/`, `rules/cloud/`, `rules/endpoint/` | Elastic License 2.0 |
| **Elastic Endpoint** | [elastic/protections-artifacts](https://github.com/elastic/protections-artifacts) | `protections/` | Elastic License 2.0 |
| **Splunk** | [splunk/security_content](https://github.com/splunk/security_content/tree/develop/detections) | `detections/cloud/`, `detections/endpoint/`, `detections/network/` | MIT |
| **Sentinel** | [Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel/tree/master/Detections) | `Detections/`, `Solutions/`, `Hunting Queries/` | MIT |
| **LogPoint** | [Alert Rules](https://docs.logpoint.com/docs/alert-rules/en/latest/index.html) | Vendor docs | Commercial |
| **Datadog** | [Default Rules](https://docs.datadoghq.com/security/default_rules/#all) | Vendor docs | Commercial |
| **Wazuh** | [wazuh/wazuh/ruleset](https://github.com/wazuh/wazuh/tree/master/ruleset) | `ruleset/` | GPLv2 |
| **Chronicle/GCP** | [chronicle/detection-rules](https://github.com/chronicle/detection-rules) | `rules/community/gcp/`, `parsers/` | Apache 2.0 |
| **GCP Security Analytics** | [GoogleCloudPlatform/security-analytics](https://github.com/GoogleCloudPlatform/security-analytics) | `analytics/` | Apache 2.0 |
| **Panther** | [panther-labs/panther-analysis](https://github.com/panther-labs/panther-analysis) | `rules/gcp/`, `rules/aws/`, `rules/azure/` | Commercial |
| **Falco** | [falcosecurity/rules](https://github.com/falcosecurity/rules) | `rules/` | Apache 2.0 |
| **Exabeam** | [ExabeamLabs/Content-Library-CIM2](https://web.archive.org/web/20251221192935/https://github.com/ExabeamLabs/Content-Library-CIM2) | `Content-Library-CIM2/` | MIT |
| **Ridgeline** | [ridgelinecyberdefence/Enterprise-Detection-Engineering](https://github.com/ridgelinecyberdefence/Enterprise-Detection-Engineering) | 9 platforms: KQL, Sigma, Splunk, Athena, PowerShell, Velociraptor, YARA, Suricata, osquery | Apache 2.0 |
| **Sublime (Email)** | [sublime-security/sublime-rules](https://github.com/sublime-security/sublime-rules) | Email attack detection, response, hunting | MIT |
| **Agent Threat Rules** | [Agent-Threat-Rule/agent-threat-rules](https://github.com/Agent-Threat-Rule/agent-threat-rules) | AI-agent/MCP attacks (prompt injection, tool poisoning, context exfiltration) with OWASP LLM/Agentic + MITRE ATLAS mappings | MIT |

**Community Sigma Collections** (search in addition to SigmaHQ):
- [mdecrevoisier/SIGMA-detection-rules](https://github.com/mdecrevoisier/SIGMA-detection-rules)
- [Yamato-Security/hayabusa-rules/sigma](https://github.com/Yamato-Security/hayabusa-rules/tree/main/sigma)
- [tsale/Sigma_rules](https://github.com/tsale/Sigma_rules/tree/main)
- [joesecurity/sigma-rules](https://github.com/joesecurity/sigma-rules/tree/master/rules)
- [mthcht/ThreatHunting-Keywords-sigma-rules](https://github.com/mthcht/ThreatHunting-Keywords-sigma-rules/tree/main/sigma_rules/offensive_tools)
- [mbabinski/Sigma-Rules](https://github.com/mbabinski/Sigma-Rules/tree/main)
- [Inovasys-CS/EDI](https://github.com/Inovasys-CS/EDI/tree/main)
- [RussianPanda95/Sigma-Rules](https://github.com/RussianPanda95/Sigma-Rules)

**KQL Collections** (Sentinel/Defender/XDR):
- [FalconForceTeam/FalconFriday](https://github.com/FalconForceTeam/FalconFriday/tree/master)
- [SecurityAura/DE-TH-Aura](https://github.com/SecurityAura/DE-TH-Aura)
- [reprise99/Sentinel-Queries](https://github.com/reprise99/Sentinel-Queries)
- [Cyb3r-Monk/Threat-Hunting-and-Detection](https://github.com/Cyb3r-Monk/Threat-Hunting-and-Detection/tree/main)
- [0xAnalyst/DefenderATPQueries](https://github.com/0xAnalyst/DefenderATPQueries)
- [Bert-JanP/Hunting-Queries-Detection-Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules/tree/main)
- [SlimKQL/Hunting-Queries-Detection-Rules](https://github.com/SlimKQL/Hunting-Queries-Detection-Rules)
- [cyb3rmik3/KQL-threat-hunting-queries](https://github.com/cyb3rmik3/KQL-threat-hunting-queries)

**Auto-converted / Multi-format Repos** (CI-maintained, schema-validated):
- [Sigma2KQL](https://github.com/Khadinxc/Sigma2KQL) — All SIGMA rules → KQL, weekly sync, plug-and-play
- [TerraSigma](https://github.com/Khadinxc/TerraSigma) — SIGMA → Sentinel Terraform Scheduled Analytics, weekly sync, entity mapping done
- [Detections Digest](https://detections-digest.rulecheck.io) — Newsletter aggregating updates from major detection content sources

**Aggregators & Search Engines**:
- [Detection.FYI](https://detect.fyi/) — Search by technique, log source, action
- [Rulehound](https://rulehound.com/rules) — Detection rules search engine
- [DetectionCode](https://detectioncode.com/) — Detection rules search engine
- [Attack Rule Map](https://attackrulemap.com/) — ATT&CK-mapped open-source rules
- [MITRE CAR](https://car.mitre.org/) — Analytics repository + [coverage](https://car.mitre.org/coverage/)
- [KQL Search](https://www.kqlsearch.com/) — Multi-repo KQL search
- [ClankerUseCase](https://clankerusecase.com) — 7,800+ MITRE-mapped detections (multi-format)

**Commercial (registration required)**:
- [SOC Prime](https://socprime.com/) — Free + paid rules
- [SnapAttack](https://snapattack.com/) — Free + paid rules
- [Anvilogic Armory](https://github.com/anvilogic-forge/armory/tree/main/detections) — Public subset

**Cloud Provider Native Detections** (use as baseline / coverage reference):
- [AWS GuardDuty Findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html) — All finding types, descriptions, data sources
- [Azure Defender for Cloud Alerts](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-reference) — All alerts, descriptions, data sources
- [GCP Security Command Center Findings](https://docs.cloud.google.com/security-command-center/docs/concepts-security-sources#threats) — All findings, descriptions, data sources
- [Center for Threat Informed Defense Security Stack Mappings](https://github.com/center-for-threat-informed-defense/security-stack-mappings) — Azure/AWS built-in detections → MITRE ATT&CK mappings

**Identity/Cloud-specific**:
- [Forestall](https://forestall.io)
- [FalconForce/FalconFriday](https://github.com/FalconForceTeam/FalconFriday)
- [Bert-JanP/Hunting-Queries-Detection-Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules)

---

### §B Detection Logic & Attack Patterns (Step 2)

| Resource | Link | Best For |
|---|---|---|
| **MITRE ATT&CK** | [attack.mitre.org](https://attack.mitre.org/) | Technique procedures, detection notes, mitigation |
| **MITRE CAR** | [car.mitre.org](https://car.mitre.org/) | Implemented analytics, pseudocode, data model, coverage |
| **OTRF ThreatHunter-Playbook** | [threathunterplaybook.com](https://threathunterplaybook.com/) | Analytics by technique, hunting queries |
| **Picus AD Handbook** | [PDF](https://www.picussecurity.com/hubfs/Threat%20Readiness%20-%20Active%20Directory%20Ebook%20-%20Q123/Picus-The-Complete-Active-Directory-Security-Handbook.pdf) | AD attacks + detection logic |
| **Tool Analysis Result Sheet (jpcertcc)** | [jpcertcc.github.io/ToolAnalysisResultSheet](https://jpcertcc.github.io/ToolAnalysisResultSheet) | Windows events from 49 tools execution |
| **mthcht Awesome Lists** | [github.com/mthcht/awesome-lists/Lists](https://github.com/mthcht/awesome-lists/tree/main/Lists) | Keywords, paths, registry keys per tool |
| **adsecurity.org** | [adsecurity.org](https://adsecurity.org/?page_id=4031) | AD attack descriptions + detection recs |
| **Offensive Kerberos for DE** | [Medium](https://medium.com/@noah_h/offensive-kerberos-techniques-for-detection-engineering-16a81483f676) | Kerberos detection engineering |
| **Red Canary Blog (Threat Detection)** | [redcanary.com/blog/?topic=threat-detection](https://redcanary.com/blog/?topic=threat-detection) | Production detection logic writeups |
| **Elastic Security Labs (DE)** | [elastic.co/security-labs/topics/detection-engineering](https://www.elastic.co/security-labs/topics/detection-engineering) | Behavior-to-event mappings |
| **HackingTheCloud** | [hackingthe.cloud](https://hackingthe.cloud) | Cloud TTPs for test case design |
| **LOLBAS Project** | [lolbas-project.github.io](https://lolbas-project.github.io/) | LOLBINs + test commands |
| **LOLOL Farm** | [lolol.farm](https://lolol.farm/) | LOLBAS collection with test commands |
| **rtt.secdude.de** | [rtt.secdude.de](https://rtt.secdude.de/) | Commands mapped to MITRE ATT&CK |
| **ADS Framework (Palantir)** | [github.com/palantir/alerting-detection-strategy-framework](https://github.com/palantir/alerting-detection-strategy-framework) | Structured detection design methodology |
| **Zen of Security Rules** | [br0k3nlab.com/resources/zen-of-security-rules](https://br0k3nlab.com/resources/zen-of-security-rules/) | 19 rules for detection development |
| **Funnel of Fidelity** | [SpecterOps](https://posts.specterops.io/introducing-the-funnel-of-fidelity-b1bb59b04036) | Prioritize detection investment by fidelity vs coverage |
| **Detection Spectrum** | [SpecterOps](https://posts.specterops.io/detection-spectrum-198a0bfb9302) | Atomic → Behavioral → TTP → Capability abstraction |
| **Capability Abstraction** | [SpecterOps](https://posts.specterops.io/capability-abstraction-fbeaeeb26384) | Detect capabilities, not just tools/techniques |
| **CTI Analyst Field Manual** | [1200km.com](https://1200km.com/cti-analyst-field-manual/) | Evidence labels, source reliability, ATT&CK mapping gates, hunting hypotheses, detection backlog workflow |
| **OpenTide** | [OpenTideHQ](https://github.com/OpenTideHQ) | CTI → detection coverage graph, detection-as-code deployment, multi-platform (YARA-L, KQL, Sigma, Splunk, etc.) |
| **ThreatMapper** | [anpa1200/adversarygraph](https://github.com/anpa1200/adversarygraph) | CTI-to-detection workbench: map reports to ATT&CK, compare TTP overlap, identify gaps, export analyst-ready outputs |
| **ZettelForge** | [ThreatRecall/zettelforge](https://github.com/ThreatRecall/zettelforge) | Agentic memory: Sigma/YARA as first-class entities, LLM rule explainer, STIX 2.1 knowledge graph, offline RAG |
| **Deception-as-Detection** | [0x4D31/deception-as-detection](https://github.com/0x4D31/deception-as-detection) | Deception techniques mapped to MITRE ATT&CK |
| **Cloud Threat Landscape** | [Wiz](https://threats.wiz.io/all-techniques) | Cloud threat actors, tools, techniques, targeted technologies database |

---

### §C Attack Samples & Datasets (Step 4 — Test Data)

| Resource | Link | Format | Use For |
|---|---|---|---|
| **OTRF Security Datasets** | [github.com/OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets/tree/master/datasets) | JSON, CSV, EVTX | Malicious/benign from multiple platforms |
| **Mordor Dataset** | [github.com/UraSecTeam/mordor](https://github.com/UraSecTeam/mordor) | JSON, EVTX | Pre-recorded adversarial simulations |
| **Splunk Attack Data** | [github.com/splunk/attack_data](https://github.com/splunk/attack_data) | Various | Attack datasets for replay |
| **EVTX Attack Samples** | [github.com/sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | .evtx | Windows Event Log attack samples |
| **EVTX to MITRE Attack** | [github.com/mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | .evtx | IOCs in EVTX mapped to MITRE |
| **PCAP-ATTACK** | [github.com/sbousseaden/PCAP-ATTACK](https://github.com/sbousseaden/PCAP-ATTACK) | .pcap | Network captures mapped to tactics |
| **Malware Traffic Analysis** | [malware-traffic-analysis.net](https://malware-traffic-analysis.net/) | .pcap + malware | PCAPs with malware samples |
| **NetreSec PCAPs** | [netresec.com/?page=PcapFiles](https://www.netresec.com/?page=PcapFiles) | .pcap | Public PCAP repositories |
| **Secrepo** | [secrepo.com](https://secrepo.com/) | Various | Security data samples |
| **BOTS Dataset v1** | [github.com/splunk/botsv1](https://github.com/splunk/botsv1) | Various | Boss of the SOC v1 — realistic enterprise attack data |
| **BOTS Dataset v2** | [github.com/splunk/botsv2](https://github.com/splunk/botsv2) | Various | Boss of the SOC v2 — updated attack scenarios |
| **BOTS Dataset v3** | [github.com/splunk/botsv3](https://github.com/splunk/botsv3) | Various | Boss of the SOC v3 — latest attack scenarios |
| **EMBER Dataset** | [github.com/endgameinc/ember](https://github.com/endgameinc/ember) | PE features | Benchmark dataset for ML-based malware detection (paper: arxiv.org/abs/1804.04637) |
| **CIC Datasets** | [unb.ca/cic/datasets](https://www.unb.ca/cic/datasets/index.html) | PCAP, CSV, NetFlow | Canadian Institute for Cybersecurity — IDS, DDoS, botnet, web attacks |
| **theZoo** | [github.com/ytisf/theZoo](https://github.com/ytisf/theZoo) | Live malware | Repository of LIVE malware samples for analysis |
| **Public Security Log Sharing** | [log-sharing.dreamhosters.com](http://log-sharing.dreamhosters.com) | Various | Community-shared security logs |

---

### §D Detection Tests & Emulation Tools (Step 4 — Generate Test Data)

| Tool | Link | Purpose |
|---|---|---|
| **Atomic Red Team** | [github.com/redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team/tree/master/atomics) | MITRE ATT&CK-mapped atomic tests |
| **Stratus Red Team** | [github.com/DataDog/stratus-red-team](https://github.com/DataDog/stratus-red-team) | Cloud-focused atomic tests |
| **MITRE Caldera** | [caldera.mitre.org](https://caldera.mitre.org/) | Adversary emulation framework |
| **Network Flight Simulator** | [github.com/alphasoc/flightsim](https://github.com/alphasoc/flightsim) | Generate malicious network traffic |
| **APT Simulator** | [github.com/NextronSystems/APTSimulator](https://github.com/NextronSystems/APTSimulator) | Make system look compromised |
| **Infection Monkey** | [github.com/guardicore/monkey](https://github.com/guardicore/monkey) | Adversary emulation platform |
| **MalwLess (MST)** | [github.com/n0dec/MalwLess](https://github.com/n0dec/MalwLess) | Simulate compromise without processes |
| **LOLBAS Project** | [lolbas-project.github.io](https://lolbas-project.github.io/) | LOLBINs + test commands |
| **LOLOL Farm** | [lolol.farm](https://lolol.farm/) | LOLBAS collection with test commands |
| **rtt.secdude.de** | [rtt.secdude.de](https://rtt.secdude.de/) | Commands mapped to MITRE ATT&CK |
| **GOAD** | [github.com/Orange-Cyberdefense/GOAD](https://github.com/Orange-Cyberdefense/GOAD) | Vulnerable AD lab for practice |
| **Eventum** | [github.com/eventum-generator/eventum](https://github.com/eventum-generator/eventum) | Synthetic event streams with correlations |
| **HackingTheCloud** | [hackingthe.cloud](https://hackingthe.cloud) | Cloud attack encyclopedia |
| **SALO (Synthetic Adversarial Log Objects)** | [github.com/splunk/salo](https://github.com/splunk/salo) | Generate log events without infrastructure — framework for synthetic test data |
| **Matano** | [github.com/matanolabs/matano](https://github.com/matanolabs/matano) | Open-source cloud-native security lake (SIEM alt) — Python detections-as-code, threat hunting, IR on AWS |
| **VAST** | [github.com/tenzir/vast](https://github.com/tenzir/vast) | Network telemetry engine for data-driven security investigations |
| **Rustinel** | [github.com/Karib0u/rustinel](https://github.com/Karib0u/rustinel) | Open-source endpoint detection engine (Windows/Linux) — ETW/eBPF telemetry, evaluates Sigma, YARA, IOC |
| **InnerWarden** | [innerwarden.com](https://www.innerwarden.com/) | Autonomous Linux security agent — 38 eBPF hooks, 48 detectors, 23 correlation rules, real-time detection/response |
| **SOCTalk** | [github.com/soctalk/soctalk](https://github.com/soctalk/soctalk) | Open-source LLM-driven SOC automation for MSPs/MSSPs — two-tier AI pipeline, human-in-loop, multi-tenant, no-code triage |

**Labs for Hands-on Practice**:
- [Splunk Attack Range](https://github.com/splunk/attack_range)
- [PurpleLab](https://github.com/Krook9d/PurpleLab)
- [BlueTeam.Lab](https://github.com/op7ic/BlueTeam.Lab)
- [Detection Lab](https://github.com/clong/DetectionLab/)
- [SOCLabs](https://www.soc-labs.top/en/) — Sigma, Splunk, Elastic, OpenSearch practice
- [Constructing Defense](https://course.constructingdefense.com/constructing-defense)
- [Security Monitoring Labs](https://cybersecurity101.net/labs/security-monitoring/) — 48 free step-by-step labs: Wazuh stack, Linux/Windows (Sysmon) log sources, write/tune rules, test with simulated events, triage alerts, report coverage
- [RedHunt-OS](https://github.com/redhuntlabs/RedHunt-OS) — VM for adversary emulation + threat hunting (attacker arsenal + defender toolkit integrated)
- [HELK](https://github.com/Cyb3rWard0g/HELK) — Hunting ELK (Elasticsearch, Logstash, Kibana) with advanced analytic capabilities
- [Security Onion](https://github.com/Security-Onion-Solutions/security-onion) — Linux distro for threat hunting, monitoring, log management (ELK, Snort, Suricata, Zeek, Wazuh, Sguil)

---

### §E Event Log References & Schema Mapping (Step 3 — UDM Mapping)

| Platform / Vendor | Reference | Link |
|---|---|---|
| **Windows Event Logs** | HackTheLogs | [hackthelogs.com](https://www.hackthelogs.com/) |
| **Windows Event Logs** | Eventlog Compendium | [eventlog-compendium.streamlit.app](https://eventlog-compendium.streamlit.app/) |
| **Windows Event IDs** | Microsoft Learn | [Advanced audit policy](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/advanced-security-audit-policy-settings) |
| **Windows Security Encyclopedia** | Ultimate Windows Security | [ultimatewindowssecurity.com](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/default.aspx?i=j) |
| **Windows Logon Types** | Microsoft Learn | [Logon types](https://learn.microsoft.com/en-us/windows-server/identity/securing-privileged-access/reference-tools-logon-types) |
| **Windows Logon Failure Codes** | Ultimate Windows Security | [Event 4625](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventID=4625) |
| **Sysmon Event IDs** | Microsoft Learn | [Sysmon events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events) |
| **Azure SigninLogs** | Microsoft Learn | [SigninLogs schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) |
| **Azure Risk Detection** | Microsoft Learn | [RiskDetection](https://learn.microsoft.com/en-us/graph/api/resources/riskdetection?view=graph-rest-1.0) |
| **AADSTS Error Codes** | Microsoft Learn | [AADSTS errors](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) |
| **Microsoft Defender XDR Schemas** | Microsoft Learn | [Advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables) |
| **GitHub Audit Logs (Org)** | GitHub Docs | [Org audit events](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization) |
| **GitHub Audit Logs (Enterprise)** | GitHub Docs | [Enterprise audit events](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise) |
| **GitHub Security Logs** | GitHub Docs | [Security log events](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/security-log-events) |
| **Cisco ASA Syslog** | Cisco Docs | [ASA syslog](https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog.html) |
| **Palo Alto PAN-OS Log Fields** | Palo Alto Docs | [Syslog field descriptions](https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions) |
| **Palo Alto Threat Categories** | Palo Alto Docs | [Threat categories](https://docs.paloaltonetworks.com/advanced-threat-prevention/administration/threat-prevention/threat-signature-categories) |
| **Palo Alto App-ID** | Applipedia | [applipedia.paloaltonetworks.com](https://applipedia.paloaltonetworks.com/) |
| **FortiGate Log Types/Subtypes** | Fortinet Docs | [Log types](https://docs.fortinet.com/document/fortigate/7.6.1/fortios-log-message-reference/160372/list-of-log-types-and-subtypes) |
| **FortiGate Log Fields** | Fortinet Docs | [Log fields](https://docs.fortinet.com/document/fortigate/7.6.1/fortios-log-message-reference/357866/log-message-fields) |
| **FortiGuard Encyclopedia** | FortiGuard | [IPS encyclopedia](https://www.fortiguard.com/encyclopedia?type=ips) |
| **Check Point Log Fields** | Check Point Support | [sk144192](https://support.checkpoint.com/results/sk/sk144192) |
| **Cisco Umbrella Log Formats** | Cisco Umbrella Docs | [Proxy/DNS logs](https://docs.umbrella.com/deployment-umbrella/docs/proxy-log-formats) |
| **Cisco WSA/ESA Logs** | Cisco Docs | [WSA access logs](https://www.cisco.com/c/en/us/td/docs/security/wsa/wsa11-0/user_guide/b_WSA_UserGuide/b_WSA_UserGuide_chapter_010111.html#con_1679851) |
| **Juniper Junos Logs** | Juniper Docs | [System logging](https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/system-logging-for-a-security-device.html) |
| **Imperva Log Fields** | Imperva Docs | [Log structure](https://docs.imperva.com/bundle/cloud-application-security/page/more/log-file-structure.htm) |
| **Suricata EVE JSON** | Suricata Docs | [EVE format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) |
| **Zscaler Log Formats** | Zscaler Help | [Web/Firewall/DNS logs](https://help.zscaler.com/zia/nss-feed-output-format-web-logs) |
| **BlueCoat/Edge SWG Logs** | Broadcom Docs | [Access log format](https://techdocs.broadcom.com/us/en/symantec-security-software/web-and-network-security/edge-swg/7-4/getting-started/page-help-administration/page-help-logging/log-formats.html) |
| **SonicWall Log Events** | SonicWall Docs | [Log events reference](https://www.sonicwall.com/techdocs/pdf/sonicos-6-5-4-log-events-reference-guide.pdf) |
| **WatchGuard Log Format** | WatchGuard Docs | [Log catalog](https://www.watchguard.com/help/docs/fireware/12/en-US/log_catalog/12_11_Log-Catalog.pdf) |
| **Sophos Firewall Logs** | Sophos Docs | [Syslog guide](https://docs.sophos.com/nsg/sophos-firewall/19.5/PDF/SF-syslog-guide-19.5.pdf) |
| **Sophos Central Events** | Sophos Docs | [Admin events](https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/LogsReports/Logs/Events/EventTypes/index.html#runtime-detections) |
| **Apache/NGINX/IIS Log Formats** | Respective docs | [Apache](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html) \| [NGINX](https://nginx.org/en/docs/http/ngx_http_log_module.html#access_log) \| [IIS](https://learn.microsoft.com/en-us/previous-versions/iis/6.0-sdk/ms525807\(v=vs.90\)) |
| **GCP Audit Logs** | Google Cloud | [Audit log reference](https://cloud.google.com/logging/docs/audit#audit_log_entry) |
| **AWS GuardDuty Findings** | AWS Docs | [Finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html) |
| **GCP Security Command Center** | Google Cloud | [Threat findings](https://cloud.google.com/security-command-center/docs/concepts-security-sources#threats) |
| **Nutanix Audit Logs** | Nutanix Portal | [Audit logs](https://portal.nutanix.com/page/documents/details?targetId=Prism-Central-Alert-Reference-vpc_7_6:tro-logs-vm-audits-pc-r.html) |
| **GitLab Audit Events** | GitLab Docs | [Audit event types](https://docs.gitlab.com/user/compliance/audit_event_types/) |

**Schema Frameworks & Normalization** (for mapping any log → common model):
| Framework | Link | Purpose |
|---|---|---|
| **OCSF (Open Cybersecurity Schema Framework)** | [schema.ocsf.io](https://schema.ocsf.io/) | Open-source security event schema + framework for creating schemas |
| **OSSEM (Open Source Security Events Metadata)** | [github.com/hunters-forge/OSSEM](https://github.com/hunters-forge/OSSEM) | Community-led documentation & standardization of security event logs from diverse sources |
| **Elastic Common Schema (ECS)** | [elastic.co/docs/reference/ecs](https://www.elastic.co/docs/reference/ecs/ecs-getting-started) | Elastic's normalization framework for security data |
| **Splunk Common Information Model (CIM)** | [docs.splunk.com/CIM](https://docs.splunk.com/Documentation/CIM/5.0.0/User/Overview) | Splunk's proprietary model for normalizing security data |
| **Exabeam CIM** | [github.com/ExabeamLabs/CIMLibrary](https://github.com/ExabeamLabs/CIMLibrary) | Exabeam's normalization framework |

---

### §F Logging Configuration & Best Practices (Prerequisites for Collection)

| Resource | Link | Focus |
|---|---|---|
| **OWASP Logging Cheatsheet** | [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) | General logging best practices |
| **Microsoft Monitoring AD** | [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/monitoring-active-directory-for-signs-of-compromise) | AD monitoring config |
| **Microsoft Windows Audit Policy** | [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) | Audit policy recommendations |
| **Malware Archaeology Cheatsheets** | [malwarearchaeology.com/cheat-sheets](https://www.malwarearchaeology.com/cheat-sheets) | Windows logging cheatsheets |
| **Auditd Config (Neo23x0)** | [github.com/Neo23x0/auditd](https://github.com/Neo23x0/auditd/blob/master/audit.rules) | Linux auditd rules |
| **Sysmon Config (SwiftOnSecurity)** | [github.com/SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) | Sysmon configuration |
| **Sysmon Config (Olaf Hartong)** | [github.com/olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular) | Modular Sysmon config |
| **KQL for Validating Audit Policy** | [blog.nviso.eu](https://blog.nviso.eu/2024/09/05/validate-your-windows-audit-policy-configuration-with-kql/) | Audit policy validation |
| **Apache Logging Config** | [httpd.apache.org](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html#logformat) | Apache log format |
| **NGINX Access Log Config** | [docs.nginx.com](https://docs.nginx.com/nginx/admin-guide/monitoring/logging/#setting-up-the-access-log) | NGINX logging |
| **Sysmon for Linux** | [github.com/Sysinternals/SysmonForLinux](https://github.com/Sysinternals/SysmonForLinux) | Linux port of Sysmon |
| **go-audit** | [github.com/slackhq/go-audit](https://github.com/slackhq/go-audit) | Alternative to Linux auditd daemon |
| **osquery Configuration** | [github.com/palantir/osquery-configuration](https://github.com/palantir/osquery-configuration) | osquery for incident detection & response |
| **Zeek Agent** | [github.com/zeek/zeek-agent](https://github.com/zeek/zeek-agent) | Endpoint monitoring agent providing host activity to Zeek |

---

### §G Rule Conversion & Translation Tools (Cross-platform)

| Tool | Link | Purpose |
|---|---|---|
| **Uncoder IO** | [uncoder.io](https://uncoder.io/) | Detection logic query converter (Sigma ↔ KQL ↔ SPL ↔ YARA-L ↔ etc.) |
| **Detection Studio** | [detection.studio](https://detection.studio/) | Sigma to SIEM query converter |
| **Sigma CLI** | [github.com/SigmaHQ/sigma/tree/master/tools/sigmac](https://github.com/SigmaHQ/sigma/tree/master/tools/sigmac) | Sigma compiler for backend targets |
| **ADS Framework** | [github.com/palantir/alerting-detection-strategy-framework](https://github.com/palantir/alerting-detection-strategy-framework) | Structured detection design documentation |
| **rsigma** | [github.com/timescale/rsigma](https://github.com/timescale/rsigma) | Complete Sigma toolkit: parser, evaluation engine, rule conversion, streaming runtime, linter, CLI, MCP, LSP |
| **sigconverter.io** | [sigconverter.io](https://sigconverter.io/) | Open-source Sigma rule converter for most SIEMs |
| **Sigma2KQL** | [github.com/Khadinxc/Sigma2KQL](https://github.com/Khadinxc/Sigma2KQL) | SIGMA → KQL, weekly auto-sync, plug-and-play |
| **TerraSigma** | [github.com/Khadinxc/TerraSigma](https://github.com/Khadinxc/TerraSigma) | SIGMA → Sentinel Terraform Scheduled Analytics, weekly sync, entity mapping done |

---
### §G2 Detection-as-Code / CI/CD Platforms (Pipeline Automation)

| Platform | Link | Purpose |
|---|---|---|
| **Matano** | [github.com/matanolabs/matano](https://github.com/matanolabs/matano) | Open-source cloud-native security lake — Python detections-as-code, real-time correlation, threat hunting, IR on AWS |
| **StreamAlert** | [github.com/airbnb/streamalert](https://github.com/airbnb/streamalert) | Serverless real-time data analysis — ingest, analyze, alert on any environment |
| **ElastAlert** | [github.com/Yelp/elastalert](https://github.com/Yelp/elastalert) | Alerting on anomalies, spikes, patterns from Elasticsearch |
| **Shuffle** | [github.com/Shuffle/Shuffle](https://github.com/Shuffle/Shuffle) | General-purpose security automation platform |
| **Sublime Platform** | [github.com/sublime-security/sublime-platform](https://github.com/sublime-security/sublime-platform) | Email threat detection/response/hunting — detections-as-code for phishing |
| **Substation** | [github.com/brexhq/substation](https://github.com/brexhq/substation) | Cloud-native data pipeline & transformation toolkit for security teams |
| **Dispatch** | [github.com/Netflix/dispatch](https://github.com/Netflix/dispatch) | Crisis management orchestration framework |
| **Threat Bus** | [github.com/tenzir/threatbus](https://github.com/tenzir/threatbus) | Threat intelligence dissemination layer — connect tools via pub/sub |
| **Detection as Code in Splunk** | [Splunk Blog Part 1](https://www.splunk.com/en_us/blog/security/ci-cd-detection-engineering-splunk-security-content-part-1.html) | Multi-part series: CI/CD for detection engineering in Splunk |

---
### §G3 Endpoint Monitoring Tools (Telemetry Collection)

| Tool | Link | Purpose |
|---|---|---|
| **osquery** | [osquery.io](https://osquery.io) | SQL-powered OS instrumentation, monitoring, analytics |
| **Velociraptor** | [github.com/Velocidex/velociraptor](https://github.com/Velocidex/velociraptor) | Endpoint visibility & collection tool |
| **Sysdig** | [github.com/draios/sysdig](https://github.com/draios/sysdig) | Deep Linux system visibility (strace + tcpdump + htop + iftop + lsof) |
| **Sysmon** | [learn.microsoft.com/sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) | Windows system service — monitors/logs system activity to Event Log |
| **Sysmon for Linux** | [github.com/Sysinternals/SysmonForLinux](https://github.com/Sysinternals/SysmonForLinux) | Linux port of Sysmon |
| **go-audit** | [github.com/slackhq/go-audit](https://github.com/slackhq/go-audit) | Alternative to Linux auditd daemon |
| **OSSEC** | [github.com/ossec/ossec-hids](https://github.com/ossec/ossec-hids) | Open-source HIDS |
| **Wazuh** | [github.com/wazuh/wazuh](https://github.com/wazuh/wazuh) | Open-source security platform |
| **Zeek Agent** | [github.com/zeek/zeek-agent](https://github.com/zeek/zeek-agent) | Endpoint monitoring agent providing host activity to Zeek |

---
### §G4 Network Monitoring Tools (Telemetry Collection)

| Tool | Link | Purpose |
|---||---|
| **Zeek** | [github.com/zeek/zeek](https://github.com/zeek/zeek) | Network security monitoring (formerly Bro) |
| **Suricata** | [suricata-ids.org](https://suricata-ids.org) | Network threat detection engine |
| **Snort** | [snort.org](https://snort.org) | Network intrusion detection |
| **Arkime** | [github.com/arkime/arkime](https://github.com/arkime/arkime) | Large-scale full packet capture & search |
| **Stenographer** | [github.com/google/stenographer](https://github.com/google/stenographer) | Full-packet-capture tool |
| **Joy** | [github.com/cisco/joy](https://github.com/cisco/joy) | Network flow data & intraflow analysis |
| **Netcap** | [github.com/dreadl0ck/netcap](https://github.com/dreadl0ck/netcap) | Secure, scalable network traffic analysis framework |

---
### §G5 Email Monitoring

| Tool | Link | Purpose |
|---|---|---|
| **Sublime Platform** | [github.com/sublime-security/sublime-platform](https://github.com/sublime-security/sublime-platform) | Email threat detection engine — detections-as-code for phishing |

---

### §H Coverage Measurement & Maturity Frameworks (Program-level)

| Framework | Link | Purpose |
|---|---|---|
| **DeTT&CT** | [github.com/rabobank-cdc/DeTTECT](https://github.com/rabobank-cdc/DeTTECT/) | Score log quality, visibility, detection coverage, threat actor behaviors |
| **MITRE D3fend** | [d3fend.mitre.org](https://d3fend.mitre.org/) | Cybersecurity countermeasures knowledge base |
| **Detection Engineering Maturity Matrix** | [detectionengineering.io](https://detectionengineering.io/) | Measure detection capability maturity |
| **DML Model (Ryan Stillions)** | [ryanstillions.blogspot.com](https://ryanstillions.blogspot.com/2014/04/the-dml-model_21.html) | Detection engineering maturity model |
| **MaGMa Use Case Framework** | [PDF](https://www.betaalvereniging.nl/wp-content/uploads/FI-ISAC-use-case-framework-verkorte-versie.pdf) | Threat detection use case methodology |
| **DRAPE Index (Alex Teixeira)** | [detect.fyi](https://detect.fyi/introducing-the-drape-index-how-to-measure-in-success-in-a-threat-detection-practice-154fd977f731) | Measure (in)success in threat detection |
| **DE Cheatsheet (Florian Roth)** | [x.com/cyb3rops](https://x.com/cyb3rops/status/1592879894396293121) | Prioritizing detection development |
| **Azure Security Control Mappings** | [GitHub](https://center-for-threat-informed-defense.github.io/security-stack-mappings/Azure/README.html) | Azure controls → MITRE ATT&CK |
| **NCSC Detection Practices** | [ncsc.gov.uk](https://www.ncsc.gov.uk/collection/building-a-security-operations-centre/detection/detection-practices) | Detection process guidelines |
| **EDR Telemetry (tsale)** | [github.com/tsale/EDR-Telemetry](https://github.com/tsale/EDR-Telemetry/tree/main) | EDR telemetry comparison/generator |
| **xCyclopedia** | [github.com/strontic/xcyclopedia](https://github.com/strontic/xcyclopedia) | Executable binary documentation |
| **Adversarial DE Framework** | [github.com/NikolasBielski/Adversarial-Detection-Engineering-Framework](https://github.com/NikolasBielski/Adversarial-Detection-Engineering-Framework) | Reasoning about False Negatives |
| **OpenTide** | [OpenTideHQ](https://github.com/OpenTideHQ) | CTI → detection coverage graph, detection-as-code deployment, multi-platform rule engine (YARA-L, KQL, Sigma, Splunk, etc.) |
| **ThreatMapper** | [anpa1200/adversarygraph](https://github.com/anpa1200/adversarygraph) | CTI-to-detection workbench: map reports to ATT&CK, TTP overlap, gap identification, analyst-ready exports |
| **Control Assurance Lab** | [github.com/gyubin02/control-assurance-lab](https://github.com/gyubin02/control-assurance-lab) | Reproducible matched-intervention experiments: distinguish target-control failures from downstream safeguard masking |
| **Detection Engineering AI Maturity Framework** | [infosecb.github.io/detection-engineering-ai-maturity](https://infosecb.github.io/detection-engineering-ai-maturity/) | 4 maturity levels × 10 dimensions for assessing AI/LLM use across detection lifecycle |
| **Elastic DEBMM** | [elastic.co/security-labs/threat-command/elastic-releases-debmm](https://www.elastic.co/security-labs/threat-command/elastic-releases-debmm) | Qualitative + quantitative threat detection program maturity model |
| **Snowflake Threat Detection Maturity Framework** | [medium.com/snowflake/threat-detection-maturity-framework-23bbb74db2bc](https://medium.com/snowflake/threat-detection-maturity-framework-23bbb74db2bc) | Maturity matrix for measuring detection program success |
| **Detection Development Lifecycle** | [medium.com/snowflake/detection-development-lifecycle-af166fffb3bc](https://medium.com/snowflake/detection-development-lifecycle-af166fffb3bc) | Snowflake's implementation of the detection development lifecycle |

---

### §I Learning Resources: Blogs, Newsletters, Articles, Books, Training

**Blogs (Regular DE Content)**:
- [FalconForce Blog](https://falconforce.nl/blogs/) — Detection engineering
- [Red Canary Blog](https://redcanary.com/blog) — Threat detection
- [Red Canary — Threat Detection Category](https://redcanary.com/blog/?topic=threat-detection)
- [Elastic Security Labs](https://www.elastic.co/security-labs) — Detection engineering
- [Elastic Security Labs — DE Category](https://www.elastic.co/security-labs/topics/detection-engineering)
- [Samir Bousseaden (Elastic)](https://www.elastic.co/security-labs/author/samir-bousseaden)
- [SpecterOps Blog](https://specterops.io/blog) — Detection, tradecraft
- [SpecterOps — On Detection (Jared Atkinson)](https://posts.specterops.io/on-detection/home)
- [Alex Teixeira (Medium)](https://ateixei.medium.com/) — Detection engineering
- [Detection at Scale](https://www.detectionatscale.com/) — DE articles

**Newsletters & Aggregators**:
- [Detection Engineering Weekly (Zack Allen)](https://www.detectionengineering.net/) — Weekly
- [Detect.FYI](https://detect.fyi/) — Aggregated articles
- [Detections Digest](https://detections-digest.rulecheck.io) — Updates from major detection content sources

**Key Articles (30+)** — See full list in `awesome-detection-engineer-sources.md` §12
- Prioritizing Detection Engineering (Ryan McGeehan)
- Detection Development Lifecycle (Haider Dost)
- Elastic DEBMM (Elastic Security Labs)
- Compound Probability (VanVleet)
- ADS Framework (Palantir)
- DeTT&CT Mapping (Renaud Frère / mbsecure.nl)
- Deploying Detections at Scale (Gijs Hollestelle)
- Building Detection-as-Code Pipeline (ThreatPunter)
- Pyramid of Pain
- Atomic vs Stateful Detection Rules
- Detection-as-Code Testing (Kyle Bailey)
- DRAPE Index (Alex Teixeira)
- Data Science for DE Maintenance (Agapios Tsolakis)
- Practicing Detection-as-Code Series (Stamatis Chatzimangou)
- Funnel of Fidelity (SpecterOps)
- Detection Spectrum (SpecterOps)
- Capability Abstraction (SpecterOps)
- How Google Does It: Modernizing Threat Detection (Chuvakin, Nguyen)
- Lessons Learned in Detection Engineering (Starting Up Security)
- Research-Driven Process for Detection Engineering Inputs (Alex Teixeira)
- Reverse Engineering the Analyst: Building ML Models for the SOC (Mandiant)
- Intelligence-Driven Computer Network Defense (Lockheed Martin - Kill Chain paper)
- Diamond Model of Intrusion Analysis
- EXPOSURE: Finding Malicious Domains via Passive DNS (UCSB)

**Books**:
- *Automating Security Detection Engineering* (Packt, 2024)
- *Practical Threat Detection Engineering* (Packt, 2023)
- *Malware Analysis and Detection Engineering* (Springer)
- *A Dance of Red and Blue* (2024)

**Trainings**:
- [XINTRA: Attacking and Defending Azure & M365](https://www.xintra.org/courses/1-attacking-and-defending-azure-m365)
- [SpecterOps: Adversary Tactics - Detection](https://specterops.io/training/adversary-tactics-detection/)
- [FalconForce: Advanced Detection Engineering in Enterprise](https://falconforce.nl/services/training)
- [TCM Security: Detection Engineering for Beginners](https://academy.tcm-sec.com/p/detection-engineering-for-beginners)
- [LetsDefend: Detection Engineering Path](https://letsdefend.io/detection-engineering)
- [SANS SEC555: Detection Engineering and SIEM Analytics](https://www.sans.org/cyber-security-courses/detection-engineering-siem-analytics/)
- [SANS SEC511: Advanced Threat Detection and Monitoring](https://www.sans.org/cyber-security-courses/cybersecurity-engineering-advanced-threat-detection-monitoring/)

**Podcasts**:
- [Detection Challenging Paradigms (SpecterOps)](https://creators.spotify.com/pod/show/dcppodcast)
- [Detection at Scale](https://podcasts.apple.com/us/podcast/detection-at-scale/id1582584270)

**Videos**:
- [Atomics on a Friday (YouTube)](https://www.youtube.com/@atomicsonafriday/streams)
- [Detection as Code: DEV Using CI/CD (RSA)](https://www.youtube.com/watch?v=_JEvyem4ryg)
- [Detection-as-Code: Why It Works (Kyle Bailey, BSides)](https://www.youtube.com/watch?v=VaZp7A6Q9zE)

**Conferences**:
- [DEATHcon](https://deathcon.io/) — Detection Engineering & Threat Hunting

**Twitter/X Accounts**:
- [@sigma_hq](https://x.com/sigma_hq), [@cyb3rops](https://x.com/cyb3rops), [@frack113](https://x.com/frack113), [@nas_bench](https://x.com/nas_bench), [@SBousseaden](https://x.com/SBousseaden), [@ateixei](https://x.com/ateixei), [@SecurityAura](https://x.com/SecurityAura), [@Oddvarmoe](https://x.com/Oddvarmoe), [@jaredcatkinson](https://x.com/jaredcatkinson), [@olafhartong](https://x.com/olafhartong), [@bohops](https://x.com/bohops), [@nextronresearch](https://x.com/nextronresearch), [Awesome Detection List](https://x.com/i/lists/952735755838738432)

**Other Aggregator Projects**:
- [infosecB/awesome-detection-engineering](https://github.com/infosecB/awesome-detection-engineering)
- [0x4D31/awesome-threat-detection](https://github.com/0x4D31/awesome-threat-detection)
- [rfackroyd/detection-engineering-starter-pack](https://github.com/rfackroyd/detection-engineering-starter-pack)
- [jatrost/awesome-kubernetes-threat-detection](https://github.com/jatrost/awesome-kubernetes-threat-detection)
- [meirwah/awesome-incident-response](https://github.com/meirwah/awesome-incident-response)
- [cugu/awesome-forensics](https://github.com/cugu/awesome-forensics)
- [paralax/awesome-honeypots](https://github.com/paralax/awesome-honeypots)
- [rshipp/awesome-malware-analysis](https://github.com/rshipp/awesome-malware-analysis)
- [InQuest/awesome-yara](https://github.com/InQuest/awesome-yara)
- [sbilly/awesome-security](https://github.com/sbilly/awesome-security)
- [4ndersonLin/awesome-cloud-security](https://github.com/4ndersonLin/awesome-cloud-security)
- [Detection and Response Pipeline](https://github.com/0x4D31/detection-and-response-pipeline) — Tools for each pipeline component with real-world examples

---

### §J Data Manipulation Online Tools (Daily Work)

| Tool | Link | Purpose |
|---|---|---|
| **Regex101** | [regex101.com](https://regex101.com/) | Regex testing |
| **Regexr** | [regexr.com](https://regexr.com/) | Regex testing |
| **CyberChef** | [gchq.github.io/CyberChef](https://gchq.github.io/CyberChef/) | Decoding, decrypting, data manipulation |
| **JSON Formatter** | [jsonformatter.curiousconcept.com](https://jsonformatter.curiousconcept.com/#) | JSON beautify |
| **JSONCrack** | [jsoncrack.com/editor](https://jsoncrack.com/editor) | JSON/YML/CSV/XML editor |
| **JSONing** | [jsoning.com](https://jsoning.com/) | Multiple JSON tools |
| **Remove Duplicates Online** | [remove-duplicates-online.org](https://www.remove-duplicates-online.org/remove-duplicate-lines) | Line deduplication (IOCs, URLs) |
| **Grok Debugger** | [grokdebugger.com](https://grokdebugger.com/) | Text manipulation |
| **Text Mechanic** | [textmechanic.com](https://textmechanic.com/) | Text manipulation |
| **Text Fixer** | [textfixer.com](https://www.textfixer.com/) | Text manipulation |
| **Hash Calculator** | [md5calc.com/hash](https://md5calc.com/hash) | Hash calculation |
| **Diff Checker** | [diffchecker.com](https://www.diffchecker.com/) | Diff comparison |
| **CSVJSON** | [csvjson.com/csv2json](https://csvjson.com/csv2json) | CSV ↔ JSON converter |
| **ChatGPT** | [chatgpt.com](https://chatgpt.com/) | Data transformation |
| **ATT&CK Navigator** | [mitre-attack.github.io/attack-navigator](https://mitre-attack.github.io/attack-navigator/enterprise/) | Track detection coverage, visibility, ATT&CK mapping |
| **Uncoder** | [uncoder.io](https://uncoder.io) | Online translator for SIEM queries, Sigma rules, API requests |
| **DeepBlueCLI** | [github.com/sans-blue-team/DeepBlueCLI](https://github.com/sans-blue-team/DeepBlueCLI) | PowerShell module for hunt teaming via Windows Event Logs |
| **LogSlash** | [github.com/FoxIO-LLC/LogSlash](https://github.com/FoxIO-LLC/LogSlash) | Standard for reducing log volume without sacrificing analytical capability |
| **SOC-Multitool** | [github.com/zdhenard42/SOC-Multitool](https://github.com/zdhenard42/SOC-Multitool) | Browser extension streamlining investigations |
| **Zeek Analysis Tools (ZAT)** | [github.com/SuperCowPowers/zat](https://github.com/SuperCowPowers/zat) | Processing/analysis of Zeek network data with Pandas, scikit-learn, Kafka, Spark |
| **msticpy** | [github.com/microsoft/msticpy](https://github.com/microsoft/msticpy) | Python library for InfoSec investigation/hunting in Jupyter Notebooks |
| **data_hacking** | [github.com/SuperCowPowers/data_hacking](https://github.com/SuperCowPowers/data_hacking) | Examples using IPython, Pandas, Scikit Learn for security data |

---

## Search Tips per Source (Quick Reference)

| Source | Search Technique |
|---|---|
| **SigmaHQ** | `gh api /repos/SigmaHQ/sigma/contents/rules/cloud/gcp --jq '.[].name'` then fetch raw |
| **Elastic** | `gh search code "gcp" "ssh" --repo elastic/detection-rules --language TOML` |
| **Splunk** | `gh search code "gcp" "ssh" --repo splunk/security_content --extension yml` |
| **Sentinel** | `gh search code "GCP" --repo Azure/Azure-Sentinel --extension yml` |
| **Chronicle** | Check `parsers/` for UDM mappings; `rules/community/gcp/` for YARA-L |
| **Detection.FYI** | Search by technique ID, then follow to original repo |
| **SOC Prime** | If accessible, filter by ATT&CK tag + platform |
| **Vendor blogs** | `site:redcanary.com "ssh" "gcp"` or `site:elastic.co/security-labs "gcp"` |
| **MITRE CAR** | Search by technique ID on [car.mitre.org](https://car.mitre.org/) |
| **OTRF Playbook** | Search by technique on [threathunterplaybook.com](https://threathunterplaybook.com/) |

---

## Evidence Hierarchy (Strongest → Weakest)

| Level | Description | Example |
|---|---|---|
| **L1: Specification** | Product capability, API contract, parser code | GCP Audit Log API ref, Chronicle parser source |
| **L2: Raw Event** | What one producer emitted (local sample, public dataset) | Redacted JSON from production tenant |
| **L3: Local Parsed Record** | What this installation can query (after parser) | UDM event from SecOps UI |
| **L4: Rule-Derived** | From existing rule (lead until verified against L1-L3) | Sigma rule condition |

**Rule**: Never write a condition without at least L2 evidence. L4 alone is a lead.

---

## Fine-Tuning (Separate Skill)

**Fine-tuning is a separate skill** (`fine-tune-skill`). Do not mix with this workflow.

When fine-tuning is needed:
1. Preserve original rule text, ID, revision, schedule, exceptions
2. Establish baseline: log completeness, rule executions, matches, alerts after grouping, reviewed labels
3. Inspect noisy/missed cases → locate cause in collection, parsing, matching, grouping, timing, routing
4. Change one thing per experiment (verified field or narrow exception with owner/justification/expiry)
5. Compare both revisions on identical records with same schedule/parser
6. Report old/new counts, precision/recall on labeled set, time window, evidence IDs
7. Deliver revised rule + test outcomes + rollout plan (shadow run, stop condition, rollback)

---

## Evidence Contract

- Every factual assertion, condition, field mapping, coverage statement, test result → **source ID**
- Reuse IDs across related rows (SRC-001, SRC-002…)
- Public claims: URL + section/revision
- Local observations: redacted record ID + time
- Test results: fixture ID or test run ID
- Negative findings: record search scope
- Design decisions: rationale + evidence that would change them
- Unsupported claims: label `UNKNOWN`

---

## Output Format

Lead with: **Rule verdict + test status** (e.g., "YARA-L rule written, parser check passed, staging test pending")

Then proportionally: discovery searches → behavior-to-event evidence → rule logic → tests → gaps → source key
