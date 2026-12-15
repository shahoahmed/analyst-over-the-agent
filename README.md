# Analyst over the Agent: Testing AI Triage on a Real Kerberoasting Attack

> A fully functional SOC detection engineering lab simulating real-world identity-based attacks against Active Directory, with custom Elastic SIEM detection rules, Python ML alert scoring, and local LLM triage via Ollama.

**Built by:** Shaho Ahmed | Cybersecurity Engineer | Detection Engineering | SOC  
**GitHub:** [shahoahmed](https://github.com/shahoahmed) | **LinkedIn:** [shaho-ahmed](https://linkedin.com/in/shaho-ahmed)

---

## AI Triage: Honest Evaluation (Analyst over the Agent)

The local LLM triage layer was measured, not assumed. A set of 12 alerts was hand-labeled
from this lab's own Windows logs (6 real attacks, 6 benign look-alikes) and each was run 5
times through the triage prompt, in two conditions: alert metadata only, and metadata plus
the raw event fields. Harness and raw output: `ai-layer/eval_triage.py`,
`ai-layer/eval/`.

| Metric | Metadata only | + Raw event fields |
|---|---|---|
| Verdict accuracy vs. analyst labels | 28/60 (47%) | 25/60 (42%) |
| Attacks correctly caught | 24/30 | 21/30 |
| Benign events escalated to TRUE POSITIVE | 26/30 | 26/30 |
| Attacks with the correct MITRE technique ID | 0/30 | 0/30 |

**Where AI helped:** readable draft summaries, fully local and private. It flagged 24/30
attacks, but it also flagged 26/30 benign events, so that is not real detection skill: always
answering TRUE POSITIVE would score 50%, higher than either condition. **Where AI failed:** it escalated 26/30 benign events (a yes-man), it
pattern-matched the rule name instead of the evidence (it called a benign AES `0x12` ticket
a "Kerberoasting vulnerability" with the `0x12` field in plain sight), and it never produced
the correct MITRE ID (Kerberoasting is **T1558.003**; it emitted T1003, T1012, and invented
IDs like `TA0056`). Adding raw fields did not help. **Limits of this test:** with metadata only, the 8
Kerberoasting alerts (3 attacks, 5 benign) are identical except for the timestamp, so that
condition cannot be solved reliably. The 5 benign ones are AES tickets the RC4 rule would not
have fired on; they were added as look-alikes. **Takeaway:** the LLM is a triage
accelerator, not a decision-maker; the analyst confirms the verdict against the raw 4769
fields. Full write-up and figures: `ai-layer/eval/README-ai-triage-findings.md`,
`screenshots/analyst-over-agent/`.

---

## Live End-to-End Validation (Attack to Containment)

Run live against the lab (times UTC, one run; names/IPs genericized in screenshots):

![End-to-end timeline](screenshots/06-end-to-end-timeline.png)

*"Path closed" in this figure means the RC4 path. AES tickets can still be requested.*

| Time | Phase | What happened |
|---|---|---|
| 08:41 | Attack | Impacket `GetUserSPNs` from Kali requested an RC4 (`0x17`) ticket for the SPN account (a Domain Admin); Impacket returned a `$krb5tgs$23$` hash. |
| 08:42 | Detect | Custom rule fired a High Kerberoasting alert (risk 73); the NTLM bind also raised Pass-the-Hash alerts. |
| 09:00 | Contain | On the DC: reset the service account password (event 4724) and set it AES-only, `msDS-SupportedEncryptionTypes=24` (event 4738), disabling RC4. |
| 09:01 | Verify | The identical attack now returned only an AES (`0x12`, `$krb5tgs$18$`) ticket. No RC4 issued, no new alert. AES tickets can still be attacked offline, so the new 25-character random password is the main protection. |

See `screenshots/analyst-over-agent/09-containment-and-proof.png`. The Kali terminal capture
(`01-attack-kerberoast-kali.png`) is from a later re-run the same night, not the 08:41 attack.

---

## Why This Project

Identity attacks are the number one intrusion vector in 2026. 75% of breaches start with compromised credentials. This lab was built to demonstrate hands-on detection engineering capability across the full kill chain: simulate the attack, ingest the telemetry, write the detection rule, score the alert with ML, and triage it with a local LLM.

Every technique simulated is mapped to MITRE ATT&CK and reflects active threat actor TTPs tracked in Mandiant M-Trends 2026 and the SANS 2025 Global SOC Survey.

---

## Lab Architecture

```
[Kali Linux Attacker]          [Windows Server 2022 Domain Controller]
   10.0.0.50                        10.0.0.10
        |                                      |
        |     Host-Only Network (VirtualBox)   |
        |______________________________________|
                           |
                   [Elastic SIEM]
                   Ubuntu 22.04
                   10.0.0.20
                   Elasticsearch + Kibana 8.19.18
```

All VMs run on VirtualBox with a host-only network for isolation. No internet exposure during attack simulations.

---

## Lab Architecture Diagram

![Lab Architecture](screenshots/01-lab-architecture.png)

*The three lab VMs (Kali attacker, Windows Server 2022 DC, Elastic SIEM) and how events flow from attack to analyst verdict*

---

## Attack Techniques Simulated

All techniques are mapped to MITRE ATT&CK and executed using Atomic Red Team and Impacket.

| Technique | MITRE ID | Tool Used | Description |
|---|---|---|---|
| LSASS Credential Dump | T1003.001 | comsvcs.dll via Atomic Red Team | Dumps LSASS memory to extract credential hashes |
| Kerberoasting | T1558.003 | Impacket GetUserSPNs (Kali) / PowerShell Invoke-Kerberoast | Requests an RC4 (0x17) TGS ticket for a service-account SPN for offline cracking |
| DCSync | T1003.006 | Impacket secretsdump from Kali | Replicates domain credentials using DRSUAPI |
| Scheduled Task Persistence | T1053.005 | Atomic Red Team | Creates multiple persistence mechanisms via schtasks |
| Pass-the-Hash | T1550.002 | Impacket/netexec from Kali | Lateral movement using stolen NTLM hashes |
| Token Impersonation | T1134 | Atomic Red Team | Privilege escalation via token manipulation |

---

## Detection Engineering

### Custom KQL Detection Rule

Built a custom Elastic detection rule targeting RC4 Kerberoasting ticket requests, the pattern produced by Impacket GetUserSPNs, PowerShell Invoke-Kerberoast and similar tools:

```kql
winlog.event_id: "4769" and winlog.event_data.TicketEncryptionType: "0x17"
```

This fires on Windows Security Event 4769 with RC4 encryption type 0x17, which indicates a Kerberoasting attempt targeting a service account SPN.

**Rule config:**
- Severity: High
- Risk Score: 73
- MITRE: T1558.003
- Schedule: 1 minute intervals
- Look-back: 1 hour

### Alert Firing Screenshot

![Kerberoasting Alert Firing](screenshots/02-kerberoasting-alert-firing.png)

*Custom Kerberoasting detection rule firing High severity alerts against the domain controller after a Kerberoast request. Validated live: a GetUserSPNs request from Kali produced a fresh RC4 (0x17) ticket for the service account and fired the rule.*

---

## Telemetry Pipeline

```
Windows Security Logs + Sysmon Events
           |
     Winlogbeat 8.19.18
           |
    Elasticsearch 8.19.18
           |
     Kibana Security
    (Detection Rules + Alerts)
```

**Sysmon config:** SwiftOnSecurity sysmonconfig-export.xml  
**Events collected:** Sysmon Operational, Windows Security, System  
**Elastic index:** winlogbeat-8.19.18

### Live Telemetry Screenshot

![Kibana Live Telemetry](screenshots/04-kibana-hosts-telemetry.png)

*Kibana Security Hosts page showing 2 hosts with live event telemetry flowing from the Domain Controller*

---

## AI Integration Layer

### Python Isolation Forest Alert Scorer

Pulls live alerts from the Elastic API and scores each one using scikit-learn Isolation Forest. Ranks alerts by how unusual they are, which is not the same as how dangerous: in the sample below, a rare low-severity test rule outranks the Kerberoasting alerts.

**File:** `ai-layer/isolation_scorer.py`

```python
from elasticsearch import Elasticsearch
from sklearn.ensemble import IsolationForest

# Connects to Elastic, pulls alerts, extracts features
# (hour of day, severity, risk score), scores with Isolation Forest
# Outputs ranked list and saves top 5 to scored_alerts.json for LLM triage
```

**Output example:**
```
AI ALERT SCORER - Isolation Forest
Found 5 alerts. Scoring with Isolation Forest...

[normal] Score: 1.0 | My First Rule | Severity: low
[normal] Score: 0.0 | Kerberoasting Detection - RC4 Ticket Request | Severity: high
Total alerts scored: 5
Top 5 saved to scored_alerts.json for LLM triage
```

### Ollama Llama 3.2 LLM Triage Assistant

Passes each scored alert to a local Llama 3.2 model running via Ollama. The LLM acts as a senior SOC analyst and returns a structured triage summary: what happened, MITRE mapping, TRUE/FALSE POSITIVE verdict, and recommended action.

**File:** `ai-layer/llm_triage.py`

**Zero cloud dependency. Zero cost. Runs entirely on local hardware.**

### LLM Triage Output Screenshot

![Ollama LLM Triage](screenshots/03-ollama-llm-triage.png)

*Llama 3.2 on the real Kerberoasting alert: the TRUE POSITIVE verdict is right, but the MITRE line (`TA0056`) is wrong — Kerberoasting is `T1558.003`. Across the labeled eval the model got the technique ID right 0/30 times and escalated 26/30 benign events, so its verdict is a draft the analyst confirms against the raw 4769 fields, not a decision. See [the evaluation](#ai-triage-honest-evaluation-analyst-over-the-agent).*

---

## DCSync Attack Evidence

![DCSync Credential Dump](screenshots/05-dcsync-credential-dump.png)

*DCSync via Impacket from Kali. The attacker side is a redacted representation, not a live capture; the detection evidence is from the real lab run.*

---

## Elastic Security Dashboard

![Elastic Security Dashboard](screenshots/02-kerberoasting-alert-firing.png)

---

## Tech Stack

| Category | Tools |
|---|---|
| SIEM | Elastic Stack 8.19.18 (Elasticsearch, Kibana, Winlogbeat) |
| Endpoint Telemetry | Sysmon 15.21 with SwiftOnSecurity config |
| Virtualization | Oracle VirtualBox 7.2 |
| Operating Systems | Ubuntu 22.04, Windows Server 2022, Kali Linux 2026.2 |
| Attack Simulation | Impacket (GetUserSPNs, secretsdump), Atomic Red Team, PowerShell (Invoke-Kerberoast), netexec |
| AI and ML | Python scikit-learn (Isolation Forest), Ollama Llama 3.2 |
| Detection | Custom KQL rules, Elastic prebuilt rules (MITRE ATT&CK mapped) |
| Languages | Python 3.13, KQL, PowerShell, Bash |

---

## Repository Structure

```
analyst-over-the-agent/
|
|-- ai-layer/
|   |-- isolation_scorer.py      # Isolation Forest alert scoring
|   |-- llm_triage.py            # Ollama LLM triage assistant
|   |-- eval_triage.py           # LLM-vs-ground-truth evaluation harness
|   |-- eval/                    # Labeled alerts, results, findings write-up
|   |-- scored_alerts.json       # Sample scored alert output
|
|-- playbooks/
|   |-- kerberoasting-ir-playbook.md   # NIST-lifecycle IR playbook
|
|-- screenshots/
|   |-- 01-lab-architecture.png
|   |-- 02-kerberoasting-alert-firing.png
|   |-- 03-ollama-llm-triage.png
|   |-- 04-kibana-hosts-telemetry.png
|   |-- 05-dcsync-credential-dump.png
|   |-- 06-end-to-end-timeline.png
|   |-- analyst-over-agent/      # Redacted end-to-end evidence set
|
|-- .env.example                 # Elastic connection settings template
|-- requirements.txt
|-- README.md
```

---

## Key Results

- Custom Kerberoasting detection rule fired on live RC4 (0x17) ticket requests from Impacket GetUserSPNs and PowerShell Invoke-Kerberoast
- Elastic ML anomaly detection jobs configured and run during the 30-day trial license
- Python Isolation Forest scorer successfully pulled and scored live Elastic alerts
- Local Llama 3.2 LLM triaged the real Kerberoasting alert as TRUE POSITIVE, but a labeled evaluation exposed its limits (47% verdict accuracy, 26/30 benign over-escalated, 0/30 correct MITRE ID) — the analyst stays over the agent
- Full telemetry pipeline validated: Sysmon to Winlogbeat to Elasticsearch to Kibana to Python AI layer
- DCSync credential dump captured all domain hashes including Administrator and krbtgt

---

## MITRE ATT&CK Coverage

| Tactic | Technique | ID |
|---|---|---|
| Credential Access | OS Credential Dumping: LSASS Memory | T1003.001 |
| Credential Access | OS Credential Dumping: DCSync | T1003.006 |
| Credential Access | Steal or Forge Kerberos Tickets: Kerberoasting | T1558.003 |
| Lateral Movement | Use Alternate Authentication Material: Pass the Hash | T1550.002 |
| Persistence | Scheduled Task/Job: Scheduled Task | T1053.005 |
| Privilege Escalation | Access Token Manipulation | T1134 |

---

## Active Directory Lab Setup

- Domain: `corp.local`
- Domain Controller: `DC01` (Windows Server 2022)
- Lab Users: `user.one`, `user.two`, `svc-app01`
- `svc-app01` is a Domain Admin with an HTTP SPN registered, making it a realistic high-value Kerberoasting target

---

## Security Remediation: Credential Exposure and Rotation

### What Happened

During the initial build of this project I hardcoded the Elastic 
superuser password directly inside `ai-layer/isolation_scorer.py`. 
That file was committed and pushed to the public repository this lab 
started in, [ad-identity-attack-detection-lab](https://github.com/shahoahmed/ad-identity-attack-detection-lab), 
where the credential is visible in the commit history.

Anyone who looks at the early commits of that repo can see it was there. 
This repo started later with a clean history, so it is not in the commits here.
Rather than attempt to hide or rewrite history, I am documenting this 
transparently as a real security incident with a full remediation process.

### What I Did Wrong

- Stored a production credential in plain text inside application code
- Committed and pushed that file to a public repository before recognizing the risk
- Did not have a .gitignore or .env pattern in place from the start

### How I Fixed It

**Step 1: Moved credentials out of code**
Created a `.env` file to store all sensitive values and updated 
`isolation_scorer.py` to read credentials dynamically using 
`python-dotenv` and `os.getenv()` instead of hardcoded strings.

**Step 2: Added .gitignore**
Created a `.gitignore` file listing `.env` to ensure credentials 
can never be accidentally pushed to GitHub again.

**Step 3: Rotated the compromised password**
Removing a credential from code does not undo the exposure. The 
password was visible in commit history and must be treated as 
compromised. SSH'd into the Elastic SIEM VM and rotated the 
elastic superuser password using the built in tool:

```bash
sudo /usr/share/elasticsearch/bin/elasticsearch-reset-password -u elastic
```

Updated the new password in the `.env` file and verified Kibana 
login was successful with the rotated credential.

**Step 4: Documented the full process**
Rather than delete or rebase the commit history to hide the mistake, 
documenting it here transparently. The mistake happened. 
The fix was applied correctly. That is what matters.

### Key Lessons Learned

- Credentials should never exist in application code, even in a lab environment
- A `.env` file and `.gitignore` should be the first thing created in any project that touches sensitive values
- Removing a credential from code does not undo the exposure. Rotation is always required
- Git history is permanent and public. Treat every commit to a public repo as if it will be read by an attacker
- Owning mistakes and remediating them properly is a core security engineering skill

---

## OPSEC Lesson: Redacting Lab Evidence

### What Happened

The first published version of this lab, in the original repo, exposed static IPs, the Domain Controller hostname, the domain name, lab usernames, and DCSync hash output in the README and screenshots. It was an isolated lab on a host-only network, but it still did not meet the standard I hold myself to.

### How I Fixed It

- Replaced IPs, hostnames, the domain, and usernames with generic values
- Redacted or rebuilt the screenshots so no hashes, keys, or real identifiers appear
- Started this repo with a clean history, so the unredacted versions are not in its commits
- Left the original repo's history in place and documented it there

### For Anyone Building Their Own Lab

Before you publish, check every screenshot and code block for:

- IP addresses and subnet ranges, even private ones
- Hostnames, domain names, and usernames
- Hashes, keys, tokens, and passwords
- File paths that reveal your username or system layout

---

## Portfolio Labs

- [ClickFix Detection Portability Lab](https://github.com/shahoahmed/clickfix-detection-portability-lab) - One attack detected in Elastic and translated to Sigma and Google SecOps YARA-L
- [Threat Hunting Report](https://github.com/shahoahmed/threat-hunting-report) - Hypothesis-driven hunts in Microsoft Sentinel
- [AD Identity Attack Detection Lab](https://github.com/shahoahmed/ad-identity-attack-detection-lab) - The original lab this project builds on
- [SOC Detection & Response Lab](https://github.com/shahoahmed/soc-detection-lab) - Detecting and triaging a Sliver C2 and LSASS dump through EDR
- [Container Security Pipeline](https://github.com/shahoahmed/container-security-pipeline) - Container scanning mapped to NIST 800-171 controls
- [Pi-hole Network DNS Lab](https://github.com/shahoahmed/pihole-network-dns-lab) - Self-hosted DNS filtering

**Connect:** [LinkedIn](https://linkedin.com/in/shaho-ahmed) | [GitHub](https://github.com/shahoahmed)

---

## Reproducibility

```bash
pip install -r requirements.txt
cp .env.example .env               # then add your Elastic details
python ai-layer/isolation_scorer.py
python ai-layer/llm_triage.py      # needs Ollama running with llama3.2
python ai-layer/eval_triage.py     # reruns the AI triage test
```

TLS certificates are verified by default. For a self-signed Elastic certificate, set `ELASTIC_CA_CERT` in `.env`.

- **Detection:** Elastic Security custom query rule, KQL above, runs every 1 min, 1 h look-back, High / risk 73.
- **LLM:** Ollama `llama3.2` (3B), model digest `a80c4f17acd5`; triage prompt in `ai-layer/llm_triage.py` (SOC_PROMPT), eval prompt variants in `ai-layer/eval_triage.py`.
- **Attack:** Impacket `GetUserSPNs -request` from Kali (RC4 ticket request); DCSync via Impacket `secretsdump`; LSASS dump via `comsvcs.dll` MiniDump; Pass-the-Hash via NTLM network logon.
- **Operational note:** detection rules query by time window, so host/guest clock drift silently suppresses alerts. Keep DC and SIEM time in sync (and monitor for drift).

> Incident-response playbook for this technique: `playbooks/kerberoasting-ir-playbook.md`.
