# Analyst over the Agent: Testing AI Triage on a Real Kerberoasting Attack

I ran a Kerberoasting attack in my own Active Directory lab, detected it in Elastic, contained it, and then tested whether a local LLM could triage the alerts. It could not do it reliably, so the analyst keeps the final call.

**Built by:** Shaho Ahmed | [GitHub](https://github.com/shahoahmed) | [LinkedIn](https://linkedin.com/in/shaho-ahmed)

**Jump to:** [AI results](#can-the-ai-triage-alerts) | [Attack to containment](#attack-to-containment) | [Detection rule](#detection-rule) | [Run it](#run-it) | [IR playbook](playbooks/kerberoasting-ir-playbook.md) | [Security lessons](docs/security-lessons.md)

## Can the AI triage alerts?

I labeled 12 alerts from my lab's own Windows logs (6 attacks, 6 benign look-alikes) and ran each one through Llama 3.2 five times. One condition gave the model only the alert metadata. The other added the raw event fields.

| Metric | Metadata only | + Raw event fields |
|---|---|---|
| Verdict accuracy | 28/60 (47%) | 25/60 (42%) |
| Attacks caught | 24/30 | 21/30 |
| Benign events called attacks | 26/30 | 26/30 |
| Correct MITRE technique ID on attacks | 0/30 | 0/30 |

- **It calls almost everything an attack.** Always answering TRUE POSITIVE would score 50%, which beats both conditions.
- **It follows the rule name, not the evidence.** It called a benign AES (`0x12`) ticket Kerberoasting with the `0x12` field in front of it.
- **It gets MITRE IDs wrong.** Kerberoasting is T1558.003. The model gave answers like T1003 and `TA0056`.
- **Where it helps:** quick draft summaries, with no data leaving the machine.

**Limits of this test:** it is a small set and one small model. With metadata only, the 8 Kerberos alerts look identical except for the timestamp, so that condition cannot be solved reliably. The 5 benign ones are AES tickets that the live RC4 rule would not have fired on.

![Eval results for each alert](screenshots/analyst-over-agent/07-eval-results-table.png)

Full write-up: [AI triage findings](ai-layer/eval/README-ai-triage-findings.md)

## Attack to containment

One live run, times in UTC. Names and IPs are generic.

| Time | Phase | What happened |
|---|---|---|
| 08:41 | Attack | Impacket `GetUserSPNs` from Kali requested an RC4 (`0x17`) ticket for a service account that is a Domain Admin. |
| 08:42 | Detect | My rule fired a High alert (risk 73). The NTLM logon also raised Pass-the-Hash alerts. |
| 09:00 | Contain | I reset the service account password (event 4724) and set the account to AES only (event 4738). |
| 09:01 | Verify | The same attack returned only an AES (`0x12`) ticket, and the RC4 rule did not fire. |

AES tickets can still be attacked offline, so the new 25-character random password is the main protection.

![Containment and verification](screenshots/analyst-over-agent/09-containment-and-proof.png)

The [Kali terminal capture](screenshots/analyst-over-agent/01-attack-kerberoast-kali.png) is from a re-run later that night, not the 08:41 attack.

## Detection rule

```kql
winlog.event_id: "4769" and winlog.event_data.TicketEncryptionType: "0x17"
```

High severity, risk 73, runs every minute with a 1 hour look-back. It matches Kerberos service tickets issued with RC4, which are much faster to crack than AES.

![Kerberoasting alerts in Elastic](screenshots/02-kerberoasting-alert-firing.png)

**Known blind spot:** it misses Kerberoasting that uses AES tickets. The [playbook](playbooks/kerberoasting-ir-playbook.md) covers tuning and a second rule to close that gap.

## Lab

![Lab architecture](screenshots/01-lab-architecture.png)

Three VirtualBox VMs on a host-only network: Kali, a Windows Server 2022 domain controller, and Elastic 8.19 on Ubuntu 22.04. Sysmon (SwiftOnSecurity config) and Windows Security logs ship through Winlogbeat.

| Technique simulated | MITRE ID | Tool |
|---|---|---|
| Kerberoasting | T1558.003 | Impacket GetUserSPNs, Invoke-Kerberoast |
| DCSync | T1003.006 | Impacket secretsdump ([detection](screenshots/05-dcsync-credential-dump.png)) |
| LSASS credential dump | T1003.001 | comsvcs.dll via Atomic Red Team |
| Pass-the-Hash | T1550.002 | Impacket, netexec |
| Scheduled task persistence | T1053.005 | Atomic Red Team |
| Token impersonation | T1134 | Atomic Red Team |

## How the AI layer works

1. [`isolation_scorer.py`](ai-layer/isolation_scorer.py) pulls the last 24 hours of alerts from Elastic and ranks them with an Isolation Forest. It measures how unusual an alert is, not how dangerous. In my sample, a low-severity test rule outranked the Kerberoasting alerts.
2. [`llm_triage.py`](ai-layer/llm_triage.py) sends the top alerts to Llama 3.2 in Ollama and gets back a summary, MITRE ID, verdict and next step.
3. [`eval_triage.py`](ai-layer/eval_triage.py) scores the model against my labels. The labeled alerts and raw results are in [`ai-layer/eval/`](ai-layer/eval).

## Run it

```bash
pip install -r requirements.txt
cp .env.example .env               # then add your Elastic details
python ai-layer/isolation_scorer.py
python ai-layer/llm_triage.py      # needs Ollama running with llama3.2
python ai-layer/eval_triage.py     # reruns the AI triage test
```

TLS certificates are verified by default. For a self-signed Elastic certificate, set `ELASTIC_CA_CERT` in `.env`. The eval used model digest `a80c4f17acd5`.

Keep the domain controller and SIEM clocks in sync. Detection rules search by time window, and clock drift in my lab was enough to hide alerts.

## Mistakes I made

I committed my Elastic password to the [first version of this lab](https://github.com/shahoahmed/ad-identity-attack-detection-lab), and published screenshots with lab details in them. I changed the password and left the commits public so the mistake is visible. I wrote up [what happened and what I changed](docs/security-lessons.md).

## Other labs

[AD Identity Attack Detection](https://github.com/shahoahmed/ad-identity-attack-detection-lab) | [SOC Detection & Response](https://github.com/shahoahmed/soc-detection-lab) | [ClickFix Detection](https://github.com/shahoahmed/clickfix-detection-portability-lab) | [Threat Hunting in Sentinel](https://github.com/shahoahmed/threat-hunting-report) | [Container Security Pipeline](https://github.com/shahoahmed/container-security-pipeline) | [Pi-hole DNS](https://github.com/shahoahmed/pihole-network-dns-lab)
