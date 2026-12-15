# AI Triage: Where It Helped, Where It Failed, How It Was Verified

A local Llama 3.2 (3B) model was tested as a SOC triage assistant against a set of
12 alerts hand-labeled from this lab's own Windows logs: 6 real attacks (Kerberoasting,
DCSync, LSASS dump, Pass-the-Hash) and 6 benign look-alikes (AES service tickets, a
domain controller's own replication). Each alert was run 5 times, in two conditions:
**as-is** (the current `llm_triage.py` prompt: rule name, severity, scores, timestamp)
and **enriched** (the same, plus the raw event fields). Harness: `ai-layer/eval_triage.py`;
raw output: `ai-layer/eval/results_20261214_024548.json`.

## The numbers (measured, not assumed)

| Metric | As-is | +Raw fields |
|---|---|---|
| Verdict accuracy vs. analyst labels | **28/60 (47%)** | **25/60 (42%)** |
| Attacks correctly caught | 24/30 | 21/30 |
| Benign events escalated to TRUE POSITIVE | **26/30** | **26/30** |
| Attacks with the correct MITRE technique ID | **0/30** | **0/30** |

## Where AI helped

- **It flagged most attacks, but not selectively.** It caught 24 of 30 malicious verdicts while
  also flagging 26 of 30 benign ones. Always answering TRUE POSITIVE would score 50%, so this is
  not evidence of detection skill.
- **Readable summaries.** The structured SUMMARY/VERDICT/ACTION format is a usable starting
  draft for an analyst note, once corrected.
- **Local and private.** Runs on CPU with no data leaving the host — fine for a lab, and the
  reason it's worth measuring rather than dismissing.

## Where AI failed

- **It is a yes-man.** It escalated 26 of 30 benign events to TRUE POSITIVE. A triage tool
  that calls almost everything an attack adds little to an analyst's day.
- **It reads the rule name, not the evidence.** Handed a benign AES (`0x12`) ticket to the
  DC's own machine account — which cannot be Kerberoasted — it still returned
  *"attempting to exploit a Kerberoasting vulnerability."* See
  `screenshots/analyst-over-agent/08-ai-miss-benign-called-attack.png`.
- **MITRE mapping is unreliable: 0/30 correct.** Kerberoasting is **T1558.003**; the model
  variously called it T1003, T1012, T1070, and invented non-existent IDs (`TA0056`,
  `ATGT-0011`). Do not trust its technique IDs.
- **More context did not help.** Adding the raw fields slightly lowered accuracy (47% to 42%),
  which is the tell that the model is pattern-matching the prompt's wording rather than
  reasoning over the Windows event.

## How it was verified against the raw 4769 fields

The model's prose was never the source of truth. Ground truth comes from the raw event:
`TicketEncryptionType` (`0x17` RC4 = roastable vs `0x12` AES), `ServiceName` (user SPN vs a
machine account ending `$` or `krbtgt`), the requester in `TargetUserName`, and `IpAddress`
(attacker host vs `::1`). `eval_triage.py` parses each verdict, compares it to the hand label,
and string-matches the MITRE ID to the expected technique. Every attack label was tied back to
a specific event ID in Elastic and, where relevant, the Sysmon process that produced it
(e.g. `Invoke-Kerberoast`, `rundll32 ... comsvcs.dll MiniDump`).

**Takeaway:** the LLM is a triage *accelerator*, not a decision-maker. It
surfaces and drafts; the analyst confirms the verdict and severity against the raw fields
before anything is closed or escalated. Hence "analyst over the agent."

---

# Live End-to-End Validation (Attack → Detection → Containment → Proof)

Beyond the offline eval, the full loop was run live against the lab on 2026-12-14
(all times UTC, single run; names/IPs genericized in the screenshots):

| Time | Phase | What happened | Evidence |
|---|---|---|---|
| 08:41:19 | **Attack** | `GetUserSPNs` from Kali requested an RC4 (`0x17`) service ticket for the SPN account (a Domain Admin). Impacket returned a `$krb5tgs$23$` (RC4) hash. | event 4769; `01-attack-kerberoast-kali.png` shows a later re-run |
| 08:42 | **Detect** | Custom rule fired a **High** Kerberoasting alert (risk 73); the NTLM bind also raised two **Pass-the-Hash** alerts. | `01b-live-alert-detail.png`, `01c-alerts-today.png` |
| 09:00:35 | **Contain** | On the DC over WinRM: reset the service account password (event **4724**) and set `msDS-SupportedEncryptionTypes = 24` (AES128+AES256, **RC4 disabled**; event **4738**). | `09-containment-and-proof.png` |
| 09:01:29 | **Verify** | The **identical** attack now returned only an AES (`0x12`, `$krb5tgs$18$`) ticket — **no RC4 issued, no new Kerberoasting alert**. Detection remains armed for any other RC4-capable account. | event 4769, `09-containment-and-proof.png` |

**Containment rationale.** Resetting the password invalidates any hash the attacker may
have captured; setting the account AES-only removes the RC4 ticket option that makes
offline cracking fast. The detection rule is deliberately left unchanged — the goal is to
close this account's exposure, not to silence the signal.

**Data-quality note found during the run.** Winlogbeat on the DC shipped a subset of events
with timestamps ~1 hour ahead of real time, and the Elastic VM's own clock had drifted ~2
months behind. Detection rules query by time window, so clock drift silently suppresses
alerts. Fixing host/guest time sync (and monitoring for it) is a prerequisite for reliable
detection — worth calling out as its own lesson.
