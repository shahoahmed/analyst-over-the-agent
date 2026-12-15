# IR Playbook: Kerberoasting (T1558.003)

**Scope:** Active Directory service accounts with SPNs. **Lifecycle:** NIST SP 800-61 phases.
Names and addresses are generic. SLAs are proposed targets and have not been tested in a production SOC.

**Why it matters:** any domain user can request a service ticket for any SPN, then crack it offline. The request looks legitimate and the cracking produces no logs, so the ticket request is the main chance to detect it.

## 1. Preparation

- Audit *Kerberos Service Ticket Operations* (4769) on every DC. Collect Sysmon or 4688 with command lines.
- Keep a list of SPN accounts with owner, privilege level, password age, and dependent services.
- Know in advance who can approve an emergency service account reset.

## 2. Detection and analysis

**Rule (KQL), High, risk 73:**

```kql
winlog.event_id: "4769" and winlog.event_data.TicketEncryptionType: "0x17"
```

`0x17` is RC4-HMAC, which is much faster to crack than AES (`0x11`, `0x12`). In an AES-capable domain, an RC4 service ticket is unusual and worth a look.

**Triage steps**

| # | Event | Check | Points to an attack |
|---|---|---|---|
| 1 | 4769 | `TicketEncryptionType`, `Status` | `0x17` with `0x0` (ticket was issued) |
| 2 | 4769 | `ServiceName` (the target) | A user-run service account. Names ending in `$` and `krbtgt` are usually routine |
| 3 | 4769 | `TargetUserName` (the **requester**, despite the name) | No business reason to use that service |
| 4 | 4769 | `IpAddress` | Unknown or non-domain host. `::1` means it ran **on the DC itself** |
| 5 | 4769 | Count of distinct `ServiceName` per requester, 10 min | Several SPNs in a burst |
| 6 | 4768, 4624 | Same account and source, just before the 4769 | RC4 TGT (`0x17`), or NTLM type 3 logon from the same host |
| 7 | Sysmon 1 / 4688 | Source host, 5 min either side | `Invoke-Kerberoast`, `Rubeus`, `setspn -Q */*`, `KerberosRequestorSecurityToken` |
| 8 | 4624, 4672 | **Target service account** after the request | New source host or privileged logon: password may be cracked |
| 9 | 4662 | Replication GUIDs `1131f6aa` / `1131f6ad` by a non-DC account | DCSync: treat as domain compromise |

**Verdict:** *True positive* if 1 and 2 hold and any of 3 to 7 is suspicious. *Benign* only if the owner confirms a known RC4-dependent application. Otherwise *undetermined*: escalate, do not close.

An AI verdict is advisory. The analyst confirms steps 1 to 4 in the raw event before closing or escalating.

## 3. Escalation and SLA

| Severity | Criteria | Acknowledge | Escalate | Contain |
|---|---|---|---|---|
| **Critical** | Target is Domain Admin or equivalent, **or** step 8 or 9 is positive, **or** source is a DC | 10 min | Immediately: IR lead and AD owner | 1 h |
| **High** | Confirmed RC4 request for a non-privileged service account | 15 min | 30 min: Tier 2 | 4 h |
| **Medium** | Single request, plausible business source, owner not yet reached | 30 min | 4 h if unconfirmed | As needed |

## 4. Containment

1. **Preserve evidence first:** export the 4769, 4768, 4624 and Sysmon events; capture memory on the source host if possible.
2. **Reset the service account password** to 25+ random characters, coordinated with the owner. This makes a cracked password useless. Service tickets already issued stay valid until they expire (10 h by default).
3. **Isolate the source host** through EDR or VLAN. If the source is a DC, do not simply cut it off: escalate, restrict admin access, and confirm another healthy DC is available.
4. **Contain the requesting account:** disable or reset it, and end its sessions. It was the attacker's foothold.
5. If the service account is privileged, remove it from privileged groups now.

## 5. Eradication

- Remove tools, ticket output files, and persistence (scheduled tasks, services, new accounts) from the source host. Reimage if integrity is in doubt.
- Find and close the initial access path for the requesting account.
- Move the service to a **gMSA** where supported. Otherwise set the account to AES only (`msDS-SupportedEncryptionTypes`) and reset its password so AES keys exist.
- Remove unused SPNs and unnecessary privilege.
- If DCSync is confirmed: reset `krbtgt` **twice**, allowing replication and ticket lifetime between resets, and rotate all privileged credentials.

## 6. Recovery

- Restart dependent services and confirm they authenticate with AES (4769 shows `0x12`).
- Return the host to the network after a clean scan or reimage.
- Watch the service account, requesting account, and source host for 14 days. Any new `0x17` reopens the case.

## 7. Post-incident and tuning

Hold a review within 5 business days. Record time to detect, time to contain, and any missed signals.

**Tuning note**

- **Reduce noise:** exclude `ServiceName` values ending in `$` and `krbtgt`, and require `Status: "0x0"`. Allowlist known RC4 applications by *service account and source together*, with an expiry date. Never allowlist by requester alone.
- **Known blind spot:** this rule misses AES Kerberoasting. In lab testing, a scripted SPN request during the attack run returned an AES (`0x12`) ticket for a machine account and did not match the rule. A service account with AES enabled could be roasted the same way. Add a threshold rule: one requester, 5 or more distinct non-machine `ServiceName` values in 10 minutes, any encryption type.
- **Coverage limit:** look-back is about one hour, so late-arriving logs can be missed. Hunt back 30 days after any rule change.
- **High-fidelity addition:** create a honey SPN account that nothing uses. Any 4769 for it is an alert.
