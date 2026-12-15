# Security lessons from this lab

Two mistakes I made while building and publishing this project, and what I changed.

## Security Remediation: Credential Exposure and Rotation

### What Happened

During the initial build of this project I hardcoded the Elastic 
superuser password directly inside `ai-layer/isolation_scorer.py`. 
That file was committed and pushed to the original public repository 
for this lab, [ad-identity-attack-detection-lab](https://github.com/shahoahmed/ad-identity-attack-detection-lab), where the credential was exposed in the commit history.

This repo started later with a clean history, so it is not in the commits here.
This was my mistake. After I changed the password, I left the original commits public on purpose 
so people could see both the error and the fix. I am documenting it here as a real security incident.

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
Left the original commits public after rotating the password, instead of 
quietly erasing them, and documented the incident here. The mistake happened. 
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
- Left the original repo public, with a list of what is fixed and what is still open

### For Anyone Building Their Own Lab

Before you publish, check every screenshot and code block for:

- IP addresses and subnet ranges, even private ones
- Hostnames, domain names, and usernames
- Hashes, keys, tokens, and passwords
- File paths that reveal your username or system layout

[Back to the README](../README.md)
