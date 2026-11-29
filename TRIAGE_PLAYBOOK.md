# Phishing triage playbook (SOC)

Target: initial verdict within 15 minutes of a report.

## 1. Collect
- Get the **original message as an attachment** (.eml/.msg), not a forward: forwarding destroys the headers.
- Ticket: reporter, time reported, recipients, subject.

## 2. Analyse (never click, never open attachments on your workstation)
1. **Headers**: read Received bottom-up; identify first external hop and IP; note HELO, delays.
2. **Authentication**: SPF / DKIM / DMARC results, DMARC policy, alignment of From / Return-Path / DKIM `d=`.
3. **Sender**: display name vs address; lookalike domain; free webmail with authority claims; Reply-To.
4. **URLs**: extract and defang; compare link text with href; unwrap redirects; find the registrable domain; check reputation and domain age; detonate in a sandbox (urlscan.io private scan, an isolated VM).
5. **Attachments**: name, real type (magic bytes: `file`), SHA-256 → reputation lookup; sandbox detonation; for HTML, read the form action and decode scripts.
6. **Content**: what does the attacker want? Credentials, money, code execution, or recon (a "test" email)?

Quick start: `python3 analyzer/email_analyzer.py reported.eml`

## 3. Decide

| Verdict | Criteria | Action |
|---|---|---|
| Malicious | Clear spoofing/impersonation **and** a harmful payload or request | Contain (step 4) |
| Suspicious | Indicators but no confirmed payload | Contain conservatively; escalate for deeper analysis |
| Spam / marketing | Unwanted but not harmful | Block sender, close |
| Clean | Legitimate | Close and **thank the reporter** |

## 4. Contain and eradicate
- **Purge** all copies from every mailbox (search by sender, subject, URL or hash).
- **Block** sender address, domain, sending IP, URLs/domains (proxy, DNS), hashes (EDR).
- **Scope**: who received it, who clicked (proxy/DNS logs), who replied (sent items), who opened the attachment (EDR process tree).
- **If credentials were entered**: reset password, **revoke sessions and tokens**, check MFA methods for attacker-added devices, review inbox rules and forwarding, check sign-in logs.
- **If an attachment ran**: isolate the host, then follow the malware incident playbook.
- **If money moved**: contact the bank immediately for recall, involve Finance and Legal, report to IC3.

## 5. Recover and learn
- Tell the reporter the outcome.
- Add IOCs to threat intel; tune gateway rules so it's caught automatically next time.
- If it was novel, turn it into a simulation template and an awareness bulletin.
