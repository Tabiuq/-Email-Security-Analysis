# Email analysis: 07_vendor_compromise_bank_change.eml

**Verdict: MALICIOUS** (risk score 100/100)

| Field | Value |
|---|---|
| Subject | RE: PO-4471 - updated remittance details |
| Date | Sat, 28 Nov 2026 02:47:09 +0000 |
| From | Sarah Whitfield &lt;s.whitfield@atlas-packaging.example&gt; |
| Return-Path | s.whitfield@atlas-packaging.example |
| Reply-To | s.whitfield@atlas-packaqing.example |
| Source IP | 192.0.2.80 |
| SPF / DKIM / DMARC | pass / pass / pass (p=reject) |

## Findings

| Severity | ID | Finding | Evidence |
|---|---|---|---|
| CRITICAL | URL-USERINFO | URL uses the @ trick to hide its real host | hxxps[://]docs[.]atlas-packaging[.]example@203[.]0[.]113[.]90/secure/bank-letter -> real host is 203[.]0[.]113[.]90, 'docs[.]atlas-packaging[.]example' is just a username |
| HIGH | ALIGN-REPLYTO | Reply-To diverts replies to a different domain (lookalike) | From atlas-packaging.example -> Reply-To s.whitfield@atlas-packaqing.example imitating atlas-packaging.example |
| HIGH | BEC-THREAD | Reply in an existing thread with replies diverted to a lookalike | In-Reply-To present; Reply-To s.whitfield@atlas-packaqing.example |
| HIGH | URL-IPHOST | URL points to a raw IP address | hxxps[://]docs[.]atlas-packaging[.]example@203[.]0[.]113[.]90/secure/bank-letter |
| HIGH | URL-MISMATCH | Link text shows one address but goes to another | shows docs[.]atlas-packaging[.]example, actually goes to 203[.]0[.]113[.]90 |
| HIGH | BEC-BANKCHANGE | Request to change payment / bank details | bank details, payment, remittance |
| MEDIUM | CONTENT-SECRECY | Secrecy language | travelling |
| MEDIUM | CONTENT-FINANCIAL | Financial language | bank details, payment, remittance |
| LOW | CONTENT-URGENCY | Urgency language | immediately |
| INFO | AUTH-PASS | SPF, DKIM and DMARC all pass | atlas-packaging.example really sent this - authentication proves the domain, not the intent |

## Relay path (first hop first)

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | mail.atlas-packaging.example | 192.0.2.80 | mx1.northbridge.example |  |
| 2 | mx1.northbridge.example | 10.20.0.5 | mbx01.northbridge.example | 2 s |

## URLs (defanged)

| Shown as | Real destination | Flags |
|---|---|---|
| https://docs.atlas-packaging.example/secure/bank-letter | hxxps[://]docs[.]atlas-packaging[.]example@203[.]0[.]113[.]90/secure/bank-letter | URL-USERINFO, URL-IPHOST, URL-MISMATCH |

## IOCs (defanged)

- **ips**: `192[.]0[.]2[.]80`, `203[.]0[.]113[.]90`
- **domains**: `atlas-packaging[.]example`
- **emails**: `s[.]whitfield@atlas-packaging[.]example`, `s[.]whitfield@atlas-packaqing[.]example`
- **urls**: `hxxps[://]docs[.]atlas-packaging[.]example@203[.]0[.]113[.]90/secure/bank-letter`

## Recommended actions

- **Response** (triage): Purge the message from all mailboxes, block the IOCs, and check whether anyone clicked, replied or entered credentials (reset and revoke sessions if so).
- **Policy** (authentication): Move DMARC to p=quarantine then p=reject; quarantine SPF hard-fail and DMARC-fail mail at the gateway.
- **Policy** (spoofing): Enable anti-spoofing and lookalike-domain detection; register common typos of your domain; flag Reply-To mismatches.
- **Policy** (impersonation): Turn on executive and vendor impersonation protection; require out-of-band verification for payment or bank changes.
- **Policy** (url): Enable URL rewriting / time-of-click scanning; block newly registered and lookalike domains; strip userinfo URLs.
- **Awareness** (social engineering): Train users on urgency, secrecy and payment-change red flags; promote the Report Phish button; run simulations.
