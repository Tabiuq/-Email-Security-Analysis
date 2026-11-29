# Email analysis: 01_legit_it_newsletter.eml

**Verdict: CLEAN** (risk score 10/100)

| Field | Value |
|---|---|
| Subject | IT Newsletter - November: MFA app update and holiday support hours |
| Date | Fri, 20 Nov 2026 14:02:05 +0000 |
| From | Northbridge IT &lt;it-news@northbridge.example&gt; |
| Return-Path | bounces@northbridge.example |
| Reply-To | - |
| Source IP | 192.0.2.25 |
| SPF / DKIM / DMARC | pass / pass / pass (p=reject) |

## Findings

| Severity | ID | Finding | Evidence |
|---|---|---|---|
| MEDIUM | CONTENT-CREDENTIAL | Credential language | password |
| INFO | AUTH-PASS | SPF, DKIM and DMARC all pass | northbridge.example really sent this - authentication proves the domain, not the intent |

## Relay path (first hop first)

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | mail-out.northbridge.example | 192.0.2.25 | mx1.northbridge.example |  |
| 2 | mx1.northbridge.example | 10.20.0.5 | mbx01.northbridge.example | 2 s |

## URLs (defanged)

| Shown as | Real destination | Flags |
|---|---|---|
| https://intranet.northbridge.example/it/holiday-hours | hxxps[://]intranet[.]northbridge[.]example/it/holiday-hours | none |

## IOCs (defanged)

- **ips**: `192[.]0[.]2[.]25`
- **emails**: `bounces@northbridge[.]example`, `it-news@northbridge[.]example`
- **urls**: `hxxps[://]intranet[.]northbridge[.]example/it/holiday-hours`

## Recommended actions

- **Response** (triage): Purge the message from all mailboxes, block the IOCs, and check whether anyone clicked, replied or entered credentials (reset and revoke sessions if so).
- **Policy** (authentication): Move DMARC to p=quarantine then p=reject; quarantine SPF hard-fail and DMARC-fail mail at the gateway.
- **Awareness** (social engineering): Train users on urgency, secrecy and payment-change red flags; promote the Report Phish button; run simulations.
