# Email analysis: 02_bec_ceo_gift_cards.eml

**Verdict: MALICIOUS** (risk score 80/100)

| Field | Value |
|---|---|
| Subject | Quick favor - confidential |
| Date | Mon, 23 Nov 2026 08:14:44 +0000 |
| From | Daniel Reeves - CEO &lt;dreeves.ceo.office@freemail.example&gt; |
| Return-Path | dreeves.ceo.office@freemail.example |
| Reply-To | d.reeves.exec@mailbox-secure.test |
| Source IP | 198.51.100.17 |
| SPF / DKIM / DMARC | pass / pass / pass (p=none) |

## Findings

| Severity | ID | Finding | Evidence |
|---|---|---|---|
| HIGH | SPOOF-EXEC | Executive title in display name from an external free webmail address | "Daniel Reeves - CEO" <dreeves.ceo.office@freemail.example> |
| HIGH | BEC-PATTERN | Business email compromise pattern | urgent/secret financial request with no links or attachments (nothing for a filter to scan) |
| MEDIUM | ALIGN-REPLYTO | Reply-To diverts replies to a different domain | From freemail.example -> Reply-To d.reeves.exec@mailbox-secure.test |
| MEDIUM | CONTENT-SECRECY | Secrecy language | board meeting, can't take calls, confidential, don't mention |
| MEDIUM | CONTENT-FINANCIAL | Financial language | gift card |
| LOW | SENDER-FREEMAIL | Sent from a free webmail provider | freemail.example |
| LOW | CONTENT-URGENCY | Urgency language | as soon as possible, today, urgent |
| INFO | AUTH-PASS | SPF, DKIM and DMARC all pass | freemail.example really sent this - authentication proves the domain, not the intent |

## Relay path (first hop first)

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | out-17.smtp.freemail.example | 198.51.100.17 | mx1.northbridge.example |  |
| 2 | mx1.northbridge.example | 10.20.0.5 | mbx01.northbridge.example | 2 s |

## IOCs (defanged)

- **ips**: `198[.]51[.]100[.]17`
- **domains**: `freemail[.]example`
- **emails**: `d[.]reeves[.]exec@mailbox-secure[.]test`, `dreeves[.]ceo[.]office@freemail[.]example`

## Recommended actions

- **Response** (triage): Purge the message from all mailboxes, block the IOCs, and check whether anyone clicked, replied or entered credentials (reset and revoke sessions if so).
- **Policy** (authentication): Move DMARC to p=quarantine then p=reject; quarantine SPF hard-fail and DMARC-fail mail at the gateway.
- **Policy** (spoofing): Enable anti-spoofing and lookalike-domain detection; register common typos of your domain; flag Reply-To mismatches.
- **Policy** (impersonation): Turn on executive and vendor impersonation protection; require out-of-band verification for payment or bank changes.
- **Awareness** (sender): Tag external mail with a banner; teach staff that executives don't use personal webmail for business requests.
- **Awareness** (social engineering): Train users on urgency, secrecy and payment-change red flags; promote the Report Phish button; run simulations.
