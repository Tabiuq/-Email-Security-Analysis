# Email analysis: 04_spoofed_payroll_redirect.eml

**Verdict: MALICIOUS** (risk score 100/100)

| Field | Value |
|---|---|
| Subject | Your November payslip is ready - review salary adjustment |
| Date | Wed, 25 Nov 2026 07:52:01 +0000 |
| From | Northbridge Payroll &lt;payroll@northbridge.example&gt; |
| Return-Path | bounce-77213@mailer-x.test |
| Reply-To | - |
| Source IP | 203.0.113.88 |
| SPF / DKIM / DMARC | fail / none / fail (p=none) |

## Findings

| Severity | ID | Finding | Evidence |
|---|---|---|---|
| CRITICAL | AUTH-DMARC | DMARC fail - From domain not authenticated | header.from=northbridge.example, policy p=none (p=none let it through) |
| HIGH | HDR-HELO | External server claims to be an internal host (HELO) | HELO northbridge.example from 203.0.113.88 |
| HIGH | AUTH-SPF | SPF fail | sending IP 203.0.113.88 is not authorised for mailer-x.test |
| HIGH | URL-REDIRECT | Open redirect: link bounces to another URL | track[.]mailer-x[.]test -> hxxps[://]payroll-northbridge[.]example[.]secure-hr[.]test/login |
| HIGH | URL-BRANDSUB | Trusted name used in the subdomain of an unrelated domain | payroll-northbridge[.]example[.]secure-hr[.]test: 'northbridge' appears left of the real domain secure-hr[.]test |
| MEDIUM | ALIGN-RETURNPATH | Return-Path does not align with From | From northbridge.example vs Return-Path mailer-x.test |
| MEDIUM | CONTENT-FINANCIAL | Financial language | direct deposit, payment, payslip, salary |
| MEDIUM | CONTENT-CREDENTIAL | Credential language | confirm your, login |
| LOW | HDR-DELAY | Long delay between relay hops | hop 2 arrived 195 min after the previous hop (bulk or queued sending) |
| LOW | AUTH-DKIM | DKIM none | message is not signed by a valid key |
| LOW | CONTENT-URGENCY | Urgency language | avoid, before friday |

## Relay path (first hop first)

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | localhost | 127.0.0.1 | bulk-sender-02.mailer-x.test |  |
| 2 | unknown | 203.0.113.88 | mx1.northbridge.example | 11714 s |
| 3 | mx1.northbridge.example | 10.20.0.5 | mbx01.northbridge.example | 2 s |

## URLs (defanged)

| Shown as | Real destination | Flags |
|---|---|---|
| View payslip | hxxps[://]track[.]mailer-x[.]test/r?u=hxxps%3A%2F%2Fpayroll-northbridge[.]example[.]secure-hr[.]test%2Flogin | URL-REDIRECT |
| - | hxxps[://]payroll-northbridge[.]example[.]secure-hr[.]test/login | URL-BRANDSUB |

## IOCs (defanged)

- **ips**: `203[.]0[.]113[.]88`
- **domains**: `payroll-northbridge[.]example[.]secure-hr[.]test`, `track[.]mailer-x[.]test`
- **emails**: `bounce-77213@mailer-x[.]test`, `payroll@northbridge[.]example`
- **urls**: `hxxps[://]payroll-northbridge[.]example[.]secure-hr[.]test/login`, `hxxps[://]track[.]mailer-x[.]test/r?u=hxxps%3A%2F%2Fpayroll-northbridge[.]example[.]secure-hr[.]test%2Flogin`

## Recommended actions

- **Response** (triage): Purge the message from all mailboxes, block the IOCs, and check whether anyone clicked, replied or entered credentials (reset and revoke sessions if so).
- **Process** (headers): Feed sender IPs and domains into the SIEM blocklist; hunt for other recipients of the same campaign.
- **Policy** (spoofing): Enable anti-spoofing and lookalike-domain detection; register common typos of your domain; flag Reply-To mismatches.
- **Policy** (authentication): Move DMARC to p=quarantine then p=reject; quarantine SPF hard-fail and DMARC-fail mail at the gateway.
- **Policy** (url): Enable URL rewriting / time-of-click scanning; block newly registered and lookalike domains; strip userinfo URLs.
- **Awareness** (social engineering): Train users on urgency, secrecy and payment-change red flags; promote the Report Phish button; run simulations.
