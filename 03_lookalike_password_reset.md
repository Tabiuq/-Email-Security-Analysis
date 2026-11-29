# Email analysis: 03_lookalike_password_reset.eml

**Verdict: MALICIOUS** (risk score 100/100)

| Field | Value |
|---|---|
| Subject | [ACTION REQUIRED] Your password expires in 2 hours |
| Date | Tue, 24 Nov 2026 16:41:21 +0000 |
| From | IT Service Desk &lt;helpdesk@northbridqe.example&gt; |
| Return-Path | helpdesk@northbridqe.example |
| Reply-To | - |
| Source IP | 203.0.113.71 |
| SPF / DKIM / DMARC | pass / none / none |

## Findings

| Severity | ID | Finding | Evidence |
|---|---|---|---|
| CRITICAL | SPOOF-LOOKALIKE | Sender domain is a lookalike of a trusted domain | northbridqe.example imitates northbridge.example (edit distance 1) |
| HIGH | URL-BRANDSUB | Trusted name used in the subdomain of an unrelated domain | northbridge-portal[.]example[.]login-verify[.]test: 'northbridge' appears left of the real domain login-verify[.]test |
| HIGH | URL-MISMATCH | Link text shows one address but goes to another | shows portal[.]northbridge[.]example, actually goes to northbridge-portal[.]example[.]login-verify[.]test |
| MEDIUM | SPOOF-ROLE | Internal role name used by an external sender | "IT Service Desk" <helpdesk@northbridqe.example> |
| MEDIUM | URL-PREFILL | Recipient's email address embedded in the link (tracking / pre-filled login) | hxxps[://]northbridge-portal[.]example[.]login-verify[.]test/auth/?u=l[.]chen%40northbridge[.]example&t=8f3a1c |
| MEDIUM | CONTENT-CREDENTIAL | Credential language | password, verify your account |
| LOW | AUTH-DKIM | DKIM none | message is not signed by a valid key |
| LOW | AUTH-NODMARC | No DMARC result for sender domain | northbridqe.example publishes no DMARC policy |
| LOW | CONTENT-URGENCY | Urgency language | avoid, expires in, immediately, suspension |

## Relay path (first hop first)

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | vps-4471.cheaphost.test | 203.0.113.71 | mx1.northbridge.example |  |
| 2 | mx1.northbridge.example | 10.20.0.5 | mbx01.northbridge.example | 2 s |

## URLs (defanged)

| Shown as | Real destination | Flags |
|---|---|---|
| https://portal.northbridge.example/password/reset | hxxps[://]northbridge-portal[.]example[.]login-verify[.]test/auth/?u=l[.]chen%40northbridge[.]example&t=8f3a1c | URL-BRANDSUB, URL-PREFILL, URL-MISMATCH |
| - | hxxps[://]portal[.]northbridge[.]example/password/reset | none |

## IOCs (defanged)

- **ips**: `203[.]0[.]113[.]71`
- **domains**: `northbridge-portal[.]example[.]login-verify[.]test`, `northbridqe[.]example`
- **emails**: `helpdesk@northbridqe[.]example`
- **urls**: `hxxps[://]northbridge-portal[.]example[.]login-verify[.]test/auth/?u=l[.]chen%40northbridge[.]example&t=8f3a1c`, `hxxps[://]portal[.]northbridge[.]example/password/reset`

## Recommended actions

- **Response** (triage): Purge the message from all mailboxes, block the IOCs, and check whether anyone clicked, replied or entered credentials (reset and revoke sessions if so).
- **Policy** (authentication): Move DMARC to p=quarantine then p=reject; quarantine SPF hard-fail and DMARC-fail mail at the gateway.
- **Policy** (spoofing): Enable anti-spoofing and lookalike-domain detection; register common typos of your domain; flag Reply-To mismatches.
- **Policy** (impersonation): Turn on executive and vendor impersonation protection; require out-of-band verification for payment or bank changes.
- **Policy** (url): Enable URL rewriting / time-of-click scanning; block newly registered and lookalike domains; strip userinfo URLs.
- **Awareness** (social engineering): Train users on urgency, secrecy and payment-change red flags; promote the Report Phish button; run simulations.
