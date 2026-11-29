# Email analysis: 06_invoice_macro_attachment.eml

**Verdict: MALICIOUS** (risk score 100/100)

| Field | Value |
|---|---|
| Subject | OVERDUE: Invoice INV-88213 - final notice before collections |
| Date | Fri, 27 Nov 2026 13:21:59 +0000 |
| From | Global Freight Accounts &lt;accounts@globalfreight-invoices.test&gt; |
| Return-Path | accounts@globalfreight-invoices.test |
| Reply-To | - |
| Source IP | 203.0.113.150 |
| SPF / DKIM / DMARC | neutral / none / none |

## Findings

| Severity | ID | Finding | Evidence |
|---|---|---|---|
| HIGH | ATT-RISKY | Risky attachment type (.docm) | INV-88213.pdf.docm |
| HIGH | ATT-DOUBLEEXT | Double extension disguises the real file type | INV-88213.pdf.docm looks like .pdf but is .docm |
| HIGH | ATT-MACRO | Macro-enabled Office document | INV-88213.pdf.docm |
| HIGH | CONTENT-MACRO_LURE | Macro Lure language | enable content, protected view |
| MEDIUM | ATT-MIMEMISMATCH | Declared MIME type does not match the extension | INV-88213.pdf.docm declared as application/pdf |
| MEDIUM | CONTENT-FINANCIAL | Financial language | invoice, overdue, payment |
| LOW | AUTH-DKIM | DKIM none | message is not signed by a valid key |
| LOW | AUTH-NODMARC | No DMARC result for sender domain | globalfreight-invoices.test publishes no DMARC policy |
| LOW | CONTENT-URGENCY | Urgency language | avoid, today |

## Relay path (first hop first)

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | mail.globalfreight-invoices.test | 203.0.113.150 | mx1.northbridge.example |  |
| 2 | mx1.northbridge.example | 10.20.0.5 | mbx01.northbridge.example | 2 s |

## Attachments

| File | Declared type | Size | SHA-256 | Flags |
|---|---|---|---|---|
| INV-88213.pdf.docm | application/pdf | 148 B | `edc1f8d64de9700f…` | ATT-RISKY, ATT-DOUBLEEXT, ATT-MIMEMISMATCH, ATT-MACRO |

## IOCs (defanged)

- **ips**: `203[.]0[.]113[.]150`
- **domains**: `globalfreight-invoices[.]test`
- **emails**: `accounts@globalfreight-invoices[.]test`
- **sha256**: `edc1f8d64de9700f30433bd54cbc3db623cfa825562796e56ca500881fbbd732`

## Recommended actions

- **Response** (triage): Purge the message from all mailboxes, block the IOCs, and check whether anyone clicked, replied or entered credentials (reset and revoke sessions if so).
- **Policy** (authentication): Move DMARC to p=quarantine then p=reject; quarantine SPF hard-fail and DMARC-fail mail at the gateway.
- **Policy** (attachment): Block HTML, macro-enabled and executable attachments from external senders; detonate others in a sandbox; block internet macros by GPO.
- **Awareness** (social engineering): Train users on urgency, secrecy and payment-change red flags; promote the Report Phish button; run simulations.
