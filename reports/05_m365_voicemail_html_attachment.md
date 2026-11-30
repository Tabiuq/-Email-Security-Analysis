# Email analysis: 05_m365_voicemail_html_attachment.eml

**Verdict: MALICIOUS** (risk score 100/100)

| Field | Value |
|---|---|
| Subject | New voicemail from +1 (540) 555-0142 - 00:47 duration |
| Date | Thu, 26 Nov 2026 09:30:37 +0000 |
| From | Microsoft 365 Voicemail &lt;no-reply@m365-secure-notice.test&gt; |
| Return-Path | no-reply@m365-secure-notice.test |
| Reply-To | - |
| Source IP | 198.51.100.45 |
| SPF / DKIM / DMARC | softfail / fail / fail (p=quarantine) |

## Findings

| Severity | ID | Finding | Evidence |
|---|---|---|---|
| CRITICAL | ATT-HTMLFORM | HTML attachment contains a password form (local phishing page) | form posts to https://198.51.100.45/vm/collect.php |
| HIGH | AUTH-DMARC | DMARC fail - From domain not authenticated | header.from=m365-secure-notice.test, policy p=quarantine |
| HIGH | SPOOF-BRAND | Brand name in display name, but not sent from the brand's domain | "Microsoft 365 Voicemail" from m365-secure-notice.test, expected microsoft.com |
| HIGH | ATT-RISKY | Risky attachment type (.htm) | Voicemail_0412.wav.htm |
| HIGH | ATT-DOUBLEEXT | Double extension disguises the real file type | Voicemail_0412.wav.htm looks like .wav but is .htm |
| HIGH | URL-IPHOST | URL points to a raw IP address | hxxps[://]198[.]51[.]100[.]45/vm/collect[.]php |
| HIGH | ATT-OBFUSCATION | Script obfuscation in HTML attachment | atob/unescape/eval/fromCharCode |
| HIGH | URL-PUNYCODE | Punycode (internationalised) hostname, often used for homoglyph lookalikes | xn--mcrosoft-voicemail-6pb[.]test |
| MEDIUM | AUTH-SPF | SPF softfail | sending IP 198.51.100.45 is not authorised for m365-secure-notice.test |
| MEDIUM | AUTH-DKIM | DKIM fail | signature did not verify (altered or forged) |

## Relay path (first hop first)

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | mail.m365-secure-notice.test | 198.51.100.45 | mx1.northbridge.example |  |
| 2 | mx1.northbridge.example | 10.20.0.5 | mbx01.northbridge.example | 3 s |

## URLs (defanged)

| Shown as | Real destination | Flags |
|---|---|---|
| - | hxxps[://]198[.]51[.]100[.]45/vm/collect[.]php | URL-IPHOST |
| play it online | hxxps[://]xn--mcrosoft-voicemail-6pb[.]test/play?id=0412 | URL-PUNYCODE |

## Attachments

| File | Declared type | Size | SHA-256 | Flags |
|---|---|---|---|---|
| Voicemail_0412.wav.htm | text/html | 730 B | `d85fc4e44c00e7ec…` | ATT-RISKY, ATT-DOUBLEEXT, ATT-HTMLFORM, ATT-OBFUSCATION |

## IOCs (defanged)

- **ips**: `198[.]51[.]100[.]45`
- **domains**: `m365-secure-notice[.]test`, `xn--mcrosoft-voicemail-6pb[.]test`
- **emails**: `no-reply@m365-secure-notice[.]test`
- **urls**: `hxxps[://]198[.]51[.]100[.]45/vm/collect[.]php`, `hxxps[://]xn--mcrosoft-voicemail-6pb[.]test/play?id=0412`
- **sha256**: `d85fc4e44c00e7ec8cad0a86396a416b0c0f56c00d9b27431d440b19b1a706b7`

## Recommended actions

- **Response** (triage): Purge the message from all mailboxes, block the IOCs, and check whether anyone clicked, replied or entered credentials (reset and revoke sessions if so).
- **Policy** (authentication): Move DMARC to p=quarantine then p=reject; quarantine SPF hard-fail and DMARC-fail mail at the gateway.
- **Policy** (impersonation): Turn on executive and vendor impersonation protection; require out-of-band verification for payment or bank changes.
- **Policy** (attachment): Block HTML, macro-enabled and executable attachments from external senders; detonate others in a sandbox; block internet macros by GPO.
- **Policy** (url): Enable URL rewriting / time-of-click scanning; block newly registered and lookalike domains; strip userinfo URLs.
