# Answer key

> Spoilers. Complete the worksheets first.

## Part 1

- First external hop: `mail-out.northbridge.example [192.0.2.25]` → `mx1`. Read bottom-up.
- **SPF**: the sending IP is authorised to send for the envelope sender (Return-Path) domain. **DKIM**: a domain (`d=`) cryptographically signed the message and it wasn't altered. **DMARC**: SPF or DKIM passed *and* that domain aligns with the visible `From:` domain; the domain's policy (`p=`) says what to do on failure.
- Alignment matters because SPF and DKIM on their own authenticate *some* domain, not necessarily the one the user sees. DMARC ties authentication to the `From:` header.

## Part 2 — sample by sample

| # | Technique | Key evidence | Payload / goal | ATT&CK |
|---|---|---|---|---|
| 02 | **CEO fraud (BEC)**: display-name impersonation from free webmail | "Daniel Reeves - CEO" at `freemail.example`; Reply-To to a *third* domain `mailbox-secure.test`; auth passes for the freemail domain | None. Pure social engineering: gift-card codes. Authority + urgency + secrecy ("don't mention it", "can't take calls") | T1566, T1656 Impersonation |
| 03 | **Lookalike domain** credential phish | `northbridqe` (q for g), edit distance 1. Link **text** shows `portal.northbridge.example`, **href** goes to `northbridge-portal.example.login-verify.test` (registrable domain `login-verify.test`); recipient's address pre-filled in the URL; SPF passes because the attacker owns the lookalike; no DKIM or DMARC | Credentials. Urgency ("expires in 2 hours", "suspension"); internal role name | T1566.002, T1583.001 |
| 04 | **Exact-domain spoof** of internal payroll | First hop `unknown (HELO northbridge.example) [203.0.113.88]`, an external IP pretending to be internal; Return-Path `mailer-x.test`; **SPF fail, DKIM none, DMARC fail with p=none, so it was delivered**; 3h15m queue delay (bulk sender) | Credentials and direct-deposit fraud via **open redirect** `track.mailer-x.test/r?u=` → `payroll-northbridge.example.secure-hr.test` | T1566.002 |
| 05 | **Brand impersonation** plus **HTML attachment** (local phishing page) | "Microsoft 365" from `m365-secure-notice.test`; SPF softfail, DKIM fail, DMARC fail; attachment `Voicemail_0412.wav.htm` (double extension; really HTML) with a password form posting to `198.51.100.45` and `atob()` obfuscation; punycode link `xn--…` (homoglyph domain) | Microsoft 365 credentials. The HTML file runs locally, so URL filters never see the phishing page | T1566.001, T1027 |
| 06 | **Malicious attachment**: fake invoice | `INV-88213.pdf.docm`: macro-enabled Word file disguised as a PDF, **declared** `application/pdf` (MIME mismatch); "Enable Content" lure; no DKIM/DMARC, SPF neutral; newly registered-style domain | Malware execution via macro (e.g. a loader). Fear ("collections") + urgency | T1566.001, T1204.002 |
| 07 | **Vendor email compromise** / thread hijack | Real vendor mailbox: **SPF, DKIM and DMARC all pass**. Giveaways: (1) **Reply-To** `atlas-packaqing.example` (lookalike), so the reply goes to the attacker; (2) URL `https://docs.atlas-packaging.example@203.0.113.90/…`, where everything before `@` is a **username** and the real host is the IP. Sent at 02:47 on a Saturday; "travelling, email is best" blocks a phone call | Payment fraud: change the vendor's bank details | T1566, T1534 Internal Spearphishing, T1656 |

## Part 4

- 01's `CONTENT-CREDENTIAL` comes from "IT will never ask for your password". Keyword hits are weak signals: they need to combine with technical indicators before a verdict changes. That's why keyword findings are low/medium weight.
- 07 is carried by `URL-USERINFO` (critical), `ALIGN-REPLYTO` with lookalike, `BEC-THREAD`, `URL-IPHOST`, `URL-MISMATCH` and `BEC-BANKCHANGE`. SPF, DKIM and DMARC authenticate the *domain*. When the real mailbox is compromised, the domain *is* legitimate. Only content, behaviour and process controls catch it.

## Part 6 — model recommendation

**Technical (by samples stopped)**
1. **Attachment and URL policy**: block HTML/HTM/SVG, macro-enabled Office files and executables from external senders; time-of-click URL scanning; rewrite or block userinfo and IP URLs. Stops 05, 06, 07's link and 03/04's links: **5 of 6**.
2. **DMARC `p=reject` for northbridge.example** (staged: none → quarantine → reject while monitoring `rua` reports), and quarantine inbound DMARC failures. Stops **04** outright, and 05 at quarantine.
3. **Impersonation protection**: lookalike detection for own and partner domains, executive display-name protection, external-sender banner, Reply-To mismatch warning. Flags **02, 03, 07**.

**Process**
1. **Payment and bank-change verification**: any change to vendor banking details requires a callback to a number already on file (never one in the email), plus a second approver. Stops **07**, and 02's variant of wire fraud.
2. **No gift cards / urgent payments via email**, ever; publish this as policy from the CEO. Stops **02**.
3. **Report Phish button → SOC triage SLA** (for example, 15 minutes), with automatic purge of matching messages across all mailboxes.

**Awareness: 5 red flags**
1. Display name ≠ address (02, 05). 2. Look-alike domains, read letter by letter (03, 07 Reply-To). 3. Hover before you click: link text ≠ destination (03, 07). 4. Urgency, secrecy and authority (02, 03, 06). 5. "Enable Content" or an attachment that isn't what it says (05, 06).
Metrics: simulated-phish **report rate** (goal: rising), **click rate** (goal: falling), **median time-to-report**, and repeat clickers for targeted coaching.

**Response for 07 if the bank details were already changed**
Revert the vendor record; contact the bank immediately to recall or freeze the transfer (time-critical); call the vendor on a known number so they can secure the compromised mailbox; preserve the email and headers; search for and purge other messages from the lookalike domain; block `atlas-packaqing.example` and `203.0.113.90`; report to law enforcement (in the US, the FBI's IC3); review other payments changed recently.
