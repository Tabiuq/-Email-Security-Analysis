# Email Security Analysis Lab

Hands-on phishing analysis: inspect email headers and payloads, identify spoofing techniques and malicious URLs, and recommend mitigations for user awareness and policy enforcement.

The lab includes seven realistic (and fully inert) sample emails, a Python analyzer that triages them the way a SOC analyst would, a guided exercise with an answer key, and a mitigation playbook.

## Interactive simulation

Open [`Phishing Triage Simulation.html`](Phishing%20Triage%20Simulation.html) locally in any modern browser, or play it online: **[Phishing Triage Simulation](https://tabiuq.github.io/-Email-Security-Analysis/Phishing%20Triage%20Simulation.html)** (GitHub Pages).

## Samples

| # | Sample | Technique | Analyzer verdict |
|---|---|---|---|
| 01 | IT newsletter | Legitimate control: SPF/DKIM/DMARC pass, aligned | CLEAN (10) |
| 02 | "Quick favor - confidential" | **CEO fraud / BEC**: executive display name on free webmail, Reply-To to a third domain, gift-card request, no payload | MALICIOUS (80) |
| 03 | "Password expires in 2 hours" | **Lookalike domain** (`northbridqe`), link text ≠ href, trusted name in a subdomain, pre-filled email | MALICIOUS (100) |
| 04 | "Your November payslip" | **Exact-domain spoof**: SPF fail, DMARC fail at `p=none`, forged internal HELO, **open redirect** | MALICIOUS (100) |
| 05 | "New voicemail" | **Brand impersonation** + **HTML attachment** phishing form, `.wav.htm` double extension, `atob()` obfuscation, punycode link | MALICIOUS (100) |
| 06 | "OVERDUE: Invoice" | **Macro document disguised as PDF** (`.pdf.docm`, MIME mismatch), "Enable Content" lure | MALICIOUS (100) |
| 07 | "RE: PO-4471 updated remittance" | **Vendor email compromise**: all auth passes, lookalike Reply-To, `https://trusted@IP/` userinfo trick, bank-change request | MALICIOUS (100) |

## Analyzer

```bash
python3 analyzer/email_analyzer.py samples/*.eml --summary          # one line per email
python3 analyzer/email_analyzer.py samples/03_lookalike_password_reset.eml   # full Markdown report
python3 analyzer/email_analyzer.py samples/*.eml --out reports/ --json       # write reports
python3 -m unittest discover -s tests -v                            # regression tests
```

Python 3.8+, standard library only. It **never** fetches URLs or opens attachments.

What it checks:

| Area | Checks |
|---|---|
| Headers | Received chain bottom-up, first external IP, hop delays, forged internal HELO |
| Authentication | SPF / DKIM / DMARC results and policy; From vs Return-Path vs Reply-To alignment |
| Spoofing and impersonation | Lookalike domains (edit distance + homoglyphs: `0→o`, `rn→m`, `q→g`), executive and role names from external senders, brand names from the wrong domain, address-in-display-name, free webmail, thread hijacking |
| URLs | Link text vs real destination, `@` userinfo trick, IP hosts, punycode, open redirects (nested URLs analysed too), shorteners, risky TLDs, trusted names in subdomains, pre-filled recipient addresses |
| Attachments | Risky and double extensions, MIME mismatch, macro-enabled Office, HTML attachments with password forms (the form's target is analysed as a URL) and script obfuscation, SHA-256 |
| Content | Urgency, secrecy, financial, credential and "enable content" language; BEC and bank-change patterns |

Output: verdict, risk score, findings with evidence, relay path, URL table, attachment table, **defanged IOCs** (IPs, domains, emails, URLs, hashes), and **recommended actions** split into Response, Policy and Awareness. See [`reports/`](reports/) for the output on every sample.

Edit [`analyzer/config.py`](analyzer/config.py) to add your own domains, partners, brands and keywords.

## Documentation

- [`docs/LAB_GUIDE.md`](docs/LAB_GUIDE.md): 6-part exercise (header reading, manual worksheet per sample, URL analysis, analyzer, extensions, recommendations)
- [`docs/ANSWER_KEY.md`](docs/ANSWER_KEY.md): per-sample breakdown with MITRE ATT&CK mapping and a model recommendation
- [`docs/MITIGATIONS.md`](docs/MITIGATIONS.md): SPF/DKIM/DMARC records and rollout, gateway policy table, process controls, awareness programme and metrics, each mapped to the samples it stops
- [`docs/TRIAGE_PLAYBOOK.md`](docs/TRIAGE_PLAYBOOK.md): SOC phishing triage procedure from report to lessons learned

## Example finding

```
CRITICAL  URL-USERINFO   URL uses the @ trick to hide its real host
          hxxps[://]docs[.]atlas-packaging[.]example@203[.]0[.]113[.]90/secure/bank-letter
          -> real host is 203[.]0[.]113[.]90
HIGH      ALIGN-REPLYTO  Reply-To diverts replies to a different domain (lookalike)
          From atlas-packaging.example -> Reply-To s.whitfield@atlas-packaqing.example
INFO      AUTH-PASS      SPF, DKIM and DMARC all pass - authentication proves the domain, not the intent
```

## Safety

All samples are inert and fictional. Domains use reserved `.example` / `.test` TLDs (RFC 2606 / 6761); real brand domains appear only as the *impersonated* party. IP addresses are RFC 5737 documentation ranges. Attachments are placeholder text and an HTML form whose target is a documentation IP. There are no macros, no executables and no working malware. Rebuild them with `python3 samples/build_samples.py`.
