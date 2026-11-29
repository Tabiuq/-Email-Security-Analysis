# Lab guide

You're on the security team at Northbridge Logistics (fictional). Seven emails were reported through the "Report Phish" button this week. Analyse each one **by hand first**, then compare with the analyzer, and finish with mitigation recommendations for leadership.

**Time:** 3–4 hours · **Tools:** a text editor (or Thunderbird's *View Source*), Python 3, optionally MXToolbox's or Google Admin Toolbox's header analyzer (paste headers only)

> **Safety:** every sample is inert. Domains use the reserved `.example`/`.test` TLDs and IPs are RFC 5737 documentation addresses, so nothing resolves or connects. Still, practise good habits: open `.eml` files in a text editor, not a mail client, and never click links in real suspicious mail.

---

## Part 1 — Reading headers (30 min)

Open `samples/01_legit_it_newsletter.eml` (the known-good control) in a text editor.

1. **Received chain.** Headers are added top-down as mail travels, so read them **bottom-up**. Which server first handed the message to Northbridge? What IP did it come from?
2. **Authentication-Results.** Find `spf=`, `dkim=` and `dmarc=`. In one sentence each, what does each one prove?
3. **Alignment.** Compare `From:`, `Return-Path:` and the `header.d=` in the DKIM result. Why does DMARC care that these *align*?
4. Note the Message-ID domain and the hop delays. You'll compare every other sample against this baseline.

## Part 2 — Manual analysis (90 min)

For **each** of samples 02–07, fill in this worksheet (copy it into your notes):

| Item | Your answer |
|---|---|
| Claimed sender (display name + address) | |
| Real sending infrastructure (first external hop, IP) | |
| SPF / DKIM / DMARC results and DMARC policy | |
| From vs Return-Path vs Reply-To: aligned? | |
| Spoofing technique(s) | |
| Payload: link / attachment / none (pure social engineering) | |
| Real link destination (decode it, don't click) | |
| Attachment: name, declared type, real type | |
| Social-engineering levers (urgency, authority, secrecy, fear, money) | |
| What the attacker wants (credentials, money, malware execution) | |
| Verdict and confidence | |

Hints per sample, if you get stuck:
- **02** — Authentication passes. So why is this still dangerous? Look at the display name, the sending domain, and where a reply would go.
- **03** — Read the sender domain letter by letter. Then compare the *visible* link text with the `href`.
- **04** — Look at the bottom-most Received header and the HELO. What does `dmarc=fail ... (p=none)` mean for delivery? URL-decode the `u=` parameter.
- **05** — What's the attachment's *real* extension? Decode the base64 attachment (`base64 -d`, or CyberChef "From Base64") and read the form's `action`. What does `xn--` in a hostname mean?
- **06** — Compare the filename, the declared `Content-Type`, and what "Enable Content" would do.
- **07** — Everything passes, it's a reply in a real thread, from a real vendor. Find **two** things that give it away. What's the host in a URL of the form `https://A@B/path`?

## Part 3 — URL analysis without clicking (30 min)

For each link you found:
1. Split it into scheme, userinfo, host, path and query (`python3 -c "from urllib.parse import urlsplit; print(urlsplit('URL'))"`).
2. Identify the **registrable domain**, the part an attacker actually controls. Why is `northbridge-portal.example.login-verify.test` not a Northbridge domain?
3. Defang it for your report (`hxxps[://]evil[.]test`).
4. In a real investigation you would next check reputation (VirusTotal, urlscan.io, WHOIS and domain age) and detonate it in a sandbox. Write down which you would use and why. Don't submit the lab URLs anywhere; they're fictional.

## Part 4 — Run the analyzer (20 min)

```bash
python3 analyzer/email_analyzer.py samples/*.eml --summary
python3 analyzer/email_analyzer.py samples/05_m365_voicemail_html_attachment.eml
python3 analyzer/email_analyzer.py samples/*.eml --out reports/ --json
```

1. Compare its findings with your worksheets. What did you catch that it missed, and the reverse?
2. Sample 01 (legitimate) gets a `CONTENT-CREDENTIAL` finding but stays CLEAN. Why? What does this say about keyword-based detection?
3. Sample 07 passes SPF, DKIM and DMARC yet scores 100. Which findings carry it, and why can't email authentication stop vendor email compromise?

## Part 5 — Extend the analyzer (optional, 45 min)

Pick one or more:
- Add your organisation's domains and vendors to `analyzer/config.py` and craft a lookalike that evades `lookalike_of()`. Then improve it (for example, handle hyphen insertion like `north-bridge`).
- Add QR-code phishing detection: flag emails whose only payload is an image plus "scan" language.
- Replace `registrable()` with the Public Suffix List (`publicsuffix2` or `tldextract`) so `example.co.uk` is handled correctly.
- Write a new sample (`samples/build_samples.py`) for a technique not covered, such as an SVG attachment, a calendar-invite lure or reply-chain hijacking with a ZIP file, plus a test for it in `tests/test_analyzer.py`.

## Part 6 — Recommend mitigations (45 min)

Using `docs/MITIGATIONS.md` as a menu, write a one-page recommendation for leadership:

1. **Top 3 technical controls**, ranked by how many of the seven samples each would have stopped. Include the DMARC change Northbridge needs, given that sample 04 was delivered.
2. **Top 3 process controls**, for example payment-change verification for 02 and 07.
3. **User awareness**: the 5 red flags you'd teach, each tied to a sample, and how you'd measure whether training works (report rate, click rate, time to report).
4. **Response**: for sample 07, list the steps if Accounts Payable had already changed the bank details.

Check yourself against `docs/ANSWER_KEY.md`.
