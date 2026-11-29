#!/usr/bin/env python3
"""
Email Security Analyzer - phishing triage for .eml files.

Inspects:
  * Headers        Received chain (hops, IPs, delays, HELO), Authentication-Results
                   (SPF / DKIM / DMARC), From / Return-Path / Reply-To alignment
  * Spoofing       display-name tricks, executive/brand impersonation, free webmail,
                   lookalike (typosquat / homoglyph) domains
  * URLs           link text vs real destination, IP hosts, @ userinfo trick, punycode,
                   open redirects, shorteners, risky TLDs, brand names in subdomains
  * Attachments    risky / double extensions, MIME mismatch, HTML forms and obfuscation,
                   SHA-256 hashes
  * Content        urgency, secrecy, financial, credential and "enable content" language

Produces a scored verdict (CLEAN / SUSPICIOUS / MALICIOUS), defanged IOCs and
recommended mitigations, as Markdown and/or JSON. Standard library only; it
never fetches URLs or opens attachments.

Usage:
  python3 analyzer/email_analyzer.py samples/03_lookalike_password_reset.eml
  python3 analyzer/email_analyzer.py samples/*.eml --out reports/ --json
"""
import argparse
import email
import hashlib
import html
import ipaddress
import json
import os
import re
import sys
from email import policy
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from urllib.parse import parse_qsl, unquote, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C  # noqa: E402

SEVERITY_POINTS = {"critical": 35, "high": 20, "medium": 10, "low": 5, "info": 0}
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "q": "g", "@": "a", "$": "s"})
URL_RE = re.compile(r"""https?://[^\s"'<>\)\]]+""", re.I)
ANCHOR_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")
DOMAINISH_RE = re.compile(r"\b(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:/|\b)", re.I)


# ------------------------------------------------------------------ helpers
def registrable(domain):
    """Simplified registrable domain: last two labels (a real tool would use the Public Suffix List)."""
    labels = (domain or "").lower().strip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else (domain or "").lower()


def levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalise(label):
    return label.lower().translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def protected_domains():
    return set(C.INTERNAL_DOMAINS) | set(C.PARTNER_DOMAINS) | set(C.BRANDS)


def lookalike_of(domain):
    """Return the protected domain this one imitates, or None. Exact matches are not lookalikes."""
    reg = registrable(domain)
    if not reg or reg in protected_domains():
        return None
    name, _, tld = reg.partition(".")
    for p in protected_domains():
        pname, _, ptld = p.partition(".")
        if normalise(name) == normalise(pname) or (len(pname) > 5 and levenshtein(name, pname) <= 2):
            return p
    return None


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def is_internal_ip(ip):
    """RFC 1918 / loopback / link-local only. (Python's is_private also counts the
    RFC 5737 documentation ranges used in these samples, so it isn't used here.)"""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in INTERNAL_NETS)


def defang(s):
    return s.replace("http", "hxxp").replace("://", "[://]").replace(".", "[.]")


def ext_chain(filename):
    parts = filename.lower().split(".")
    return parts[1:] if len(parts) > 1 else []


EXPECTED_MIME = {"pdf": "application/pdf", "docx": "application/vnd.openxmlformats", "docm": "application/vnd.ms-word",
                 "xlsx": "application/vnd.openxmlformats", "xlsm": "application/vnd.ms-excel", "zip": "application/zip",
                 "htm": "text/html", "html": "text/html", "txt": "text/plain", "png": "image/png", "jpg": "image/jpeg"}


class Analysis:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as fh:
            self.raw = fh.read()
        self.msg = email.message_from_bytes(self.raw, policy=policy.default)
        self.findings, self.urls, self.attachments, self.hops = [], [], [], []
        self.iocs = {"ips": set(), "domains": set(), "urls": set(), "emails": set(), "sha256": set()}
        self.auth = {}
        self.text, self.html = "", ""

    def add(self, fid, severity, title, evidence, category):
        if any(f["id"] == fid and f["evidence"] == evidence for f in self.findings):
            return
        self.findings.append({"id": fid, "severity": severity, "title": title, "evidence": evidence, "category": category})

    # ------------------------------------------------------------ headers
    def headers(self):
        m = self.msg
        self.from_name, self.from_addr = parseaddr(str(m.get("From", "")))
        self.from_domain = self.from_addr.rpartition("@")[2].lower()
        self.rp_addr = parseaddr(str(m.get("Return-Path", "")))[1]
        self.rp_domain = self.rp_addr.rpartition("@")[2].lower()
        rt = getaddresses([str(m.get("Reply-To", ""))])
        self.rt_addr = rt[0][1] if rt and rt[0][1] else ""
        self.rt_domain = self.rt_addr.rpartition("@")[2].lower()
        for a in (self.from_addr, self.rp_addr, self.rt_addr):
            if a:
                self.iocs["emails"].add(a)

        # Received chain: the last header is the first hop
        rec = [str(h) for h in (m.get_all("Received") or [])][::-1]
        prev_time = None
        for i, h in enumerate(rec):
            flat = " ".join(h.split())
            frm = re.search(r"from\s+(\S+)(?:\s+\((?:HELO\s+)?([^\s)]*)[^\[]*\[([0-9a-fA-F:.]+)\]\))?", flat)
            by = re.search(r"\bby\s+(\S+)", flat)
            ips = re.findall(r"\[([0-9a-fA-F:.]+)\]", flat)
            helo = re.search(r"HELO\s+([^\s)]+)", flat)
            when = None
            if ";" in flat:
                try:
                    when = parsedate_to_datetime(flat.rsplit(";", 1)[1].strip().split(" (")[0])
                except (TypeError, ValueError):
                    when = None
            hop = {"hop": i + 1, "from": frm.group(1) if frm else "?", "by": by.group(1) if by else "?",
                   "ip": ips[0] if ips else "", "helo": helo.group(1) if helo else "", "time": when.isoformat() if when else "",
                   "delay_s": int((when - prev_time).total_seconds()) if when and prev_time else None}
            self.hops.append(hop)
            prev_time = when or prev_time
            if hop["delay_s"] is not None and hop["delay_s"] > 1800:
                self.add("HDR-DELAY", "low", "Long delay between relay hops",
                         f"hop {hop['hop']} arrived {hop['delay_s'] // 60} min after the previous hop (bulk or queued sending)", "headers")
            if hop["helo"] and registrable(hop["helo"]) in C.INTERNAL_DOMAINS and hop["ip"] and not is_internal_ip(hop["ip"]):
                self.add("HDR-HELO", "high", "External server claims to be an internal host (HELO)",
                         f"HELO {hop['helo']} from {hop['ip']}", "spoofing")

        # Source IP: first hop with a public IP, as seen by our MX
        for hop in self.hops:
            if hop["ip"] and not is_internal_ip(hop["ip"]):
                self.source_ip = hop["ip"]
                self.iocs["ips"].add(hop["ip"])
                break
        else:
            self.source_ip = ""

        # Authentication-Results
        ar = " ".join(" ".join(str(h).split()) for h in (m.get_all("Authentication-Results") or []))
        for mech in ("spf", "dkim", "dmarc"):
            r = re.search(rf"\b{mech}=(\w+)", ar, re.I)
            self.auth[mech] = r.group(1).lower() if r else "missing"
        pol = re.search(r"dmarc=\w+[^;]*?\(p=(\w+)\)", ar, re.I)
        self.auth["dmarc_policy"] = pol.group(1).lower() if pol else ""

    def check_auth_and_alignment(self):
        a = self.auth
        if a["spf"] in ("fail", "softfail"):
            self.add("AUTH-SPF", "high" if a["spf"] == "fail" else "medium", f"SPF {a['spf']}",
                     f"sending IP {self.source_ip or '?'} is not authorised for {self.rp_domain or self.from_domain}", "authentication")
        if a["dkim"] in ("fail", "none", "missing", "permerror"):
            self.add("AUTH-DKIM", "medium" if a["dkim"] == "fail" else "low", f"DKIM {a['dkim']}",
                     "message is not signed by a valid key" if a["dkim"] != "fail" else "signature did not verify (altered or forged)", "authentication")
        if a["dmarc"] == "fail":
            sev = "critical" if self.from_domain in C.INTERNAL_DOMAINS else "high"
            self.add("AUTH-DMARC", sev, "DMARC fail - From domain not authenticated",
                     f"header.from={self.from_domain}, policy p={a['dmarc_policy'] or '?'}"
                     + (" (p=none let it through)" if a["dmarc_policy"] == "none" else ""), "authentication")
        elif a["dmarc"] in ("none", "missing"):
            self.add("AUTH-NODMARC", "low", "No DMARC result for sender domain", f"{self.from_domain} publishes no DMARC policy", "authentication")

        if a["spf"] == a["dkim"] == a["dmarc"] == "pass":
            self.add("AUTH-PASS", "info", "SPF, DKIM and DMARC all pass",
                     f"{self.from_domain} really sent this - authentication proves the domain, not the intent", "authentication")

        if self.rp_domain and registrable(self.rp_domain) != registrable(self.from_domain):
            self.add("ALIGN-RETURNPATH", "medium", "Return-Path does not align with From",
                     f"From {self.from_domain} vs Return-Path {self.rp_domain}", "spoofing")
        if self.rt_domain and registrable(self.rt_domain) != registrable(self.from_domain):
            look = lookalike_of(self.rt_domain)
            self.add("ALIGN-REPLYTO", "high" if look else "medium",
                     "Reply-To diverts replies to a different domain" + (" (lookalike)" if look else ""),
                     f"From {self.from_domain} -> Reply-To {self.rt_addr}" + (f" imitating {look}" if look else ""), "spoofing")

    def check_sender(self):
        name = (self.from_name or "").lower()
        dom = self.from_domain
        look = lookalike_of(dom)
        if look:
            self.add("SPOOF-LOOKALIKE", "critical", "Sender domain is a lookalike of a trusted domain",
                     f"{dom} imitates {look} (edit distance {levenshtein(registrable(dom).split('.')[0], look.split('.')[0])})", "spoofing")
        m = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", self.from_name or "")
        if m and m.group(0).lower() != self.from_addr.lower():
            self.add("SPOOF-DISPLAYADDR", "high", "Display name contains a different email address",
                     f'"{self.from_name}" <{self.from_addr}>', "spoofing")
        external = dom not in C.INTERNAL_DOMAINS
        if external and any(t in name + " " for t in C.EXEC_TITLES):
            sev = "high" if dom in C.FREEMAIL_DOMAINS else "medium"
            self.add("SPOOF-EXEC", sev, "Executive title in display name from an external" + (" free webmail" if dom in C.FREEMAIL_DOMAINS else "") + " address",
                     f'"{self.from_name}" <{self.from_addr}>', "impersonation")
        if external and any(r in name + " " for r in C.ROLE_NAMES):
            self.add("SPOOF-ROLE", "medium", "Internal role name used by an external sender",
                     f'"{self.from_name}" <{self.from_addr}>', "impersonation")
        for bdom, names in C.BRANDS.items():
            if any(n in name for n in names) and registrable(dom) != bdom:
                self.add("SPOOF-BRAND", "high", "Brand name in display name, but not sent from the brand's domain",
                         f'"{self.from_name}" from {dom}, expected {bdom}', "impersonation")
        if dom in C.FREEMAIL_DOMAINS:
            self.add("SENDER-FREEMAIL", "low", "Sent from a free webmail provider", dom, "sender")
        if self.msg.get("In-Reply-To") and self.rt_domain and lookalike_of(self.rt_domain):
            self.add("BEC-THREAD", "high", "Reply in an existing thread with replies diverted to a lookalike",
                     "In-Reply-To present; Reply-To " + self.rt_addr, "impersonation")
        if dom not in C.INTERNAL_DOMAINS:
            self.iocs["domains"].add(dom)

    # ------------------------------------------------------------ body
    def bodies(self):
        for part in self.msg.walk():
            if part.is_multipart():
                continue
            disp = part.get_content_disposition()
            fname = part.get_filename()
            if disp == "attachment" or fname:
                self.attachment(part, fname or "(unnamed)")
                continue
            ctype = part.get_content_type()
            try:
                body = part.get_content()
            except (LookupError, ValueError):
                body = part.get_payload(decode=True).decode("utf-8", "replace")
            if ctype == "text/plain":
                self.text += body
            elif ctype == "text/html":
                self.html += body

    def check_content(self):
        visible = (self.text + " " + html.unescape(TAG_RE.sub(" ", self.html))).lower()
        hits = {}
        for cat, words in C.KEYWORDS.items():
            found = sorted({w for w in words if w in visible})
            if found:
                hits[cat] = found
        sev = {"urgency": "low", "secrecy": "medium", "financial": "medium", "credential": "medium", "macro_lure": "high"}
        for cat, found in hits.items():
            self.add(f"CONTENT-{cat.upper()}", sev[cat], f"{cat.replace('_', ' ').title()} language", ", ".join(found[:6]), "social engineering")
        if "financial" in hits and ("urgency" in hits or "secrecy" in hits) and not self.urls and not self.attachments:
            self.add("BEC-PATTERN", "high", "Business email compromise pattern",
                     "urgent/secret financial request with no links or attachments (nothing for a filter to scan)", "impersonation")
        if "financial" in hits and any(w in hits["financial"] for w in ("bank details", "banking details", "remittance")) and "urgency" in hits:
            self.add("BEC-BANKCHANGE", "high", "Request to change payment / bank details", ", ".join(hits["financial"]), "impersonation")

    def collect_urls(self):
        seen = {}
        for href, inner in ANCHOR_RE.findall(self.html):
            href = html.unescape(href.strip())
            text = html.unescape(TAG_RE.sub("", inner)).strip()
            if href.lower().startswith(("http://", "https://")):
                seen.setdefault(href, text)
        html_outside_links = TAG_RE.sub(" ", ANCHOR_RE.sub(" ", self.html))   # link text is display, not a destination
        for u in URL_RE.findall(self.text + " " + html_outside_links):
            u = html.unescape(u).rstrip(".,;")
            seen.setdefault(u, "")
        for url, text in seen.items():
            self.analyse_url(url, text)

    def analyse_url(self, url, text, nested=False):
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        rec = {"url": url, "display_text": text, "host": host, "flags": []}
        self.urls.append(rec)
        self.iocs["urls"].add(url)
        if host and not is_ip(host) and registrable(host) not in C.INTERNAL_DOMAINS:
            self.iocs["domains"].add(host)

        def flag(fid, sev, title, ev):
            rec["flags"].append(fid)
            self.add(fid, sev, title, ev, "url")

        trusted_host = registrable(host) in protected_domains()
        if parts.username or "@" in parts.netloc:
            flag("URL-USERINFO", "critical", "URL uses the @ trick to hide its real host",
                 f"{url} -> real host is {host}, '{parts.username}' is just a username")
        if is_ip(host):
            flag("URL-IPHOST", "high", "URL points to a raw IP address", url)
            self.iocs["ips"].add(host)
        if "xn--" in host:
            flag("URL-PUNYCODE", "high", "Punycode (internationalised) hostname, often used for homoglyph lookalikes", host)
        look = lookalike_of(host)
        if look and not is_ip(host):
            flag("URL-LOOKALIKE", "critical", "Link domain is a lookalike of a trusted domain", f"{host} imitates {look}")
        if not trusted_host and not is_ip(host):
            sub = host[: -len(registrable(host))] if registrable(host) else ""
            for p in protected_domains():
                pname = p.split(".")[0]
                if pname in sub or p in sub:
                    flag("URL-BRANDSUB", "high", "Trusted name used in the subdomain of an unrelated domain",
                         f"{host}: '{pname}' appears left of the real domain {registrable(host)}")
                    break
        if registrable(host) in C.URL_SHORTENERS:
            flag("URL-SHORTENER", "medium", "URL shortener hides the destination", url)
        if host.split(".")[-1] in C.SUSPICIOUS_TLDS:
            flag("URL-TLD", "medium", "High-abuse top-level domain", host)
        if parts.scheme == "http":
            flag("URL-HTTP", "low", "Unencrypted http link", url)
        for _, v in parse_qsl(parts.query):
            v = unquote(v)
            if v.lower().startswith(("http://", "https://")):
                flag("URL-REDIRECT", "high", "Open redirect: link bounces to another URL", f"{host} -> {v}")
                if not nested:
                    self.analyse_url(v, "", nested=True)
        if re.search(r"(?:^|[?&])[^=]*=[^&]*%40", parts.query) or re.search(r"[?&](u|user|email)=[^&]*@", unquote(parts.query)):
            flag("URL-PREFILL", "medium", "Recipient's email address embedded in the link (tracking / pre-filled login)", url)
        if text:
            m = DOMAINISH_RE.search(text)
            if m and "." in m.group(1):
                shown = m.group(1).lower()
                if registrable(shown) != registrable(host):
                    flag("URL-MISMATCH", "high", "Link text shows one address but goes to another",
                         f"shows {shown}, actually goes to {host}")

    # ------------------------------------------------------------ attachments
    def attachment(self, part, fname):
        data = part.get_payload(decode=True) or b""
        sha = hashlib.sha256(data).hexdigest()
        declared = part.get_content_type()
        exts = ext_chain(fname)
        rec = {"filename": fname, "declared_type": declared, "size": len(data), "sha256": sha, "flags": []}
        self.attachments.append(rec)
        self.iocs["sha256"].add(sha)

        def flag(fid, sev, title, ev):
            rec["flags"].append(fid)
            self.add(fid, sev, title, ev, "attachment")

        last = exts[-1] if exts else ""
        if last in C.RISKY_EXTENSIONS:
            flag("ATT-RISKY", "high", f"Risky attachment type (.{last})", fname)
        if last in C.ARCHIVE_EXTENSIONS:
            flag("ATT-ARCHIVE", "medium", "Archive attachment (can hide executables from filters)", fname)
        if len(exts) >= 2 and exts[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "wav", "mp3", "txt"):
            flag("ATT-DOUBLEEXT", "high", "Double extension disguises the real file type", f"{fname} looks like .{exts[-2]} but is .{last}")
        exp = EXPECTED_MIME.get(last)
        if exp and not declared.startswith(exp.split(";")[0]) and not (last in ("docm", "xlsm") and "macro" in declared):
            flag("ATT-MIMEMISMATCH", "medium", "Declared MIME type does not match the extension", f"{fname} declared as {declared}")
        if last in ("docm", "xlsm", "pptm", "dotm"):
            flag("ATT-MACRO", "high", "Macro-enabled Office document", fname)
        if last in ("htm", "html", "shtml", "svg") or declared == "text/html":
            body = data.decode("utf-8", "replace")
            if re.search(r"<form\b", body, re.I) and re.search(r"type=[\"']?password", body, re.I):
                action = re.search(r"<form[^>]*action=[\"']([^\"']+)", body, re.I)
                flag("ATT-HTMLFORM", "critical", "HTML attachment contains a password form (local phishing page)",
                     f"form posts to {action.group(1) if action else '?'}")
                if action:
                    self.analyse_url(action.group(1), "", nested=True)
            if re.search(r"\batob\s*\(|unescape\s*\(|fromCharCode|eval\s*\(", body):
                flag("ATT-OBFUSCATION", "high", "Script obfuscation in HTML attachment", "atob/unescape/eval/fromCharCode")

    # ------------------------------------------------------------ results
    def run(self):
        self.headers()
        self.check_auth_and_alignment()
        self.check_sender()
        self.bodies()
        self.collect_urls()
        self.check_content()
        self.score = min(100, sum(SEVERITY_POINTS[f["severity"]] for f in self.findings))
        self.verdict = ("MALICIOUS" if self.score >= C.VERDICT_THRESHOLDS["MALICIOUS"]
                        else "SUSPICIOUS" if self.score >= C.VERDICT_THRESHOLDS["SUSPICIOUS"] else "CLEAN")
        return self

    def to_dict(self):
        order = list(SEVERITY_POINTS)
        return {
            "file": os.path.basename(self.path), "verdict": self.verdict, "score": self.score,
            "subject": str(self.msg.get("Subject", "")), "date": str(self.msg.get("Date", "")),
            "from": {"name": self.from_name, "address": self.from_addr}, "return_path": self.rp_addr,
            "reply_to": self.rt_addr, "source_ip": self.source_ip, "authentication": self.auth, "hops": self.hops,
            "findings": sorted(self.findings, key=lambda f: order.index(f["severity"])),
            "urls": self.urls, "attachments": self.attachments,
            "iocs": {k: sorted(v) for k, v in self.iocs.items()},
            "recommendations": recommendations(self.findings),
        }


# ------------------------------------------------------------------ mitigations
RECS = {
    "authentication": ("Policy", "Move DMARC to p=quarantine then p=reject; quarantine SPF hard-fail and DMARC-fail mail at the gateway."),
    "spoofing": ("Policy", "Enable anti-spoofing and lookalike-domain detection; register common typos of your domain; flag Reply-To mismatches."),
    "impersonation": ("Policy", "Turn on executive and vendor impersonation protection; require out-of-band verification for payment or bank changes."),
    "url": ("Policy", "Enable URL rewriting / time-of-click scanning; block newly registered and lookalike domains; strip userinfo URLs."),
    "attachment": ("Policy", "Block HTML, macro-enabled and executable attachments from external senders; detonate others in a sandbox; block internet macros by GPO."),
    "headers": ("Process", "Feed sender IPs and domains into the SIEM blocklist; hunt for other recipients of the same campaign."),
    "social engineering": ("Awareness", "Train users on urgency, secrecy and payment-change red flags; promote the Report Phish button; run simulations."),
    "sender": ("Awareness", "Tag external mail with a banner; teach staff that executives don't use personal webmail for business requests."),
}


def recommendations(findings):
    cats = []
    for f in findings:
        if f["category"] not in cats:
            cats.append(f["category"])
    out = [{"type": RECS[c][0], "area": c, "action": RECS[c][1]} for c in cats if c in RECS]
    if findings:
        out.insert(0, {"type": "Response", "area": "triage",
                       "action": "Purge the message from all mailboxes, block the IOCs, and check whether anyone clicked, replied or entered credentials (reset and revoke sessions if so)."})
    return out


def markdown(d):
    L = [f"# Email analysis: {d['file']}", "",
         f"**Verdict: {d['verdict']}** (risk score {d['score']}/100)", "",
         "| Field | Value |", "|---|---|",
         f"| Subject | {d['subject']} |", f"| Date | {d['date']} |",
         f"| From | {d['from']['name']} &lt;{d['from']['address']}&gt; |",
         f"| Return-Path | {d['return_path'] or '-'} |", f"| Reply-To | {d['reply_to'] or '-'} |",
         f"| Source IP | {d['source_ip'] or '-'} |",
         f"| SPF / DKIM / DMARC | {d['authentication']['spf']} / {d['authentication']['dkim']} / {d['authentication']['dmarc']}"
         + (f" (p={d['authentication']['dmarc_policy']})" if d['authentication']['dmarc_policy'] else "") + " |", "",
         "## Findings", ""]
    if d["findings"]:
        L += ["| Severity | ID | Finding | Evidence |", "|---|---|---|---|"]
        L += [f"| {f['severity'].upper()} | {f['id']} | {f['title']} | {defang(f['evidence']) if f['category'] == 'url' else f['evidence']} |" for f in d["findings"]]
    else:
        L.append("No indicators of phishing found.")
    L += ["", "## Relay path (first hop first)", "", "| Hop | From | IP | By | Delay |", "|---|---|---|---|---|"]
    L += [f"| {h['hop']} | {h['from']} | {h['ip'] or '-'} | {h['by']} | {'' if h['delay_s'] is None else str(h['delay_s']) + ' s'} |" for h in d["hops"]]
    if d["urls"]:
        L += ["", "## URLs (defanged)", "", "| Shown as | Real destination | Flags |", "|---|---|---|"]
        L += [f"| {u['display_text'] or '-'} | {defang(u['url'])} | {', '.join(u['flags']) or 'none'} |" for u in d["urls"]]
    if d["attachments"]:
        L += ["", "## Attachments", "", "| File | Declared type | Size | SHA-256 | Flags |", "|---|---|---|---|---|"]
        L += [f"| {a['filename']} | {a['declared_type']} | {a['size']} B | `{a['sha256'][:16]}…` | {', '.join(a['flags']) or 'none'} |" for a in d["attachments"]]
    ioc = d["iocs"]
    L += ["", "## IOCs (defanged)", ""]
    for k in ("ips", "domains", "emails", "urls", "sha256"):
        if ioc[k]:
            vals = ioc[k] if k == "sha256" else [defang(v) for v in ioc[k]]
            L.append(f"- **{k}**: " + ", ".join(f"`{v}`" for v in vals))
    if d["recommendations"]:
        L += ["", "## Recommended actions", ""]
        L += [f"- **{r['type']}** ({r['area']}): {r['action']}" for r in d["recommendations"]]
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Phishing triage for .eml files")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--out", help="Directory for <name>.md reports (default: print to stdout)")
    ap.add_argument("--json", action="store_true", help="Also write <name>.json (with --out) or print JSON")
    ap.add_argument("--summary", action="store_true", help="Print a one-line verdict per file only")
    a = ap.parse_args()
    if a.out:
        os.makedirs(a.out, exist_ok=True)
    worst = 0
    for f in a.files:
        d = Analysis(f).run().to_dict()
        worst = max(worst, {"CLEAN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}[d["verdict"]])
        if a.summary:
            print(f"{d['verdict']:<11} {d['score']:>3}  {d['file']}  ({len(d['findings'])} findings)")
            continue
        base = os.path.splitext(os.path.basename(f))[0]
        if a.out:
            with open(os.path.join(a.out, base + ".md"), "w") as fh:
                fh.write(markdown(d))
            if a.json:
                with open(os.path.join(a.out, base + ".json"), "w") as fh:
                    json.dump(d, fh, indent=2)
            print(f"{d['verdict']:<11} {d['score']:>3}  {d['file']} -> {a.out}")
        else:
            print(json.dumps(d, indent=2) if a.json else markdown(d))
    sys.exit(worst)


if __name__ == "__main__":
    main()
