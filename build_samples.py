#!/usr/bin/env python3
"""
Builds the lab's sample emails (samples/*.eml).

Every sample is INERT:
  - all domains are under the reserved .example / .test TLDs (RFC 2606/6761),
    except real brand domains that appear only as the *impersonated* party
  - all IP addresses are RFC 5737 documentation ranges or RFC 1918 private
  - attachments are harmless placeholder text/HTML - no macros, no executables,
    no scripts that do anything; the HTML attachment's form posts nowhere real

Regenerate with:  python3 samples/build_samples.py
"""
import base64
import os
import textwrap

OUT = os.path.dirname(os.path.abspath(__file__))
B = "==BOUNDARY_{}=="


def b64(s):
    return "\n".join(textwrap.wrap(base64.b64encode(s.encode()).decode(), 76))


def write(name, raw):
    with open(os.path.join(OUT, name), "w", newline="\r\n") as fh:
        fh.write(textwrap.dedent(raw).lstrip())
    print("wrote", name)


# --------------------------------------------------------------------------
# 01 - legitimate internal IT newsletter (the control sample)
# --------------------------------------------------------------------------
write("01_legit_it_newsletter.eml", f"""
Return-Path: <bounces@northbridge.example>
Received: from mx1.northbridge.example (mx1.northbridge.example [10.20.0.5])
	by mbx01.northbridge.example (Postfix) with ESMTPS id 4Q7XkR
	for <j.afriyie@northbridge.example>; Fri, 20 Nov 2026 14:02:11 +0000 (UTC)
Received: from mail-out.northbridge.example (mail-out.northbridge.example [192.0.2.25])
	by mx1.northbridge.example (Postfix) with ESMTPS id 9F2A1C
	for <j.afriyie@northbridge.example>; Fri, 20 Nov 2026 14:02:09 +0000 (UTC)
Authentication-Results: mx1.northbridge.example;
	spf=pass smtp.mailfrom=bounces@northbridge.example;
	dkim=pass header.d=northbridge.example header.s=sel2026;
	dmarc=pass (p=reject) header.from=northbridge.example
DKIM-Signature: v=1; a=rsa-sha256; d=northbridge.example; s=sel2026; h=from:to:subject:date; bh=lab+placeholder+bodyhash=; b=lab+placeholder+signature=
From: Northbridge IT <it-news@northbridge.example>
To: All Staff <all-staff@northbridge.example>
Subject: IT Newsletter - November: MFA app update and holiday support hours
Date: Fri, 20 Nov 2026 14:02:05 +0000
Message-ID: <20261120140205.7731@mail-out.northbridge.example>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="{B.format(1)}"

--{B.format(1)}
Content-Type: text/plain; charset="utf-8"

Hi everyone,

Two quick updates from IT this month:

1. The authenticator app is getting an update next week. You don't need to do
   anything; it updates automatically.
2. Holiday support hours are posted on the intranet:
   https://intranet.northbridge.example/it/holiday-hours

As always, IT will never ask for your password by email. Report anything
suspicious with the "Report Phish" button.

Northbridge IT

--{B.format(1)}
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Hi everyone,</p>
<p>Two quick updates from IT this month:</p>
<ol><li>The authenticator app is getting an update next week. You don't need to do anything.</li>
<li>Holiday support hours are posted on the intranet:
<a href="https://intranet.northbridge.example/it/holiday-hours">https://intranet.northbridge.example/it/holiday-hours</a></li></ol>
<p>As always, IT will never ask for your password by email. Report anything suspicious with the "Report Phish" button.</p>
<p>Northbridge IT</p>
</body></html>

--{B.format(1)}--
""")

# --------------------------------------------------------------------------
# 02 - CEO fraud / BEC: display-name spoof from free webmail, reply-to swap
# --------------------------------------------------------------------------
write("02_bec_ceo_gift_cards.eml", """
Return-Path: <dreeves.ceo.office@freemail.example>
Received: from mx1.northbridge.example (mx1.northbridge.example [10.20.0.5])
	by mbx01.northbridge.example (Postfix) with ESMTPS id 7H2LmQ
	for <m.okafor@northbridge.example>; Mon, 23 Nov 2026 08:14:52 +0000 (UTC)
Received: from out-17.smtp.freemail.example (out-17.smtp.freemail.example [198.51.100.17])
	by mx1.northbridge.example (Postfix) with ESMTPS id 2B8C4D
	for <m.okafor@northbridge.example>; Mon, 23 Nov 2026 08:14:50 +0000 (UTC)
Authentication-Results: mx1.northbridge.example;
	spf=pass smtp.mailfrom=dreeves.ceo.office@freemail.example;
	dkim=pass header.d=freemail.example header.s=fm1;
	dmarc=pass (p=none) header.from=freemail.example
DKIM-Signature: v=1; a=rsa-sha256; d=freemail.example; s=fm1; h=from:to:subject:date; bh=lab+placeholder=; b=lab+placeholder=
From: "Daniel Reeves - CEO" <dreeves.ceo.office@freemail.example>
Reply-To: "Daniel Reeves" <d.reeves.exec@mailbox-secure.test>
To: m.okafor@northbridge.example
Subject: Quick favor - confidential
Date: Mon, 23 Nov 2026 08:14:44 +0000
Message-ID: <CAF8x9Kq3=mN1@mail.freemail.example>
X-Mailer: freemail-webmail 4.2
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Hi Mary,

Are you at your desk? I'm in back-to-back board meetings and can't take calls.

I need you to purchase 8 gift cards ($500 each) for a client appreciation
gesture today. It's urgent and confidential, please don't mention it to
anyone until I announce it. Scratch the backs and send me photos of the codes
as soon as possible. I'll make sure you're reimbursed this afternoon.

Sent from my iPhone
Daniel Reeves
Chief Executive Officer
""")

# --------------------------------------------------------------------------
# 03 - credential phishing from a lookalike domain, link text != href
# --------------------------------------------------------------------------
write("03_lookalike_password_reset.eml", f"""
Return-Path: <helpdesk@northbridqe.example>
Received: from mx1.northbridge.example (mx1.northbridge.example [10.20.0.5])
	by mbx01.northbridge.example (Postfix) with ESMTPS id 1K9PqZ
	for <l.chen@northbridge.example>; Tue, 24 Nov 2026 16:41:30 +0000 (UTC)
Received: from vps-4471.cheaphost.test (vps-4471.cheaphost.test [203.0.113.71])
	by mx1.northbridge.example (Postfix) with ESMTP id 5C1E9A
	for <l.chen@northbridge.example>; Tue, 24 Nov 2026 16:41:28 +0000 (UTC)
Authentication-Results: mx1.northbridge.example;
	spf=pass smtp.mailfrom=helpdesk@northbridqe.example;
	dkim=none;
	dmarc=none header.from=northbridqe.example
From: IT Service Desk <helpdesk@northbridqe.example>
To: l.chen@northbridge.example
Subject: [ACTION REQUIRED] Your password expires in 2 hours
Date: Tue, 24 Nov 2026 16:41:21 +0000
Message-ID: <a81f0c2e9b@vps-4471.cheaphost.test>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="{B.format(3)}"

--{B.format(3)}
Content-Type: text/plain; charset="utf-8"

Your Northbridge account password expires in 2 hours. To avoid losing access
to email and files, verify your account immediately:
https://portal.northbridge.example/password/reset

IT Service Desk

--{B.format(3)}
Content-Type: text/html; charset="utf-8"

<html><body style="font-family:Segoe UI,Arial">
<p><b>Password expiry notice</b></p>
<p>Your Northbridge account password <b>expires in 2 hours</b>. To avoid losing access to email and files, verify your account immediately.</p>
<p><a href="https://northbridge-portal.example.login-verify.test/auth/?u=l.chen%40northbridge.example&amp;t=8f3a1c">https://portal.northbridge.example/password/reset</a></p>
<p style="color:#888;font-size:11px">Failure to verify will result in account suspension.</p>
<p>IT Service Desk</p>
</body></html>

--{B.format(3)}--
""")

# --------------------------------------------------------------------------
# 04 - exact-domain spoof (SPF/DMARC fail, p=none so it was delivered),
#      payroll lure through an open redirect
# --------------------------------------------------------------------------
write("04_spoofed_payroll_redirect.eml", f"""
Return-Path: <bounce-77213@mailer-x.test>
Received: from mx1.northbridge.example (mx1.northbridge.example [10.20.0.5])
	by mbx01.northbridge.example (Postfix) with ESMTPS id 3R5TyU
	for <r.garcia@northbridge.example>; Wed, 25 Nov 2026 11:07:19 +0000 (UTC)
Received: from unknown (HELO northbridge.example) ([203.0.113.88])
	by mx1.northbridge.example (Postfix) with ESMTP id 8D4F2B
	for <r.garcia@northbridge.example>; Wed, 25 Nov 2026 11:07:17 +0000 (UTC)
Received: from localhost (localhost [127.0.0.1])
	by bulk-sender-02.mailer-x.test with SMTP id q9Lx
	; Wed, 25 Nov 2026 07:52:03 +0000
Authentication-Results: mx1.northbridge.example;
	spf=fail (sender IP is 203.0.113.88) smtp.mailfrom=bounce-77213@mailer-x.test;
	dkim=none (message not signed);
	dmarc=fail action=none (p=none) header.from=northbridge.example
Received-SPF: fail (mx1.northbridge.example: domain of mailer-x.test does not designate 203.0.113.88 as permitted sender)
From: Northbridge Payroll <payroll@northbridge.example>
To: r.garcia@northbridge.example
Subject: Your November payslip is ready - review salary adjustment
Date: Wed, 25 Nov 2026 07:52:01 +0000
Message-ID: <77213.1732521121@bulk-sender-02.mailer-x.test>
X-Priority: 1 (Highest)
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="{B.format(4)}"

--{B.format(4)}
Content-Type: text/plain; charset="utf-8"

Your November payslip includes a salary adjustment. Review and confirm your
direct deposit details before Friday to avoid a delay in payment.

View payslip: https://track.mailer-x.test/r?u=https%3A%2F%2Fpayroll-northbridge.example.secure-hr.test%2Flogin

Northbridge Payroll

--{B.format(4)}
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Your November payslip includes a <b>salary adjustment</b>.</p>
<p>Review and confirm your direct deposit details before Friday to avoid a delay in payment.</p>
<p><a href="https://track.mailer-x.test/r?u=https%3A%2F%2Fpayroll-northbridge.example.secure-hr.test%2Flogin">View payslip</a></p>
<p>Northbridge Payroll</p>
</body></html>

--{B.format(4)}--
""")

# --------------------------------------------------------------------------
# 05 - Microsoft 365 voicemail lure: HTML attachment with an inert fake
#      login form (credential harvesting via local HTML), punycode link
# --------------------------------------------------------------------------
html_attachment = """<!DOCTYPE html>
<html><head><title>Voicemail</title></head>
<body>
<!-- LAB SAMPLE: inert credential-harvesting page. The form action points to
     an RFC 5737 documentation address and the script only decodes a string. -->
<h3>Sign in to play your voicemail</h3>
<form method="POST" action="https://198.51.100.45/vm/collect.php">
  <input type="email" name="login" value="h.kim@northbridge.example">
  <input type="password" name="passwd" placeholder="Password">
  <button type="submit">Sign in</button>
</form>
<script>
  // typical obfuscation pattern: payload hidden in base64 and decoded at runtime
  var p = atob("TEFCIFNBTVBMRTogdGhpcyBzdHJpbmcgaXMgaGFybWxlc3M=");
  document.title = "Voicemail";
</script>
</body></html>
"""
write("05_m365_voicemail_html_attachment.eml", f"""
Return-Path: <no-reply@m365-secure-notice.test>
Received: from mx1.northbridge.example (mx1.northbridge.example [10.20.0.5])
	by mbx01.northbridge.example (Postfix) with ESMTPS id 6W2ErT
	for <h.kim@northbridge.example>; Thu, 26 Nov 2026 09:30:44 +0000 (UTC)
Received: from mail.m365-secure-notice.test (mail.m365-secure-notice.test [198.51.100.45])
	by mx1.northbridge.example (Postfix) with ESMTPS id 4A7B9C
	for <h.kim@northbridge.example>; Thu, 26 Nov 2026 09:30:41 +0000 (UTC)
Authentication-Results: mx1.northbridge.example;
	spf=softfail smtp.mailfrom=no-reply@m365-secure-notice.test;
	dkim=fail (signature did not verify) header.d=m365-secure-notice.test;
	dmarc=fail (p=quarantine) header.from=m365-secure-notice.test
From: "Microsoft 365 Voicemail" <no-reply@m365-secure-notice.test>
To: h.kim@northbridge.example
Subject: New voicemail from +1 (540) 555-0142 - 00:47 duration
Date: Thu, 26 Nov 2026 09:30:37 +0000
Message-ID: <vm-0412-8823@m365-secure-notice.test>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="{B.format(5)}"

--{B.format(5)}
Content-Type: text/html; charset="utf-8"

<html><body style="font-family:Segoe UI,Arial">
<p>You received a new voicemail.</p>
<table><tr><td>From:</td><td>+1 (540) 555-0142</td></tr><tr><td>Length:</td><td>00:47</td></tr></table>
<p>Open the attached audio file to listen, or <a href="https://xn--mcrosoft-voicemail-6pb.test/play?id=0412">play it online</a>.</p>
<p>Microsoft 365</p>
</body></html>

--{B.format(5)}
Content-Type: text/html; name="Voicemail_0412.wav.htm"
Content-Disposition: attachment; filename="Voicemail_0412.wav.htm"
Content-Transfer-Encoding: base64

{b64(html_attachment)}

--{B.format(5)}--
""")

# --------------------------------------------------------------------------
# 06 - fake invoice with a macro-enabled document claiming to be a PDF
# --------------------------------------------------------------------------
fake_docm = ("LAB SAMPLE - harmless placeholder. A real lure would be a macro-enabled "
             "Word document. This file contains no macros and is not a valid Office file.\n")
write("06_invoice_macro_attachment.eml", f"""
Return-Path: <accounts@globalfreight-invoices.test>
Received: from mx1.northbridge.example (mx1.northbridge.example [10.20.0.5])
	by mbx01.northbridge.example (Postfix) with ESMTPS id 9Y4UiO
	for <ap@northbridge.example>; Fri, 27 Nov 2026 13:22:08 +0000 (UTC)
Received: from mail.globalfreight-invoices.test (unknown [203.0.113.150])
	by mx1.northbridge.example (Postfix) with ESMTP id 1F6E3D
	for <ap@northbridge.example>; Fri, 27 Nov 2026 13:22:06 +0000 (UTC)
Authentication-Results: mx1.northbridge.example;
	spf=neutral smtp.mailfrom=accounts@globalfreight-invoices.test;
	dkim=none;
	dmarc=none header.from=globalfreight-invoices.test
From: "Global Freight Accounts" <accounts@globalfreight-invoices.test>
To: ap@northbridge.example
Subject: OVERDUE: Invoice INV-88213 - final notice before collections
Date: Fri, 27 Nov 2026 13:21:59 +0000
Message-ID: <inv88213.20261127@globalfreight-invoices.test>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="{B.format(6)}"

--{B.format(6)}
Content-Type: text/plain; charset="utf-8"

Dear Accounts Payable,

Invoice INV-88213 for $18,940.00 is now 45 days overdue. Please review the
attached invoice and remit payment today to avoid referral to collections.

If the document displays "Protected View", click "Enable Content" to view
the invoice correctly.

Regards,
Global Freight Accounts Receivable

--{B.format(6)}
Content-Type: application/pdf; name="INV-88213.pdf.docm"
Content-Disposition: attachment; filename="INV-88213.pdf.docm"
Content-Transfer-Encoding: base64

{b64(fake_docm)}

--{B.format(6)}--
""")

# --------------------------------------------------------------------------
# 07 - vendor email compromise: real vendor account, all auth passes,
#      banking-change request + URL with @ userinfo trick to an IP
# --------------------------------------------------------------------------
write("07_vendor_compromise_bank_change.eml", f"""
Return-Path: <s.whitfield@atlas-packaging.example>
Received: from mx1.northbridge.example (mx1.northbridge.example [10.20.0.5])
	by mbx01.northbridge.example (Postfix) with ESMTPS id 2P8AsD
	for <ap@northbridge.example>; Sat, 28 Nov 2026 02:47:15 +0000 (UTC)
Received: from mail.atlas-packaging.example (mail.atlas-packaging.example [192.0.2.80])
	by mx1.northbridge.example (Postfix) with ESMTPS id 7G3H5J
	for <ap@northbridge.example>; Sat, 28 Nov 2026 02:47:13 +0000 (UTC)
Authentication-Results: mx1.northbridge.example;
	spf=pass smtp.mailfrom=s.whitfield@atlas-packaging.example;
	dkim=pass header.d=atlas-packaging.example header.s=default;
	dmarc=pass (p=reject) header.from=atlas-packaging.example
DKIM-Signature: v=1; a=rsa-sha256; d=atlas-packaging.example; s=default; h=from:to:subject:date; bh=lab+placeholder=; b=lab+placeholder=
From: Sarah Whitfield <s.whitfield@atlas-packaging.example>
Reply-To: Sarah Whitfield <s.whitfield@atlas-packaqing.example>
To: ap@northbridge.example
Subject: RE: PO-4471 - updated remittance details
In-Reply-To: <po4471.thread.3@northbridge.example>
References: <po4471.thread.1@atlas-packaging.example> <po4471.thread.3@northbridge.example>
Date: Sat, 28 Nov 2026 02:47:09 +0000
Message-ID: <aw-20261128-0247@atlas-packaging.example>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="{B.format(7)}"

--{B.format(7)}
Content-Type: text/plain; charset="utf-8"

Hi team,

Following our audit, our bank details have changed effective immediately.
Please update our remittance information before processing payment for
PO-4471 and the outstanding balance. The signed bank letter is on our
secure portal:

https://docs.atlas-packaging.example@203.0.113.90/secure/bank-letter

Please confirm once updated. I'm travelling, so email is the best way to reach me.

Thanks,
Sarah Whitfield
Accounts Receivable, Atlas Packaging

--{B.format(7)}
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Hi team,</p>
<p>Following our audit, our bank details have changed effective immediately. Please update our remittance information before processing payment for PO-4471 and the outstanding balance. The signed bank letter is on our secure portal:</p>
<p><a href="https://docs.atlas-packaging.example@203.0.113.90/secure/bank-letter">https://docs.atlas-packaging.example/secure/bank-letter</a></p>
<p>Please confirm once updated. I'm travelling, so email is the best way to reach me.</p>
<p>Thanks,<br>Sarah Whitfield<br>Accounts Receivable, Atlas Packaging</p>
</body></html>

--{B.format(7)}--
""")
