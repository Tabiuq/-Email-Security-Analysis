"""Regression tests: each sample must get the right verdict and its key findings.
Run: python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "analyzer"))
from email_analyzer import Analysis, defang, levenshtein, lookalike_of  # noqa: E402

EXPECTED = {
    "01_legit_it_newsletter.eml": ("CLEAN", {"AUTH-PASS"}),
    "02_bec_ceo_gift_cards.eml": ("MALICIOUS", {"SPOOF-EXEC", "ALIGN-REPLYTO", "BEC-PATTERN", "SENDER-FREEMAIL"}),
    "03_lookalike_password_reset.eml": ("MALICIOUS", {"SPOOF-LOOKALIKE", "URL-MISMATCH", "URL-BRANDSUB", "URL-PREFILL"}),
    "04_spoofed_payroll_redirect.eml": ("MALICIOUS", {"AUTH-SPF", "AUTH-DMARC", "HDR-HELO", "URL-REDIRECT", "ALIGN-RETURNPATH"}),
    "05_m365_voicemail_html_attachment.eml": ("MALICIOUS", {"SPOOF-BRAND", "ATT-HTMLFORM", "ATT-DOUBLEEXT", "ATT-OBFUSCATION", "URL-PUNYCODE"}),
    "06_invoice_macro_attachment.eml": ("MALICIOUS", {"ATT-MACRO", "ATT-DOUBLEEXT", "ATT-MIMEMISMATCH", "CONTENT-MACRO_LURE"}),
    "07_vendor_compromise_bank_change.eml": ("MALICIOUS", {"AUTH-PASS", "URL-USERINFO", "ALIGN-REPLYTO", "BEC-THREAD", "BEC-BANKCHANGE"}),
}


class TestSamples(unittest.TestCase):
    def test_samples(self):
        for name, (verdict, must_have) in EXPECTED.items():
            with self.subTest(sample=name):
                d = Analysis(os.path.join(ROOT, "samples", name)).run().to_dict()
                ids = {f["id"] for f in d["findings"]}
                self.assertEqual(d["verdict"], verdict, f"{name}: score {d['score']}, findings {sorted(ids)}")
                self.assertTrue(must_have <= ids, f"{name} missing {sorted(must_have - ids)}")

    def test_legit_has_no_spoofing_or_url_findings(self):
        d = Analysis(os.path.join(ROOT, "samples", "01_legit_it_newsletter.eml")).run().to_dict()
        self.assertFalse([f for f in d["findings"] if f["category"] in ("spoofing", "url", "attachment", "impersonation")])


class TestHelpers(unittest.TestCase):
    def test_lookalikes(self):
        self.assertEqual(lookalike_of("northbridqe.example"), "northbridge.example")
        self.assertEqual(lookalike_of("n0rthbridge.example"), "northbridge.example")
        self.assertEqual(lookalike_of("rnicrosoft.com"), "microsoft.com")
        self.assertIsNone(lookalike_of("northbridge.example"))
        self.assertIsNone(lookalike_of("unrelated-company.test"))

    def test_levenshtein(self):
        self.assertEqual(levenshtein("paypal", "paypa1"), 1)

    def test_defang(self):
        self.assertEqual(defang("https://evil.test/x"), "hxxps[://]evil[.]test/x")


if __name__ == "__main__":
    unittest.main()
