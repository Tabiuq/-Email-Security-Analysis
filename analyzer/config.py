"""Analyzer configuration. Edit these lists for your own organisation."""

# Your organisation's domains (exact match = internal sender)
INTERNAL_DOMAINS = {"northbridge.example"}

# Known partners/vendors whose domains attackers like to imitate
PARTNER_DOMAINS = {"atlas-packaging.example", "globalfreight.example"}

# Frequently impersonated brands: domain -> names that appear in lures
BRANDS = {
    "microsoft.com": ["microsoft", "office 365", "microsoft 365", "outlook", "onedrive", "sharepoint", "teams"],
    "docusign.com": ["docusign"],
    "paypal.com": ["paypal"],
    "dhl.com": ["dhl"],
    "adobe.com": ["adobe"],
}

FREEMAIL_DOMAINS = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "aol.com", "proton.me",
                    "icloud.com", "gmx.com", "mail.com", "freemail.example"}

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}

SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "work", "rest", "cam", "icu"}

EXEC_TITLES = ["ceo", "cfo", "coo", "cto", "president", "chief", "director", "chairman", "vp ", "vice president"]
ROLE_NAMES = ["it service desk", "help desk", "helpdesk", "it support", "payroll", "hr ", "human resources",
              "security team", "administrator", "accounts payable", "it department"]

RISKY_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk",
    "iso", "img", "vhd", "msi", "jar", "docm", "xlsm", "pptm", "dotm", "xlam", "one", "html", "htm",
    "shtml", "svg", "xll",
}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}

# Phrases are matched case-insensitively against the plain-text and HTML body
KEYWORDS = {
    "urgency": ["urgent", "immediately", "as soon as possible", "asap", "expires in", "within 24 hours",
                "final notice", "today", "right away", "act now", "before friday", "avoid", "suspension", "suspended"],
    "secrecy": ["confidential", "don't mention", "do not mention", "keep this between", "can't take calls",
                "cannot take calls", "in a meeting", "board meeting", "travelling", "traveling"],
    "financial": ["gift card", "wire transfer", "bank details", "banking details", "remittance", "direct deposit",
                  "payment", "invoice", "overdue", "payslip", "salary", "account number", "routing number"],
    "credential": ["verify your account", "password", "sign in", "log in", "login", "confirm your", "credentials",
                   "re-authenticate", "mailbox"],
    "macro_lure": ["enable content", "enable editing", "enable macros", "protected view"],
}

# Score at or above which a message gets each verdict
VERDICT_THRESHOLDS = {"MALICIOUS": 50, "SUSPICIOUS": 20}
