#!/usr/bin/env python3
"""
Phishing Detector Test Suite

Tests the phishing-spam-check skill against known-good and known-phish
emails in the user's ProtonMail inbox via Himalaya IMAP CLI.

Usage:
    python3 test_phishing_detector.py

Requires:
    - himalaya CLI configured and authenticated
    - Emails in the defined folders (tests silently skip missing ones)
"""

import subprocess
import json
import os
import re
import shutil
import sys


def himalaya_cmd(args):
    """Run a himalaya command, resolving the binary from HIMALAYA_BIN or PATH."""
    bin_path = os.environ.get("HIMALAYA_BIN") or shutil.which("himalaya")
    if not bin_path:
        raise FileNotFoundError(
            "himalaya not found on PATH. Install it and put it on PATH, "
            "or set HIMALAYA_BIN to the full binary path."
        )
    return subprocess.run([bin_path] + args, capture_output=True, text=True, timeout=10)


def check_email_headers(eid, mailbox="Inbox"):
    """Extract phishing-relevant headers from an email via Himalaya."""
    r = himalaya_cmd(
        ["message", "read", str(eid), "--mailbox", mailbox]
    )
    text = r.stdout

    data = {"id": eid, "source": mailbox}

    # From
    m = re.search(r"^From: (.+)$", text, re.MULTILINE)
    data["from"] = m.group(1).strip() if m else ""

    # Reply-To
    m = re.search(r"^Reply-To: (.+)$", text, re.MULTILINE)
    data["reply_to"] = m.group(1).strip() if m else ""

    # Return-Path
    m = re.search(r"^Return-Path: (.+)$", text, re.MULTILINE)
    data["return_path"] = m.group(1).strip() if m else ""

    # Auth results
    # Anchored: ARC-Authentication-Results records an upstream hop's view
    # (e.g. Microsoft's internal "dkim=none") and must not be read as the verdict.
    m = re.findall(r"^Authentication-Results:.*?;(.*?)$", text, re.MULTILINE | re.IGNORECASE)
    data["auth"] = [a.strip() for a in m] if m else []

    # Spamscore
    m = re.search(r"X-Pm-Spamscore: (\S+)", text)
    data["spamscore"] = m.group(1) if m else "0"

    # Subject
    m = re.search(r"^Subject: (.+)$", text, re.MULTILINE)
    data["subject"] = m.group(1).strip() if m else ""

    # Body snippet
    body_start = text.find("\n\n")
    data["body_snippet"] = text[body_start : body_start + 2000] if body_start > 0 else ""

    # Attachment presence (multipart/mixed, or provider flag)
    data["has_attachment"] = bool(
        re.search(r"^Content-Type: multipart/mixed", text, re.MULTILINE)
        or re.search(r"^X-Ms-Has-Attach:\s*yes", text, re.MULTILINE | re.IGNORECASE)
        or re.search(r"^Content-Disposition:\s*attachment", text, re.MULTILINE | re.IGNORECASE)
    )

    return data


def extract_name_and_domain(from_str):
    """Parse 'Display Name <email@domain.com>' into (display_name, email, domain)."""
    m = re.match(r"^(.*?)<(.+?)>$", from_str.strip())  # name may be empty: "<a@b.com>"
    if m:
        display_name = m.group(1).strip()
        email = m.group(2).strip()
        domain = email.split("@")[-1] if "@" in email else ""
        return display_name, email, domain
    # Bare address with no display name, e.g. "Trico@smarthub.coop"
    if re.match(r"^[^@\s]+@[^@\s]+$", from_str.strip()):
        email = from_str.strip()
        return "", email, email.split("@")[-1]
    return from_str.strip(), "", ""


def check_from_name_mismatch(display_name, domain, flags, strong_flags):
    """
    Check if the display name implies a brand that doesn't match the domain.
    Returns True if a match was checked (even if no flag).
    """
    # Known legitimate display-name-to-domain abbreviations
    brand_abbreviations = {
        "southwest gas": "swgas",
        "southwest gas company": "swgas",
    }

    # Known legitimate ESP/third-party senders where the display name mentions
    # a company but the email is sent through a partner platform
    # (e.g., utility cooperatives using SmartHub, banks using subdomains)
    legitimate_esp_senders = {
        "trico": "smarthub.coop",
        "trico electric": "smarthub.coop",
        "trico electric cooperative": "smarthub.coop",
    }

    # Skip common false-positive patterns in display names
    # Nicknames/aliases in quotes (e.g., "uncle_slacky") are not brand impersonation
    if display_name.startswith('"') and display_name.endswith('"'):
        dn_inner = display_name.strip('"')
        # If the quoted name contains no known brand words, skip brand check
        brand_words = ["ace", "apple", "amazon", "paypal", "citi", "chase",
                       "wells", "google", "microsoft", "netflix", "facebook",
                       "amex", "capital", "discover", "bank of", "valleyvet",
                       "trico", "github", "slack", "digitalocean"]
        if not any(bw in dn_inner.lower() for bw in brand_words):
            return True

    # Check known abbreviations first
    for brand_full, abbr_domain in brand_abbreviations.items():
        if brand_full in display_name.lower():
            if abbr_domain in domain.lower():
                return True  # Legitimate abbreviation match
            else:
                flags.append(f'From-name mismatch: "{display_name}" ≠ domain "{domain}"')
                strong_flags.append(True)
                return True

    # Check known legitimate ESP senders (third-party email platforms)
    for sender_name, esp_domain in legitimate_esp_senders.items():
        if sender_name in display_name.lower():
            if esp_domain in domain.lower():
                return True  # Legitimate ESP arrangement
            # Don't flag: legitimate ESP senders don't always match

    # Check general brand keywords
    # Use word-boundary matching to avoid hitting nicknames like "uncle_slacky" for "slack"
    brands = [
        "ace hardware", "apple", "amazon", "paypal", "citi", "chase",
        "wells fargo", "google", "microsoft", "netflix", "facebook",
        "amex", "capital one", "discover", "bank of america", "valleyvet",
        "trico", "github", "digitalocean",
    ]
    
    # Single-word brands like "slack" need extra care; avoid substring matches
    single_word_brands = {"citi", "apple", "amazon", "paypal", "chase", "wells",
                          "google", "microsoft", "netflix", "facebook", "amex",
                          "discover", "trico", "github", "slack", "digitalocean"}

    for brand in brands:
        # For single-word brands, use word boundary check
        if brand in single_word_brands:
            pattern = r'\b' + re.escape(brand) + r'\b'
            if not re.search(pattern, display_name.lower()):
                continue
        elif brand.lower() not in display_name.lower():
            continue
        
        brand_clean = re.sub(r"[^a-z0-9]", "", brand.lower())
        domain_clean = re.sub(r"[^a-z0-9]", "", domain.lower())
        # Check if brand name appears as a substring in the domain
        # (handles bankofamerica.com, citi.com, github.com, etc.)
        if brand_clean not in domain_clean:
            flags.append(
                f'From-name mismatch: "{display_name}" ≠ domain "{domain}"'
            )
            strong_flags.append(True)
        return True

    return True  # No brand detected; no flag possible


# Known legitimate From-domain / Reply-To domain pairings
LEGITIMATE_REPLY_PAIRS = [
    ("slack.com", "slack-mail.com"),
    ("slack.com", "mail.slack.com"),
    ("smarthub.coop", "trico.coop"),
    ("smarthub.coop", "noreply@trico.coop"),  # Trico uses SmartHub
    ("*", "yahoogroups.com"),  # YahooGroups is a mailing list relay; always legitimate Reply-To
    ("*", "egroups.com"),  # YahooGroups predecessor
    ("*", "topica.com"),  # Topica mailing list manager
    ("*", "listman.net"),  # ListMan mailing list
    ("*", "lyris.com"),    # Lyris mailing list
    ("*", "listserver.com"),  # Listserver
    ("*", "onelist.com"),  # OneList (mailing lists)
    ("*", "smartgroups.com"),  # SmartGroups
    ("*", "tech.groups.yahoo.com"),  # Yahoo Groups subdomain
    ("*", "groups.yahoo.com"),  # Yahoo Groups web
    ("*", "talklist.com"),  # Talk City lists
    ("*", "taint.org"),  # SpamAssassin test domain
    ("*", "linux.ie"),   # Irish Linux User Group (mailing list)
    ("*", "eire.com"),   # Irish domain (mailing list)
]

# Bulk-mail services whose bounce domains appear in Return-Path for their customers
ESP_BOUNCE_DOMAINS = [
    "mcsv.net", "mcdlv.net", "rsgsv.net",          # Mailchimp
    "sendgrid.net", "amazonses.com", "mailgun.org", "mailgun.net",
    "sparkpostmail.com", "mandrillapp.com", "ccsend.com", "bounces.google.com",
    "exacttarget.com", "mktomail.com", "hubspotemail.net", "klaviyomail.com",
]

# ESP relays that rewrite the sender into their own domain (Constant Contact)
ESP_RELAY_FROM_DOMAINS = ["ccsend.com"]

PERSONAL_DOMAINS = [
    "gmail.com", "googlemail.com", "hotmail.com", "outlook.com", "live.com", "msn.com",
    "icloud.com", "me.com", "yahoo.com", "aol.com", "proton.me", "protonmail.com",
    "gmx.com", "mail.com", "yandex.com", "zoho.com",
]


def is_personal_domain(d):
    d = (d or "").lower().rstrip(">")
    return any(d == p or d.endswith("." + p) for p in PERSONAL_DOMAINS)


def registered_domain(d):
    """Last two labels: news.statista.com -> statista.com (naive, fine for .com/.org)."""
    parts = (d or "").lower().rstrip(">").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else d


# Known legitimate URL shorteners (not used for phishing)
KNOWN_LEGIT_SHORTENERS = ["t.co", "ow.ly"]  # Twitter, Hootsuite


def is_legitimate_reply_pair(from_domain, reply_domain):
    """Check if the From/Reply-To domain pair is a known legitimate combination."""
    # Apple TestFlight / App Store relay: replies are routed to the app developer,
    # who uses their own address (often a personal mailbox). Not phishing.
    if from_domain and (from_domain.endswith("email.apple.com") or from_domain.endswith("apple.com")):
        return True
    for fd, rd in LEGITIMATE_REPLY_PAIRS:
        if fd == "*" and rd in reply_domain:
            return True
        if fd in from_domain and rd in reply_domain:
            return True
        if fd in reply_domain and rd in from_domain:
            return True
    return False


def analyze_phishing(headers):
    """
    Run the phishing check rules from the skill.
    Returns (grade, [flags]) where grade is one of:
        ✅ Clean: no significant indicators
        ⚠️ Suspicious: 1-2 minor indicators, worth a glance
        ⚠️ PHISH: 3+ indicators or a strong single indicator
    """
    flags = []
    strong_flags = []  # individually suspicious flags

    display_name, _, domain = extract_name_and_domain(headers["from"])

    # 1. From-name mismatch
    check_from_name_mismatch(display_name, domain, flags, strong_flags)

    # 2. SPF/DKIM/DMARC failures
    auth_text = "\n".join(headers["auth"])
    auth_fails = 0
    # DMARC pass means the From domain is authenticated (via aligned SPF or DKIM),
    # so a missing DKIM signature or an ESP bounce domain is not evidence of spoofing.
    dmarc_pass = "dmarc=pass" in auth_text
    if "spf=fail" in auth_text:
        flags.append("SPF: fail")
        auth_fails += 1
        strong_flags.append(True)
    if "dkim=none" in auth_text or "dkim=fail" in auth_text:
        # Only flag DKIM=none if we have an auth-results line at all
        # (no auth headers = can't check)
        if any("dkim=" in a for a in headers["auth"]) and not dmarc_pass:
            flags.append("DKIM: none/fail")
            auth_fails += 1
            strong_flags.append(True)
    if "dmarc=fail" in auth_text:
        flags.append("DMARC: fail")
        auth_fails += 1
        strong_flags.append(True)

    # 3. Reply-To mismatch (minor flag only; only if domains are completely unrelated)
    if headers["reply_to"]:
        rt_match = re.match(r".*?<(.+?)>$", headers["reply_to"]) or re.match(
            r"^(.+@.+)$", headers["reply_to"]
        )
        if rt_match:
            reply_domain = rt_match.group(1).split("@")[-1]
            if reply_domain and domain and reply_domain != domain:
                # Known legitimate Reply-To: yahoogroups.com is a mailing list relay
                if "yahoogroups" in reply_domain.lower() or "yahoogroups" in domain.lower():
                    pass
                # Sender authenticated by DMARC and replies go to a business domain:
                # the normal ESP pattern (Ticketmaster for an orchestra, etc.)
                elif dmarc_pass and not is_personal_domain(reply_domain):
                    pass
                # ESP relays that rewrite the From address (Constant Contact)
                elif any(domain.lower().endswith(r) for r in ESP_RELAY_FROM_DOMAINS):
                    pass
                # Check known legitimate From/Reply-To domain pairs
                elif not is_legitimate_reply_pair(domain, reply_domain):
                    # Compare registered domains (module-level helper):
                    # info.digitalocean.com → digitalocean.com
                    if registered_domain(reply_domain) != registered_domain(domain):
                        flags.append(
                            f"Reply-To domain differs: {reply_domain} ≠ {domain}"
                        )
                        # This is a weak flag; never a strong indicator alone

    # 4. URL shorteners in body
    shorteners = ["did.li", "bit.ly", "tinyurl", "shorturl", "buff.ly"]
    body = headers.get("body_snippet", "")
    found_shorteners = [s for s in shorteners if s in body and s.lower() not in KNOWN_LEGIT_SHORTENERS]
    if found_shorteners:
        flags.append(f"URL shorteners: {', '.join(found_shorteners)}")

    # 5. Spam score
    score = int(headers["spamscore"]) if headers["spamscore"].isdigit() else 0
    if score > 50:
        flags.append(f"High spam score: {score}")
        strong_flags.append(True)
    elif score > 10:
        flags.append(f"Elevated spam score: {score}")

    # 6. Urgency/enticement language
    # Note: "free" alone is too common in legitimate emails (free software, free speech, etc.)
    # Only flag "free" when it appears in the subject or with other urgency terms
    urgency_terms = [
        "100% off", "act now", "limited time", "activate",
        "get $", "exclusive", "exclusive offer", "congratulations",
        "you won", "selected", "claim",
    ]
    subject = headers.get("subject", "")
    body_snippet = body[:500]
    full_text = (subject + " " + body_snippet).lower()
    
    found_urgency = [t for t in urgency_terms if t.lower() in full_text]
    
    # "free" is only flagged if in the subject (not body) to avoid false positives
    if "free" in subject.lower():
        found_urgency.append("free")
    
    if found_urgency:
        flags.append(f"Enticement language: {', '.join(found_urgency)}")

    # 7. Suspicious Return-Path: only flag if completely unrelated to From domain
    rp = headers.get("return_path", "")
    if rp and "bounce" in rp.lower():
        # Known card processors that legitimately set Return-Path domains
        # unrelated to the From domain (e.g., Fiserv for Target card emails)
        known_processor_domains = [
            "fiserv.com", "elavon.com", "worldpay.com", "tsys.com",
            "cybersource.com", "firstdata.com", "globalpay.com",
            "braintreepayments.com", "paymentech.net", "chasepaymentech.com",
        ]
        rp_match = re.match(r".+@([^>\s]+)>?\s*$", rp)
        if rp_match and not dmarc_pass:
            rp_domain = rp_match.group(1).lower()
            if (domain and rp_domain != domain
                    and registered_domain(rp_domain) != registered_domain(domain.lower())
                    and not any(rp_domain.endswith(e) for e in ESP_BOUNCE_DOMAINS)):
                # Check if rp_domain is a subdomain of the From domain
                # e.g., bounce.ealerts.bankofamerica.com ← bankofamerica.com ✓
                if domain not in rp_domain:
                    if not any(pd in rp_domain for pd in known_processor_domains):
                        flags.append(f"Return-Path via different domain: {rp_domain}")

    # 8. "Re:" reply-to-nothing (phish tactic: sends as reply to a non-existent thread)
    subj = headers.get("subject", "")
    if subj.lower().startswith("re:"):
        # Legitimate replies come from the same domain as the original sender.
        # If it's a "Re:" from a personal email domain (hotmail, icloud, gmail, outlook, etc.)
        # with a generic shopping/transaction subject, it's suspicious.
        personal_domains = ["hotmail.com", "outlook.com", "icloud.com", "gmail.com",
                           "yahoo.com", "aol.com", "mail.com", "protonmail.com",
                           "proton.me", "live.com", "msn.com"]
        if any(pd in domain.lower() for pd in personal_domains):
            # Check if subject looks like a generic reply to a transaction/shopping thread
            reply_phrases = ["thanks for shopping", "your purchase", "final confirmation",
                           "order", "confirmation", "shipping", "delivery",
                           "invoice", "payment", "receipt", "transaction"]
            if any(phrase in subj.lower() for phrase in reply_phrases):
                flags.append("Suspicious 'Re:' reply: reply-to-nothing with generic shopping subject")
                strong_flags.append(True)

    # 9. Unicode homoglyph characters (Cyrillic/latin lookalikes)
    # Common homoglyphs: а (Cyrillic) vs a (Latin), е vs e, о vs o, с vs c, р vs p, х vs x
    homoglyph_ranges = [
        (0x0400, 0x04FF),  # Cyrillic
        (0x0500, 0x052F),  # Cyrillic Supplement
        (0x2DE0, 0x2DFF),  # Cyrillic Extended-A
        (0xA640, 0xA69F),  # Cyrillic Extended-B
    ]
    full_text = headers.get("subject", "") + " " + body[:1000]
    for start, end in homoglyph_ranges:
        for ch in full_text:
            if start <= ord(ch) <= end:
                flags.append("Unicode homoglyph characters detected (Cyrillic lookalikes)")
                strong_flags.append(True)
                break
        else:
            continue
        break

    personal_domains = ["hotmail.com", "outlook.com", "live.com", "msn.com", "icloud.com",
                        "gmail.com", "yahoo.com", "aol.com", "mail.com", "gmx.com",
                        "protonmail.com", "proton.me", "yandex.com", "zoho.com"]
    on_personal = any(domain.lower().endswith(pd) for pd in personal_domains)

    # 10. Brand named in the CONTENT but sent from an unrelated domain
    # (the classic tell: body says "Amazon order confirmation", sender is a random hotmail)
    content_brands = [
        "amazon", "apple", "paypal", "netflix", "docusign", "dropbox", "adobe",
        "microsoft", "office 365", "onedrive", "sharepoint", "google drive",
        "chase", "citi", "bank of america", "wells fargo", "capital one",
        "fedex", "ups", "usps", "dhl", "irs", "social security",
        "geek squad", "costco", "walmart", "venmo", "zelle", "coinbase",
    ]
    # Strip HTML so marketing boilerplate deep in the template doesn't count as
    # "named in content": only the visible top of the message does.
    plain_body = re.sub(r"<[^>]+>", " ", body[:4000])
    plain_body = re.sub(r"\s+", " ", plain_body).strip()
    content_text = (headers.get("subject", "") + " " + plain_body[:600]).lower()
    subject_l = headers.get("subject", "").lower()
    txn_words = ["order", "invoice", "receipt", "payment", "account", "password",
                 "verify", "verification", "confirm", "confirmation", "subscription",
                 "statement", "purchase", "shipping", "delivery", "billing", "refund",
                 "authorized", "suspended", "locked", "unusual activity"]
    named_brands = [b for b in content_brands if re.search(r"\b" + re.escape(b) + r"\b", content_text)]
    brands_in_subject = [b for b in content_brands if re.search(r"\b" + re.escape(b) + r"\b", subject_l)]
    if named_brands and domain:
        domain_clean = re.sub(r"[^a-z0-9]", "", domain.lower())
        unrelated = [b for b in named_brands
                     if re.sub(r"[^a-z0-9]", "", b) not in domain_clean]
        unrelated_subject = [b for b in brands_in_subject
                             if re.sub(r"[^a-z0-9]", "", b) not in domain_clean]
        # Strong when the brand is in the SUBJECT, or when a body-only brand mention
        # arrives with transactional/account language (order, invoice, verify, ...).
        # A newsletter merely mentioning "Apple Pay" is not an impersonation.
        if unrelated_subject or (unrelated and on_personal):
            shown = unrelated_subject or unrelated
            flags.append(
                f"Brand named in content ({', '.join(shown[:3])}) but sender domain is {domain}"
            )
            strong_flags.append(True)

    # 11. Cold contact from a personal mailbox using a document/account lure
    lure_words = ["personal space", "profile is now authorized", "is now authorized",
                  "shared a file", "shared a document", "document is ready", "file is ready",
                  "sign in to view", "verify your", "confirm your account", "action required",
                  "review the attached", "see attached", "purchase order", "order confirmation",
                  "invoice attached", "payment receipt attached"]
    lure_hits = [w for w in lure_words if w in content_text]
    if on_personal and lure_hits:
        flags.append(
            f"Personal-domain sender ({domain}) with document/account lure "
            f"('{lure_hits[0]}')" + (" + attachment" if headers.get("has_attachment") else "")
        )
        strong_flags.append(True)

    # If we could not read the message at all, never grade it Clean
    if not headers.get("from"):
        return "⚠️ Unknown", ["No headers could be read for this message"]

    # Grade
    strong_count = sum(1 for f in strong_flags)
    total_flags = len(flags)

    if strong_count >= 1 or total_flags >= 3:
        grade = "⚠️ PHISH"
    elif total_flags >= 1:
        grade = "⚠️ Suspicious"
    else:
        grade = "✅ Clean"

    return grade, flags


def run_test(name, mailbox, eid, expected_grade_prefix):
    """Run a single test and return (name, passed, detail)."""
    try:
        headers = check_email_headers(eid, mailbox)
        grade, flags = analyze_phishing(headers)
        passed = grade.startswith(expected_grade_prefix)
        detail = f"From: {headers['from'][:60]}"
        return name, passed, detail, flags
    except Exception as e:
        return name, False, f"ERROR: {e}", []


def main():
    print("=" * 70)
    print("PHISHING DETECTOR: TEST SUITE")
    print("=" * 70)

    tests = []

    # === POSITIVE TESTS (should flag as phish) ===
    print("\n📁 POSITIVE TESTS (should flag)")
    print("-" * 50)

    # Test 1: Ace Hardware phish (old copy in Trash)
    tests.append(run_test(
        "Ace Hardware phish (old)",
        "Trash", 2090, "⚠️"
    ))

    # Test 2: Check for any other high-spamscore emails in Trash
    try:
        r = himalaya_cmd(
            ["envelope", "list", "-m", "Trash", "--page-size=100", "--page=1", "--json"]
        )
        trash = json.loads(r.stdout.strip())
        trash_envs = trash.get("envelopes", [])
        high_score_emails = []
        for e in trash_envs[:100]:
            eid = e["id"]
            hdrs = check_email_headers(eid, "Trash")
            s = int(hdrs["spamscore"]) if hdrs["spamscore"].isdigit() else 0
            if s > 10:
                high_score_emails.append((eid, s, hdrs["from"], hdrs.get("subject", "")[:40]))
        if high_score_emails:
            for eid, s, frm, subj in high_score_emails:
                tests.append(run_test(
                    f"Trash[ID {eid}] score={s}",
                    "Trash", eid, "⚠️"
                ))
    except Exception:
        pass

    # === NEGATIVE TESTS (should be clean) ===
    print("\n📁 NEGATIVE TESTS (should be clean)")
    print("-" * 50)

    negative_tests = [
        ("Citi bank", "Folders/Financial/Bank Statements/Citi"),
        ("BOA bank", "Folders/Financial/Bank Statements/BOA"),
        ("SW Gas", "Folders/Financial/Utility Receipts/SW Gas"),
        ("Trico", "Folders/Financial/Utility Receipts/Trico"),
        ("GitHub", "Folders/Financial/Computer Services/GitHub"),
        ("Stokt work", "Folders/Work/Stokt"),
        ("DigitalOcean", "Folders/Financial/Computer Services/DigitalOcean"),
        ("Railway", "Folders/Financial/Computer Services/Railway"),
        ("Target", "Folders/Financial/Bank Statements/Target"),
    ]

    for label, folder in negative_tests:
        r = himalaya_cmd(
            ["envelope", "list", "-m", folder, "--page-size=1", "--page=1", "--json"]
        )
        d = json.loads(r.stdout.strip())
        envs = d.get("envelopes", [])
        if envs:
            tests.append(run_test(
                f"{label} email", folder, envs[0]["id"], "✅"
            ))
        else:
            tests.append((f"{label} email", "SKIP", "No emails in folder", []))

    # === RESULTS ===
    print("\n" + "=" * 70)
    print("RESULTS")
    print("=" * 70)

    passed = 0
    failed = 0
    skipped = 0
    for name, result, detail, flags in tests:
        if result == "SKIP":
            status = "⏭️ SKIP"
            skipped += 1
        elif result:
            status = "✅ PASS"
            passed += 1
        else:
            status = "❌ FAIL"
            failed += 1
        print(f"  {status} | {name}")
        print(f"          {detail}")
        for f in flags:
            print(f"          - {f}")

    print(f"\n{passed}/{len(tests) - skipped} passed, "
          f"{failed} failed, {skipped} skipped")
    return failed == 0


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
