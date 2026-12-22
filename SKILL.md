---
name: phishing-spam-check
description: Grade a suspicious email as PHISH, Suspicious, or Clean across 11 signals: SPF/DKIM/DMARC auth results, from-name mismatches, lookalike domains, URL shorteners, homoglyphs, and bait patterns. Use when the user asks to check, vet, or analyze an email for phishing or spam before trashing it, or to sweep an inbox or folder for phishing.
---

# Phishing & Spam Check

A lightweight email inspection skill that grades a single message as PHISH, Suspicious, or Clean across 11 signals. Works entirely from the message headers and body, no external APIs required.

## Quick start: give the skill any email (no setup)

The skill reads the message's headers and body. Any of these works:

1. **Paste the email source (best).** Gmail, Proton, and Outlook offer "Show original" / "View source"; any client that can show full headers works. This includes the authentication headers (SPF/DKIM/DMARC) and Return-Path that several checks need.
2. **Give a file path.** Save the email as an .eml file and point the agent at it; it can read the file directly, with the same full headers as pasting.
3. **Paste the visible message.** From, Subject, and body alone still catch the content-based signals (brand impersonation, homoglyphs, lures, urgency). Checks needing hidden headers are skipped, and the grade reflects only what was visible.

```
[Paste the email source here]
```

The agent reads what it was given and grades the message, noting any checks it couldn't run. No tools, no installation, works with any email provider and any agent. Agents with an email connector (Gmail, Outlook) can fetch the message themselves and hand it to the skill.

## Optional: read via Himalaya (IMAP)

If Himalaya is installed and configured with IMAP access, check an email by ID instead of pasting:

```bash
himalaya message read <ID>         # Full headers + body
himalaya message read --raw <ID>   # Original source, HTML included, for link inspection
```

## Batch mode: sweep a whole inbox

When the user asks to check an inbox or folder ("scan my inbox", "check the last 50 emails", "anything phishy this week?") rather than a single message, apply the same checks to each message and return one summary table. This needs mailbox access: Himalaya, or an email connector (Gmail, Outlook) that can list and read messages. Without access, ask the user to paste messages one at a time.

**1. Scope it.** Default to the 25 most recent messages in the Inbox. Honor any folder, count, or date range the user gives. Above about 100 messages, confirm before starting.

**2. List the messages.**
```bash
himalaya envelope list --page-size 25            # Inbox, newest first
himalaya envelope list -m Spam --page-size 50    # another folder
```
With a connector, use its search or list call with the same limit.

**3. Triage on headers first.** For each message, fetch the full source and grade from the headers before reading the body:
```bash
himalaya message read --raw <ID> | sed '/^\r\?$/q'   # headers only
```
- Auth results, From/Return-Path/Reply-To, Subject, and spam score settle most messages.
- Read the body only when the headers leave it open: Suspicious, a brand or lure in the subject, or a personal-domain sender. This keeps a 50-message sweep fast and cheap.

**4. Never act unprompted.** Batch mode is read-only. Do not move, trash, label, or reply to anything until the user confirms, even for PHISH grades. Fetching raw source (`--raw`) left read/unread state unchanged on Proton Bridge in testing; other servers may differ, so on an unfamiliar setup, compare flags before and after on a small batch.

**5. Report one table, worst first.**
```
**Inbox sweep: 25 messages** (2 PHISH, 3 Suspicious, 19 Clean, 1 Unknown)

| Grade | ID | From | Subject | Top flag |
|---|---|---|---|---|
| ⚠️ PHISH | 4812 | "AceHardware" <cherry@ulahair.com> | Your reward is waiting | From-name mismatch + DMARC fail |
| ⚠️ PHISH | 4807 | "Sarah Perez" <rhysr4370@hotmail.com> | User note for your personal space file | Amazon named, personal sender |
| ⚠️ Suspicious | 4799 | deals@shop-mail.net | Last chance: 100% off | URL shortener + urgency |
| ⚠️ Unknown | 4790 | (unreadable) | | Could not fetch headers |

Clean: 19 messages (not listed). Say "show clean" for the full list.

**Recommendation:** Trash 4812 and 4807? Review 4799 and 4790.
```
- List PHISH, then Suspicious, then Unknown. Collapse Clean into a count unless the user asks.
- Unknown keeps its rule from single-message mode: an unreadable message is never Clean.
- The user can ask for the full single-message report on any ID.

**6. Recurring sweeps.** For ongoing protection, schedule the sweep (cron, or the agent's scheduler) over messages received since the last run, and have it report only PHISH and Suspicious.

## Checks Performed

### 1. From-Name / Envelope Mismatch
The most obvious phishing signal: the display name doesn't match the sending domain.

**Example (real phish):**
```
From: AceHardware <cherry@ulahair.com>
```
→ Display name "Ace Hardware" has nothing to do with domain "ulahair.com"

**What to check:** Extract the display-name portion before `<` and the domain after `@`. If the display name implies a well-known company (Ace Hardware, Apple, Amazon, PayPal, Citi, etc.) but the domain is unrelated or sketchy (free email, weird TLD, gibberish), flag it.

**Avoid false positives:** Legitimate emails from big companies often use subdomains or ESPs; check if the brand name *appears within* the domain. For example, `ealerts.bankofamerica.com` and `info4.citi.com` are legitimate even though the sender is "Bank of America" / "Citi". Similarly, utilities often send through ESPs like SmartHub.

**Common ESP arrangements (display name ≠ domain, but legitimate):**
- DigitalOcean / other SaaS → `info.<company>.com`, `notify.<company>.com`
- Railway / other platforms → `notify.<company>.app`
- Utility cooperatives → `smarthub.coop` via SmartHub ESP

### 2. SPF / DKIM / DMARC Authentication Results
Check the `Authentication-Results` header:

```
Authentication-Results: mail.protonmail.ch; dmarc=fail (p=none dis=none) header.from=ulahair.com
Authentication-Results: mail.protonmail.ch; spf=fail smtp.mailfrom=zLy.onmicrosoft.com
Authentication-Results: mail.protonmail.ch; dkim=none
```

Any of these = strong phishing indicator:
- `spf=fail`: sender IP not authorized
- `dkim=fail` or `dkim=none`: message not signed by sending domain
- `dmarc=fail`: domain's DMARC policy rejected alignment

**Weighting:** A single auth failure alone is suspicious but not definitive; legitimate senders sometimes misconfigure one of these. **Two or more failures** (e.g., SPF=fail + DKIM=none) combined with other flags is a strong phish signal.

**DMARC pass overrides a missing DKIM signature.** `dmarc=pass` means the From domain is authenticated (through aligned SPF or DKIM). With DMARC passing, `dkim=none` is just an unsigned message, not a flag; real example: a legitimate Mailgun notification with `spf=pass dkim=none dmarc=pass`.

**Read only the receiving server's verdict.** Use headers that start with `Authentication-Results:`. Ignore `ARC-Authentication-Results:`; it records an upstream hop's view (Microsoft's internal relay often shows `dkim=none` on mail that passed DKIM at delivery).

**No auth headers at all** is not a failure. Some providers add none to internal mail (Proton to Proton, for one). Treat those checks as skipped, not failed.

### 3. Suspicious Reply-To / Return-Path Mismatch
Reply-To pointing to a different domain than the From:

```
Reply-To: service@valleyvet.com
From: AceHardware <cherry@ulahair.com>
```
Or Return-Path pointing to a random domain:
```
Return-Path: kloqpfnejlg@zLy.onmicrosoft.com
```

**Avoid false positives:** Many legitimate senders use different Reply-To domains for tracking/ESP purposes (e.g., Slack uses `slack-mail.com` while From is `slack.com`). Only flag as suspicious when both domains' *registered domain* completely differs; subdomain/subdomain variants are normal.
- Slack: `slack-mail.com` or `mail.slack.com` ↔ `slack.com` (legitimate)
- SmartHub ESP: `smarthub.coop` ↔ utility's coop domain (legitimate)
- Bounce subdomains containing the From domain (e.g., `bounce.ealerts.bankofamerica.com` for `bankofamerica.com`): legitimate
- Card processors as Return-Path (e.g., `fiserv.com` for Target card emails): legitimate
- Bulk-mail services as Return-Path (Mailchimp `mcsv.net`/`mcdlv.net`/`rsgsv.net`, SendGrid, Amazon SES, Mailgun, Constant Contact `ccsend.com`): legitimate
- When DMARC passes, a Return-Path on another domain, or a Reply-To on a business domain (an orchestra's newsletter sent via Ticketmaster), is the normal bulk-mail pattern. Still flag a Reply-To that goes to a personal mailbox (gmail, hotmail, …).

### 4. URL Obfuscation & Redirects
Check for:
- **URL shorteners** in the body: `did.li`, `bit.ly`, `tinyurl.com`, `t.co`, etc.
- **Tracking redirect chains**: mail-provider tracking links used as click tracker
- **Domain mismatch** between link text and actual href

Extract all `href="..."` values from the HTML body and check each one.

### 5. Urgency / Enticement Language
Keywords that trigger spam/phishing flags:

| Category | Examples |
|---|---|
| **Urgency** | "Act now", "limited time", "expires soon", "last chance" |
| **Offers** | "100% Off", "FREE", "Get $20 Off", "exclusive deal" |
| **Actions** | "Activate", "Verify now", "Confirm your account", "Reset password" |
| **Generic** | "Dear customer", "valued member", "loyalty program" |

### 6. Spam Score
Check the provider-specific spam score header (exact header name varies):
- **ProtonMail:** `X-Pm-Spamscore: 101`
- **Gmail:** `X-Gm-Spam: 1`
- **Generic:** `X-Spam-Score`, `X-Spam-Flag`, `X-Spam-Status`

Above ~50 (or any positive spam flag) is suspicious. Combined with auth failures it's almost certainly spam/phishing.

### 7. List-Unsubscribe Pattern
Phishing emails often include a `List-Unsubscribe` header pointing to a weird domain:
```
List-Unsubscribe: mailto:2V7RRMAJ8AJPM3ORTG8MC8MVGCIM8C4AT893J7T3IR8G@bounce.valleyvet.com
```
Legitimate bulk mail from real companies typically have proper unsubscribe. Gibberish local-parts are suspicious.

### 8. "Re:" Reply-to-Nothing
A phishing tactic where the sender sends the message as a `Re:` (reply) to a thread that never existed. It looks like it's part of an ongoing conversation (usually a transaction), tricking the recipient into thinking it's legitimate.

```
Subject: Re: Thanks for Shopping—Your Purchase Is Awaiting Final Confirmation
From: Jennife Rbailey <laurenmorris750@icloud.com>
```

**How to spot it:**
- Subject starts with `Re:`
- From is a *personal email domain* (hotmail, icloud, gmail, outlook, yahoo, etc.)
- Generic transaction/shopping phrasing: "thanks for shopping", "your purchase", "final confirmation", "order", "invoice", "payment", "receipt", "transaction"

Legitimate replies come from the sender of the *original* thread (typically a company domain), not a random personal address.

### 9. Unicode Homoglyph / Character-Spoofing
Attackers replace Latin letters with visually-identical Cyrillic (or other Unicode) letters to evade content filters and trick readers. Common lookalikes: `а` (U+0430) vs `a`, `е` (U+0435) vs `e`, `о` (U+043E) vs `o`, `с` (U+0441) vs `c`, `р` (U+0440) vs `p`.

```
Subject: Transaction WLYUGZQ - Нere is the finalized buy requеst  ← "Н" and "е" are Cyrillic
Subject: Alеrt regarding yоur successful verificatiоn alert      ← "е", "о", "е" are Cyrillic
```
Look for characters in Cyrillic Unicode blocks combining with Latin text in the subject or body. This is a strong, deliberate-obfuscation phish signal.

### 10. Brand Named in the Content vs. the Sender Domain
**The single most obvious phish tell, and the one most filters miss.** The message *names* a brand
(Amazon, PayPal, Apple, Citi, DocuSign, FedEx, the IRS…) while the envelope sender is some unrelated
mailbox.

```
Subject: User note for your personal space file — profile is now authorized
From:    "Sarah Perez" <rhysr4370@hotmail.com>
Body:    Amazon order confirmation. Please review the attached document.
```

Nothing in the authentication headers fails here; hotmail.com really did send it. The tell is the
*content/sender mismatch*: Amazon does not send from a personal hotmail address.

**Scoring:**
- Brand appearing in the **subject** and absent from the sender's domain → strong indicator.
- Brand appearing only in the **body** → strong only when the sender is a personal-domain mailbox
  (gmail/hotmail/icloud/outlook/yahoo/…). Legitimate corporate mail mentions "Apple Pay" and
  "Microsoft 365" constantly in footers; do not flag those. Strip HTML before matching so template
  boilerplate deep in the message isn't treated as content.

### 11. Cold Contact from a Personal Mailbox with a Document/Account Lure
First contact from a free mailbox, framing itself as a document, file, profile or account action:

```
From:    "Sarah Perez" <rhysr4370@hotmail.com>     (never corresponded before)
Subject: User note for your personal space file — profile is now authorized
Attachment: 625 KB, high priority flag
```

Lure phrases worth flagging: "personal space", "profile is now authorized", "shared a file/document",
"document is ready", "sign in to view", "verify your", "confirm your account", "action required",
"see attached", "purchase order", "order confirmation".

Personal-domain sender **+** lure phrase is a strong indicator; add an attachment or a high-priority
flag and it is essentially certain.

### Failure Mode: Unreadable Message Is Not a Clean Message
If no headers can be fetched (the Proton Bridge will not return a body for some messages, especially
after a move), the grade must be **⚠️ Unknown**, never ✅ Clean. A silent pass on an unreadable message
is worse than a false alarm.

## Quick Check Command

```bash
# Show headers relevant to phishing in one shot
himalaya message read <ID> 2>/dev/null | grep -E -i "^(From:|Reply-To:|Return-Path:|Authentication-Results:|Subject:|List-Unsubscribe|X-.*[Ss]pam)"
```

## Response Format

When asked to check an email, report concisely:

```
**Phishing Check: Email ##**  
**Grade:** ⚠️ PHISH / ⚠️ Suspicious / ✅ Clean  
**Red flags:**  
- From-name mismatch: "AceHardware" ≠ domaine.com  
- SPF: fail | DKIM: none | DMARC: fail  
- Suspicious reply-to domain  
- Shortened URLs detected  
- Spam score: 101  
**Recommendation:** Trash immediately / Review before acting / Leave in Inbox
```

## Grading Criteria

| Grade | Conditions | Action |
|---|---|---|
| ⚠️ **PHISH** | 1+ strong indicator, or 3+ weak indicators (e.g., SPF fail + DKIM fail + From-name mismatch) | Move to Trash immediately |
| ⚠️ **Suspicious** | 1-2 weak indicators (e.g., Reply-To mismatch alone, single auth failure, score 10-50) | Review before acting |
| ✅ **Clean** | No flags, or only legitimate ESP/subdomain arrangements | No action needed |

**Strong indicators:** From-name mismatch, SPF: fail, DKIM: none/fail (with auth-results header present and DMARC not passing), DMARC: fail, high spam score (>50), Suspicious "Re:" reply-to-nothing (personal domain + shopping subject), Unicode homoglyphs, brand named in content from an unrelated sender domain, cold contact from a personal mailbox with a document/account lure

**Weak indicators (only flag when combined):** Reply-To on completely different registered domain, URL shorteners, elevated spam score (10-50), enticement language, unrelated Return-Path domain

## Automated Testing

The skill includes a development test suite at `scripts/test_phishing_detector.py`. It runs against a configured Himalaya account (known-good and known-phish folders) and silently skips folders or messages that don't exist, so it is a developer harness for this skill's own rules, not a standalone CI test. Run it after modifying the rules.

## Sharing

This skill works standalone with any agent, not just Hermes. The analysis is manual (you read the email and flag issues via the rules above). To scan many messages at once, see Batch mode above.

Distributed under the MIT license. Contributions welcome via GitHub: `jfblanchard/phishing-spam-check`.
