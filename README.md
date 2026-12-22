# phishing-spam-check

A skill that grades a suspicious email as PHISH, Suspicious, or Clean across 11 signals, from the message headers and body alone, or sweeps a whole inbox and returns one table, worst first. No external APIs required.

## How it works

Paste any suspicious email's source (use "Show original" in Gmail, Proton, or Outlook) or, if Himalaya is configured with IMAP access, read it by ID. The skill checks 11 signals:

- From-name / envelope mismatch
- SPF / DKIM / DMARC authentication failures
- Suspicious Reply-To / Return-Path domains
- URL shorteners and redirect chains
- Urgency/enticement language
- High spam score
- Suspicious List-Unsubscribe header
- "Re:" reply-to-nothing (personal sender + transaction subject)
- Unicode homoglyph character spoofing
- Brand named in content vs. sender domain
- Cold contact from a personal mailbox with a document/account lure

## Detection logic

The `scripts/test_phishing_detector.py` script contains the detection functions and the test suite. It grades an email as:

| Grade | Meaning |
|---|---|
| **PHISH** | 1+ strong indicator, or 3+ weak ones: trash |
| **Suspicious** | 1-2 weak indicators: review before acting |
| **Clean** | No flags: leave in inbox |
| **Unknown** | Message could not be read: never graded Clean |

## Batch mode: sweep an inbox

With mailbox access (Himalaya, or a Gmail/Outlook connector), ask "scan my inbox" or "check the last 50 emails". The agent grades each message from its headers first, reads bodies only when needed, and returns one table with PHISH and Suspicious on top and Clean collapsed to a count. Read-only: nothing is moved or deleted without your confirmation.

## Accuracy

On the SpamAssassin public corpus (2,752 legitimate emails), 1.0% of legitimate mail grades PHISH. On a live Proton inbox, 25 of 25 legitimate messages graded Clean and the one real phish in Spam graded PHISH. Reproduce with `python3 scripts/benchmark_spamassassin.py <corpus_dir>`.

## Quick start (no setup)

Paste the email source into the chat and ask for a phishing check. No tools, no installation, works with any agent.

## Installation

```bash
hermes skills install jfblanchard/phishing-spam-check
```

**Optional prerequisite for the IMAP mode:** The skill can read emails via [Himalaya](https://github.com/soywod/himalaya) CLI with IMAP access to your email account. The paste mode needs nothing.

## Usage in Hermes

```
/phishing-spam-check Check email 11218 for phishing
```

The agent reads the SKILL.md instructions and the detection script to analyze the email against the same rules.

## Test suite

```bash
python3 scripts/test_phishing_detector.py
```

A development harness that validates the rules against known-good and known-phish emails in a configured Himalaya account. Folders or messages that don't exist are silently skipped, so it is a developer tool, not a standalone CI test.

## License

MIT