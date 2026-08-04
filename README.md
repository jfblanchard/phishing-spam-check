# phishing-spam-check

A Hermes skill that checks suspicious emails for phishing by inspecting IMAP headers and body.

## How it works

The skill reads an email via `himalaya message read`, then checks for 9 signals:

- From-name / envelope mismatch
- SPF / DKIM / DMARC authentication failures
- Suspicious Reply-To / Return-Path domains
- URL shorteners and redirect chains
- Urgency/enticement language
- High spam score
- Suspicious List-Unsubscribe header
- "Re:" reply-to-nothing (personal sender + transaction subject)
- Unicode homoglyph character spoofing

## Detection logic

The `scripts/test_phishing_detector.py` script contains both the detection functions and the test suite. It grades an email as:

| Grade | Meaning |
|---|---|
| **PHISH** | 2+ strong indicators — trash immediately |
| **Suspicious** | 1 weak indicator — review before acting |
| **Clean** | No flags — leave in inbox |

## Installation

```bash
hermes skills install jfblanchard/phishing-spam-check
```

**Prerequisites:** The skill reads emails via [Himalaya](https://github.com/soywod/himalaya) CLI. You'll need Himalaya configured with IMAP access to your email account.

## Usage in Hermes

```
/phishing-spam-check Check email 11218 for phishing
```

The agent reads the SKILL.md instructions and the detection script to analyze the email against the same rules.

## Test suite

```bash
python3 scripts/test_phishing_detector.py
```

Validates against known-good and known-phish samples. Requires Himalaya configured with IMAP access.
