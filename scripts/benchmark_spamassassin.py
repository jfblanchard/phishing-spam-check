#!/usr/bin/env python3
"""
SpamAssassin Benchmark for Phishing Detector

Tests the phishing-spam-check detector against the SpamAssassin public corpus:
- easy_ham: 2,500 legitimate emails
- hard_ham: 251 tricky legitimate emails (close to spam)
- spam: 501 spam emails
- spam_2: 1,398 more spam emails

Usage:
    python3 benchmark_spamassassin.py
    python3 benchmark_spamassassin.py --quick  # Run on 100 from each set

Requires:
    - SpamAssassin corpus downloaded to /tmp/spamassassin/
"""

import os
import re
import sys
import time
import json
import glob

# Import the detector's analysis function
sys.path.insert(0, os.path.expanduser('~/.hermes/skills/phishing-spam-check/scripts'))
exec(open(os.path.expanduser(
    '~/.hermes/skills/phishing-spam-check/scripts/test_phishing_detector.py')).read().split('def main')[0])


def extract_headers_from_file(filepath):
    """Parse a raw email file into the header dict expected by analyze_phishing()."""
    with open(filepath, 'rb') as f:
        raw = f.read()
    
    # Handle common encoding issues in SpamAssassin corpus
    try:
        text = raw.decode('latin-1')
    except:
        text = raw.decode('utf-8', errors='replace')
    
    data = {
        "id": os.path.basename(filepath),
        "source": os.path.basename(os.path.dirname(filepath)),
        "from": "",
        "reply_to": "",
        "return_path": "",
        "auth": [],
        "spamscore": "0",
        "subject": "",
        "body_snippet": "",
    }
    
    # Split headers from body
    parts = text.split('\n\n', 1)
    header_section = parts[0]
    body = parts[1] if len(parts) > 1 else ""
    
    data["body_snippet"] = body[:3000]
    
    for line in header_section.split('\n'):
        # Handle folded headers (continuation lines starting with space/tab)
        if line.startswith(' ') or line.startswith('\t'):
            continue
        
        l = line.strip()
        if l.startswith('From: '):
            data["from"] = l[6:].strip()
        elif l.startswith('Reply-To: '):
            data["reply_to"] = l[10:].strip()
        elif l.startswith('Return-Path: '):
            data["return_path"] = l[13:].strip()
        elif l.startswith('Subject: '):
            data["subject"] = l[9:].strip()
        elif l.startswith('Authentication-Results:'):
            data["auth"].append(l[24:].strip())
    
    # Extract auth info that might be embedded elsewhere (SpamAssassin has X-Spam-Status)
    for line in header_section.split('\n'):
        l = line.strip()
        if l.startswith('X-Spam-Status'):
            # Some SpamAssassin emails have embedded auth info
            pass
    
    # No auth headers in SpamAssassin corpus (mostly pre-DMARC era),
    # so simulate based on the email's characteristics
    # We'll note this in results but not add false auth data
    
    return data


def benchmark(corpus_path, quick=False):
    """Run the detector against all emails in a corpus directory."""
    categories = ['easy_ham', 'hard_ham', 'spam', 'spam_2']
    results = {}
    
    for cat in categories:
        dirpath = os.path.join(corpus_path, cat)
        if not os.path.isdir(dirpath):
            print(f"  [SKIP] {cat} — directory not found")
            continue
        
        files = [f for f in os.listdir(dirpath) if not f.startswith('.')]
        files.sort()
        
        if quick:
            files = files[:100]
        
        print(f"  Testing {cat} ({len(files)} emails)...", end=" ", flush=True)
        
        phish = 0
        suspicious = 0
        clean = 0
        errors = 0
        breakdown = []
        
        for fname in files:
            fpath = os.path.join(dirpath, fname)
            try:
                headers = extract_headers_from_file(fpath)
                grade, flags = analyze_phishing(headers)
                
                if grade == "⚠️ PHISH":
                    phish += 1
                elif grade == "⚠️ Suspicious":
                    suspicious += 1
                else:
                    clean += 1
                
                breakdown.append({
                    "file": fname,
                    "grade": grade,
                    "flags": flags,
                    "from": headers.get("from", ""),
                    "subject": headers.get("subject", "")
                })
            except Exception as e:
                errors += 1
                breakdown.append({
                    "file": fname,
                    "grade": "ERROR",
                    "flags": [str(e)],
                    "from": "",
                    "subject": ""
                })
        
        results[cat] = {
            "total": len(files),
            "phish": phish,
            "suspicious": suspicious,
            "clean": clean,
            "errors": errors,
            "breakdown": breakdown,
        }
        
        print(f"done. PHISH={phish} SUSP={suspicious} CLEAN={clean} ERR={errors}")
    
    return results


def print_report(results):
    """Print a formatted report."""
    print("\n" + "=" * 70)
    print("SPAMASSASSIN BENCHMARK RESULTS")
    print("=" * 70)
    
    # Expected labels
    labels = {
        "easy_ham": "Ham (legitimate)",
        "hard_ham": "Hard Ham (tricky legit)",
        "spam": "Spam",
        "spam_2": "Spam 2",
    }
    
    expected_is_spam = {
        "easy_ham": False,
        "hard_ham": False,
        "spam": True,
        "spam_2": True,
    }
    
    print(f"\n{'Category':<20} {'Total':>6} {'PHISH':>7} {'SUSPICIOUS':>12} {'CLEAN':>7} {'Detect%':>8} {'FP%':>8}")
    print("-" * 70)
    
    total_all = 0
    total_phish = 0
    total_susp = 0
    total_clean = 0
    
    for cat in ['easy_ham', 'hard_ham', 'spam', 'spam_2']:
        if cat not in results:
            continue
        r = results[cat]
        total_all += r["total"]
        total_phish += r["phish"]
        total_susp += r["suspicious"]
        total_clean += r["clean"]
        
        detected = r["phish"] + r["suspicious"]
        detect_pct = detected / r["total"] * 100 if r["total"] > 0 else 0
        
        # For ham: detection = false positive
        fp_pct = detected / r["total"] * 100 if r["total"] > 0 else 0
        
        category_label = labels.get(cat, cat)
        print(f"{category_label:<20} {r['total']:>6} {r['phish']:>7} {r['suspicious']:>12} {r['clean']:>7} {detect_pct:>7.1f}% {fp_pct:>7.1f}%")
    
    print("-" * 70)
    
    # Overall metrics
    spam_detected = 0
    spam_total = 0
    ham_fp = 0
    ham_total = 0
    
    for cat in ['spam', 'spam_2']:
        if cat in results:
            r = results[cat]
            spam_detected += r["phish"] + r["suspicious"]
            spam_total += r["total"]
    
    for cat in ['easy_ham', 'hard_ham']:
        if cat in results:
            r = results[cat]
            ham_fp += r["phish"] + r["suspicious"]
            ham_total += r["total"]
    
    spam_detect_rate = spam_detected / spam_total * 100 if spam_total > 0 else 0
    ham_fp_rate = ham_fp / ham_total * 100 if ham_total > 0 else 0
    
    print(f"\n{'SPAM':<20} {spam_total:>6}           {'—':>12} {'—':>7} {spam_detect_rate:>7.1f}%")
    print(f"{'HAM (FP rate)':<20} {ham_total:>6}           {'—':>12} {'—':>7} {ham_fp_rate:>7.1f}%")
    print()
    
    # Analysis
    print("=" * 70)
    print("ANALYSIS")
    print("=" * 70)
    
    if ham_fp_rate < 5:
        print(f"✅ False positive rate: {ham_fp_rate:.1f}% — excellent")
    elif ham_fp_rate < 15:
        print(f"⚠️ False positive rate: {ham_fp_rate:.1f}% — acceptable, could be tightened")
    else:
        print(f"❌ False positive rate: {ham_fp_rate:.1f}% — too high, needs fixing")
    
    if spam_detect_rate > 90:
        print(f"✅ Spam detection rate: {spam_detect_rate:.1f}% — excellent")
    elif spam_detect_rate > 75:
        print(f"⚠️ Spam detection rate: {spam_detect_rate:.1f}% — good, could improve")
    else:
        print(f"❌ Spam detection rate: {spam_detect_rate:.1f}% — needs improvement")
    
    # Show false positive details
    print("\n--- False Positive Details (ham flagged as PHISH/SUSPICIOUS) ---")
    fp_shown = 0
    for cat in ['easy_ham', 'hard_ham']:
        if cat not in results:
            continue
        for item in results[cat]["breakdown"]:
            if item["grade"] != "✅ Clean":
                fp_shown += 1
                if fp_shown <= 20:
                    print(f"  {item['grade']} | {item['file']}")
                    print(f"      From: {item['from'][:60]}")
                    print(f"      Subj: {item['subject'][:60]}")
                    for f in item["flags"]:
                        print(f"      - {f}")
                    print()
    
    if fp_shown == 0:
        print("  (none)")

    # Show missed spam details
    print("\n--- Missed Spam Details (spam flagged as CLEAN) ---")
    missed = 0
    for cat in ['spam', 'spam_2']:
        if cat not in results:
            continue
        for item in results[cat]["breakdown"]:
            if item["grade"] == "✅ Clean":
                missed += 1
                if missed <= 20:
                    print(f"  CLEAN | {item['file']}")
                    print(f"      From: {item['from'][:60]}")
                    print(f"      Subj: {item['subject'][:60]}")
                    print()
    
    if missed == 0:
        print("  (none)")
    
    # Summary
    score = (spam_detect_rate * 0.6) + ((100 - ham_fp_rate) * 0.4)
    print(f"\n{'='*70}")
    print(f"OVERALL SCORE: {score:.1f}/100 (60% detection + 40% false-positive penalty)")
    print(f"{'='*70}")
    
    return score


if __name__ == "__main__":
    corpus_path = "/tmp/spamassassin"
    quick = "--quick" in sys.argv
    
    print("=" * 70)
    print("SPAMASSASSIN BENCHMARK")
    print("=" * 70)
    print(f"Corpus: {corpus_path}")
    print(f"Mode: {'QUICK (100 per category)' if quick else 'FULL'}")
    
    start = time.time()
    results = benchmark(corpus_path, quick=quick)
    elapsed = time.time() - start
    
    print(f"\nBenchmark completed in {elapsed:.1f}s")
    
    report = print_report(results)
