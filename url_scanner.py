#!/usr/bin/env python3
"""
URL Scanner / Link Checker
- Input: file with one URL per line (or list)
- Output: CSV with results and console summary
"""

import asyncio
import aiohttp
import argparse
import csv
import re
import urllib.parse
from typing import List, Dict

# Config
CONCURRENCY = 10
TIMEOUT = 15
REDIRECT_LIMIT = 10

SUSPICIOUS_KEYWORDS = [
    "free", "login", "verify", "update", "secure", "confirm", "bank", "account", "click", "verifyaccount"
]

# Heuristic weights (example)
WEIGHTS = {
    "uses_http": 30,          # http instead of https
    "redirects": 10,         # any redirect
    "redirect_cross_domain": 15,
    "suspicious_words": 20,  # presence of suspicious tokens
    "status_bad": 10,        # 4xx/5xx
    "form_like": 15          # page contains suspicious form keywords 
}

# Helper functions
def has_suspicious_word(parsed: urllib.parse.ParseResult, keywords=SUSPICIOUS_KEYWORDS) -> List[str]:
    """Return list of found suspicious tokens in domain/path/query/fragment."""
    found = []
    text = (parsed.netloc + " " + parsed.path + " " + (parsed.query or "") + " " + (parsed.fragment or "")).lower()
    for kw in keywords:
        if kw.lower() in text:
            found.append(kw)
    return found

def compute_score(info: Dict) -> int:
    score = 0
    if info.get("scheme", "").lower() == "http":
        score += WEIGHTS["uses_http"]
    if info.get("redirects"):
        score += WEIGHTS["redirects"]
    if info.get("redirect_cross_domain"):
        score += WEIGHTS["redirect_cross_domain"]
    if info.get("suspicious_tokens"):
        # scale with number of tokens but cap
        tokens = len(info["suspicious_tokens"])
        score += min(WEIGHTS["suspicious_words"], tokens * 8)
    if info.get("status", 200) >= 400:
        score += WEIGHTS["status_bad"]
    if info.get("form_like"):
        score += WEIGHTS["form_like"]
    # clamp
    return min(100, score)

# Main scanning coroutine
async def scan_url(session: aiohttp.ClientSession, url: str) -> Dict:
    result = {
        "input_url": url,
        "final_url": None,
        "scheme": None,
        "redirects": [],
        "redirect_cross_domain": False,
        "status": None,
        "suspicious_tokens": [],
        "form_like": False,
        "score": 0,
        "notes": []
    }

    try:
        # Normalize
        if not re.match(r"^https?://", url):
            url = "http://" + url  # default to http if user omitted scheme

        parsed0 = urllib.parse.urlparse(url)
        result["scheme"] = parsed0.scheme

        # We'll do a GET but limit read to avoid big downloads
        async with session.get(url, allow_redirects=True, max_redirects=REDIRECT_LIMIT) as resp:
            # record final URL and chain
            result["status"] = resp.status
            result["final_url"] = str(resp.url)
            # find redirect chain by comparing starting netloc and final netloc and history
            history = getattr(resp, "history", None)
            if history:
                for h in history:
                    # aiohttp Response in history: keep url
                    result["redirects"].append(str(h.url))
                # add the original if not present
                if result["input_url"] not in result["redirects"]:
                    result["redirects"].insert(0, result["input_url"])

            # detect cross-domain redirect (initial domain vs final)
            final_parsed = urllib.parse.urlparse(result["final_url"])
            if parsed0.netloc and final_parsed.netloc and parsed0.netloc.lower() != final_parsed.netloc.lower():
                result["redirect_cross_domain"] = True

            # basic content sniff: read a small chunk
            try:
                txt = await resp.text(errors="ignore")
                snippet = txt[:4000].lower()
                # crude form-like detection
                if ("login" in snippet or "password" in snippet or "<form" in snippet or "name=\"password\"" in snippet):
                    result["form_like"] = True
            except Exception:
                snippet = ""

            # suspicious tokens: check final URL components
            parsed_final = final_parsed
            result["suspicious_tokens"] = has_suspicious_word(parsed_final)

            # flag if redirect ended in http (downgrade) even if original was https
            if parsed0.scheme == "https" and final_parsed.scheme == "http":
                result["notes"].append("Upgrade downgraded to http in redirect")

    except aiohttp.ClientResponseError as e:
        result["status"] = getattr(e, "status", None)
        result["notes"].append(f"ClientResponseError: {e}")
    except aiohttp.TooManyRedirects:
        result["notes"].append("Too many redirects")
        result["status"] = 0
    except asyncio.TimeoutError:
        result["notes"].append("Timeout")
        result["status"] = 0
    except Exception as exc:
        result["notes"].append(f"Exception: {exc}")
        result["status"] = 0

    result["score"] = compute_score(result)
    return result

async def worker(urls: List[str], concurrency: int = CONCURRENCY, timeout: int = TIMEOUT):
    connector = aiohttp.TCPConnector(limit_per_host=3, ssl=True)
    timeout_obj = aiohttp.ClientTimeout(total=timeout)
    sem = asyncio.Semaphore(concurrency)
    async with aiohttp.ClientSession(connector=connector, timeout=timeout_obj) as session:
        tasks = []
        async def sem_task(u):
            async with sem:
                return await scan_url(session, u)
        for u in urls:
            tasks.append(asyncio.create_task(sem_task(u)))
        results = await asyncio.gather(*tasks)
        return results

def read_urls_from_file(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    return lines

def save_csv(results: List[Dict], outpath: str):
    keys = ["input_url", "final_url", "scheme", "status", "redirects", "redirect_cross_domain", "suspicious_tokens", "form_like", "score", "notes"]
    with open(outpath, "w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(cf, fieldnames=keys)
        writer.writeheader()
        for r in results:
            row = {k: r.get(k) for k in keys}
            # convert lists to strings
            for k in ["redirects", "suspicious_tokens", "notes"]:
                row[k] = ";".join(r.get(k) or [])
            writer.writerow(row)

def print_summary(results: List[Dict], review_threshold=40, high_risk_threshold=70):
    total = len(results)
    flagged = [r for r in results if r["score"] >= review_threshold]
    high = [r for r in results if r["score"] >= high_risk_threshold]
    print(f"Scanned: {total} URLs")
    print(f"Flagged for review (score >= {review_threshold}): {len(flagged)}")
    print(f"High risk (score >= {high_risk_threshold}): {len(high)}")
    if flagged:
        print("\nSample flagged items:")
        for r in flagged[:10]:
            print(f"- {r['input_url']} => score {r['score']}, status {r['status']}, tokens {r['suspicious_tokens']} notes:{r['notes']}")

# CLI entry
def main():
    parser = argparse.ArgumentParser(description="URL scanner / link checker")
    parser.add_argument("-i", "--input", required=True, help="Input file: one URL per line")
    parser.add_argument("-o", "--output", default="results.csv", help="CSV output path")
    parser.add_argument("-c", "--concurrency", type=int, default=CONCURRENCY)
    args = parser.parse_args()

    urls = read_urls_from_file(args.input)
    results = asyncio.run(worker(urls, concurrency=args.concurrency))
    save_csv(results, args.output)
    print_summary(results)

if __name__ == "__main__":
    main()
