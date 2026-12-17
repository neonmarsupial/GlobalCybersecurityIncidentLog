import json
import os
import random
import re
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

FEEDS = [
    "https://www.bleepingcomputer.com/feed/",
    "https://feeds.feedburner.com/TheHackersNews",
    "https://feeds.feedburner.com/securityweek",
    "https://securityaffairs.com/feed",
    "https://www.darkreading.com/rss.xml",
    "https://www.helpnetsecurity.com/feed/",
    "https://feeds.arstechnica.com/arstechnica/index",
]

SEEN_FILE = Path("seen_urls.json")
HTML_FILE = Path("index.html")
API_KEY = os.environ["GEMINI_API_KEY"]

MODEL_CHAIN = list(
    dict.fromkeys(
        [
            os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite"),
            "gemini-3.7-flash",
            "gemini-3.8-flash",
        ]
    )
)

REQUEST_TIMEOUT = 180
MAX_ATTEMPTS_PER_MODEL = 4
RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504}


def parse_target_days() -> set[int]:
    raw = os.environ.get("TARGET_DAYS", "").strip()
    if not raw:
        return set()
    days = set()
    for part in raw.split(","):
        part = part.strip()
        if part.isdigit():
            val = int(part)
            if 1 <= val <= 31:
                days.add(val)
    return days


def matches_target_days(pub_date_str: str, target_days: set[int]) -> bool:
    if not target_days:
        return True
    if not pub_date_str:
        return False
    try:
        dt = parsedate_to_datetime(pub_date_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc.year == 2026 and dt_utc.month == 12 and dt_utc.day in target_days
    except Exception:
        # Fallback check for strings like "Dec 16, 2026" or "2026-12-16"
        m = re.search(r"\bDec(?:ember)?\s+(\d{1,2})\b", pub_date_str, re.IGNORECASE)
        if m and int(m.group(1)) in target_days:
            return True
        m_iso = re.search(r"\b2026-12-(\d{2})\b", pub_date_str)
        if m_iso and int(m_iso.group(1)) in target_days:
            return True
        return False


def fetch_recent_items(max_per_feed: int = 12) -> list[dict]:
    items = []
    for url in FEEDS:
        req = urllib.request.Request(url, headers={"User-Agent": "IncidentLogBot/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                root = ET.fromstring(resp.read())
        except Exception as exc:
            print(f"Skipping {url}: {exc}", flush=True)
            continue

        for entry in root.findall(".//item")[:max_per_feed]:
            title = (entry.findtext("title") or "").strip()
            link = (entry.findtext("link") or "").strip()
            pub_date = (entry.findtext("pubDate") or "").strip()
            desc = re.sub(r"<[^>]+>", "", entry.findtext("description") or "").strip()
            if title and link:
                items.append(
                    {
                        "title": title,
                        "link": link,
                        "pubDate": pub_date,
                        "summary": desc[:500],
                    }
                )
    return items


def _post_generate(model_name: str, prompt: str) -> str:
    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model_name}:generateContent?key={API_KEY}"
    )
    payload = json.dumps(
        {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.1},
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    candidates = data.get("candidates") or []
    if not candidates:
        raise RuntimeError(f"Gemini returned no candidates: {json.dumps(data)}")
    parts = candidates[0].get("content", {}).get("parts") or []
    text = "".join(part.get("text", "") for part in parts if "text" in part)
    if not text.strip():
        raise RuntimeError(f"Gemini returned empty text: {json.dumps(data)}")
    return text


def call_gemini(prompt: str) -> str:
    last_error = None
    for model_name in MODEL_CHAIN:
        for attempt in range(1, MAX_ATTEMPTS_PER_MODEL + 1):
            try:
                return _post_generate(model_name, prompt)
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace")
                last_error = (
                    f"Gemini API error ({model_name}, attempt {attempt}): "
                    f"HTTP {exc.code} {exc.reason} - {body}"
                )
                print(last_error, flush=True)
                if exc.code not in RETRYABLE_HTTP_CODES:
                    break
            except (TimeoutError, urllib.error.URLError) as exc:
                last_error = f"Gemini API error ({model_name}, attempt {attempt}): {exc}"
                print(last_error, flush=True)

            if attempt < MAX_ATTEMPTS_PER_MODEL:
                delay = min(45.0, (5.0 * (2 ** (attempt - 1))) + random.uniform(0.5, 2.5))
                print(f"Waiting {delay:.1f}s before retry...", flush=True)
                time.sleep(delay)

    raise RuntimeError(last_error or "Unknown Gemini API error")


def main() -> None:
    target_days = parse_target_days()
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    all_items = fetch_recent_items()

    if target_days:
        # Ignore seen_urls.json only when TARGET_DAYS is explicitly set
        fresh = [
            item for item in all_items if matches_target_days(item.get("pubDate", ""), target_days)
        ]
        print(
            f"TARGET_DAYS active ({sorted(target_days)}): ignoring seen_urls.json; "
            f"found {len(fresh)} matching feed items.",
            flush=True,
        )
    else:
        seen = (
            set(json.loads(SEEN_FILE.read_text(encoding="utf-8")))
            if SEEN_FILE.exists()
            else set()
        )
        fresh = [item for item in all_items if item["link"] not in seen]

    if not fresh:
        print("No qualifying feed items to process.", flush=True)
        return

    current_html = HTML_FILE.read_text(encoding="utf-8")
    target_day_note = (
        f"Focus on incidents occurring on December {', '.join(str(d) for d in sorted(target_days))}, 2026, "
        f"inserting each qualifying event under its matching day key in `decEvents`."
        if target_days
        else "Insert each qualifying December 2026 event under its matching day key in `decEvents`."
    )

    prompt = f"""You maintain the single-file HTML page Global Cybersecurity Incident Log.
Review the candidate news items below and add ONLY confirmed cybersecurity breaches, active zero-day exploitations, ransomware incidents, or major infrastructure cyberattacks (exclude non-malicious outages, product deals, webinars, and opinion pieces).
{target_day_note}

Rules:
1. Preserve the exact existing layout, CSS, centered masthead ("Global Cybersecurity Incident Log"), single synchronized Expand/Collapse toggle button, rotating inline SVG chevrons, monthly sections, empty-date skipping, and all existing entries (do not add empty day entries).
2. Every new event object inserted into `decEvents[day]` MUST include:
   - `title`: string
   - `threatActor`: string (use "Unknown" if unattributed or unconfirmed)
   - `addedDate`: "{today_utc}"
   - `summary`: string
   - `services`: string
   - `duration`: string
   - `impact`: string
   - `links`: array of at least 2 relevant non-partisan coverage link objects (`{{ label, url }}`)
3. Avoid duplicating an event that is already present on that date unless there is a clear, distinct update.
4. If none of the candidate items qualify, return the existing HTML unchanged.
5. Output ONLY raw HTML with no markdown code fences.

Candidate items (JSON):
{json.dumps(fresh, indent=2)}

Current index.html:
{current_html}
"""

    updated_html = call_gemini(prompt).strip()
    updated_html = re.sub(
        r"^```(?:html)?\s*|\s*```$", "", updated_html, flags=re.IGNORECASE
    ).strip()

    if "Global Cybersecurity Incident Log" in updated_html and "</html>" in updated_html:
        if updated_html + "\n" != current_html:
            HTML_FILE.write_text(updated_html + "\n", encoding="utf-8")
            print("Updated index.html with qualifying incidents.", flush=True)
        else:
            print("No HTML changes needed.", flush=True)
    else:
        raise RuntimeError("Gemini output did not look like a complete index.html file.")

    # Always keep seen_urls.json up to date with fetched links
    existing_seen = (
        set(json.loads(SEEN_FILE.read_text(encoding="utf-8")))
        if SEEN_FILE.exists()
        else set()
    )
    existing_seen.update(item["link"] for item in all_items)
    SEEN_FILE.write_text(
        json.dumps(sorted(existing_seen), indent=2) + "\n", encoding="utf-8"
    )
    print(f"Done using models {MODEL_CHAIN}.", flush=True)


if __name__ == "__main__":
    main()
