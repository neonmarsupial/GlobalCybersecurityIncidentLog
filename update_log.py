from datetime import datetime, timezone
import json
import os
import random
import re
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

FEEDS = [
    "https://www.bleepingcomputer.com/feed/",
    "https://feeds.feedburner.com/TheHackersNews",
    "https://feeds.feedburner.com/securityweek",
    "https://securityaffairs.com/feed",
    "https://www.darkreading.com/rss.xml",
    "https://www.helpnetsecurity.com/feed/",
    "https://arstechnica.com/feed/",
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


def fetch_recent_items(max_per_feed: int = 8) -> list[dict]:
    items = []
    for url in FEEDS:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; IncidentLogBot/1.0)",
                "Accept": "application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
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
    return data["candidates"][0]["content"]["parts"][0]["text"]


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
                last_error = (
                    f"Gemini API error ({model_name}, attempt {attempt}): {exc}"
                )
                print(last_error, flush=True)

            if attempt < MAX_ATTEMPTS_PER_MODEL:
                delay = min(45.0, (5.0 * (2 ** (attempt - 1))) + random.uniform(0.5, 2.5))
                print(f"Waiting {delay:.1f}s before retry...", flush=True)
                time.sleep(delay)

    raise RuntimeError(last_error or "Unknown Gemini API error")


def extract_json_object(raw_text: str) -> dict:
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text.strip())
    match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
    if not match:
        raise ValueError("Model response did not contain a JSON object.")
    return json.loads(match.group(0))


def insert_december_event(html_text: str, day: int, event_obj: dict) -> str:
    event_json = json.dumps(event_obj, indent=8, ensure_ascii=False)
    # Indent all lines after the first so they align cleanly inside decEvents[day]
    indented_lines = event_json.splitlines()
    formatted_obj = "\n".join(
        [indented_lines[0]] + ["        " + line for line in indented_lines[1:]]
    )

    day_pattern = re.compile(rf"(^\s*{day}\s*:\s*\[)", flags=re.MULTILINE)
    if day_pattern.search(html_text):
        return day_pattern.sub(rf"\1\n{formatted_obj},", html_text, count=1)

    dec_block_pattern = re.compile(r"(const\s+decEvents\s*=\s*\{)")
    if not dec_block_pattern.search(html_text):
        raise RuntimeError("Could not locate `const decEvents = {` in index.html.")

    new_day_entry = f"\n    {day}: [\n{formatted_obj}\n    ],"
    return dec_block_pattern.sub(rf"\1{new_day_entry}", html_text, count=1)


def main() -> None:
    seen = set(json.loads(SEEN_FILE.read_text(encoding="utf-8"))) if SEEN_FILE.exists() else set()
    fresh = [item for item in fetch_recent_items() if item["link"] not in seen]

    if not fresh:
        print("No unseen feed items.", flush=True)
        return

    now_utc = datetime.now(timezone.utc)
    run_iso_date = now_utc.strftime("%Y-%m-%d")
    run_display_date = now_utc.strftime("%b %d, %Y").replace(" 0", " ")

    prompt = f"""Review these cybersecurity news items and return ONLY confirmed cybersecurity breaches, active zero-day exploitations, ransomware incidents, or major infrastructure cyberattacks (exclude non-malicious outages, product deals, webinars, and opinion pieces).

For each qualifying item, return:
- "title": concise incident title
- "actor": threat actor name or "Unknown"
- "december_day": integer 1..31 if the incident occurred/surfaced in December 2026, otherwise null
- "summary": 1-2 sentence overview
- "services": affected systems, platforms, or products
- "duration": timeline or window (or note if undisclosed)
- "impact": scope, affected count, or financial/operational impact (or note if undisclosed)
- "links": array of 2 objects {{"label": "Source Name", "url": "https://..."}}

Output ONLY valid JSON matching this exact structure (no markdown fences):
{{
  "incidents": [
    {{
      "title": "...",
      "actor": "Unknown",
      "december_day": 14,
      "summary": "...",
      "services": "...",
      "duration": "...",
      "impact": "...",
      "links": [
        {{"label": "BleepingComputer", "url": "https://..."}}
      ]
    }}
  ]
}}

Candidate items:
{json.dumps(fresh, indent=2)}
"""

    raw_response = call_gemini(prompt)
    parsed = extract_json_object(raw_response)
    qualifying = parsed.get("incidents") or []

    html_text = HTML_FILE.read_text(encoding="utf-8")
    added_count = 0

    for item in qualifying:
        day = item.get("december_day")
        if isinstance(day, int) and 1 <= day <= 31:
            event_obj = {
                "title": str(item.get("title") or "Untitled Incident").strip(),
                "actor": str(item.get("actor") or "Unknown").strip(),
                "addedOn": run_iso_date,
                "summary": str(item.get("summary") or "").strip(),
                "services": str(item.get("services") or "Undisclosed").strip(),
                "duration": str(item.get("duration") or "Undisclosed").strip(),
                "impact": str(item.get("impact") or "Undisclosed").strip(),
                "links": item.get("links") if isinstance(item.get("links"), list) else [],
            }
            html_text = insert_december_event(html_text, day, event_obj)
            added_count += 1

    if added_count > 0:
        html_text = re.sub(r'const LATEST_BATCH_DATE = "[^"]*";', f'const LATEST_BATCH_DATE = "{run_iso_date}";', html_text, count=1)
        html_text = re.sub(
            r'(<p class="last-updated" id="last-updated">Last updated: )[^<]*(</p>)',
            rf"\g<1>{run_display_date}\g<2>",
            html_text,
            count=1,
        )
        HTML_FILE.write_text(html_text, encoding="utf-8")

    seen.update(item["link"] for item in fresh)
    SEEN_FILE.write_text(json.dumps(sorted(seen), indent=2) + "\n", encoding="utf-8")
    print(f"Processed {len(fresh)} new feed items; added {added_count} qualifying incidents.", flush=True)


if __name__ == "__main__":
    main()
