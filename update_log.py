import json
import os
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
    "https://feeds.arstechnica.com/arstechnica/index",
]

SEEN_FILE = Path("seen_urls.json")
HTML_FILE = Path("index.html")
API_KEY = os.environ["GEMINI_API_KEY"]
PRIMARY_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
FALLBACK_MODELS = [
    m.strip()
    for m in os.environ.get(
        "GEMINI_FALLBACK_MODELS", "gemini-3.7-flash,gemini-3.8-flash"
    ).split(",")
    if m.strip()
]


def fetch_recent_items(max_per_feed: int = 6) -> list[dict]:
    items = []
    for url in FEEDS:
        req = urllib.request.Request(url, headers={"User-Agent": "IncidentLogBot/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                root = ET.fromstring(resp.read())
        except Exception as exc:
            print(f"Skipping {url}: {exc}")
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
                        "summary": desc[:400],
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
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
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
    models_to_try = []
    for m in [PRIMARY_MODEL, *FALLBACK_MODELS]:
        if m and m not in models_to_try:
            models_to_try.append(m)

    last_error = None
    for model_name in models_to_try:
        for attempt in range(1, 3):
            try:
                text = _post_generate(model_name, prompt)
                print(f"Generated response using model: {model_name}")
                return text
            except (urllib.error.HTTPError, TimeoutError, urllib.error.URLError) as exc:
                if isinstance(exc, urllib.error.HTTPError):
                    body = exc.read().decode("utf-8", errors="replace")
                    detail = f"HTTP {exc.code} {exc.reason} — {body}"
                    retryable = exc.code in (429, 500, 503, 504)
                else:
                    detail = str(exc)
                    retryable = True

                last_error = f"Gemini API error ({model_name}, attempt {attempt}): {detail}"
                print(last_error)
                if retryable and attempt < 2:
                    time.sleep(5 * attempt)
                    continue
                break

    raise RuntimeError(last_error or "Unknown Gemini API error")


def _safe_url(url: str) -> str:
    cleaned = url.strip()
    if cleaned.startswith(("https://", "http://")):
        return cleaned
    return "#"


def normalize_incident(inc: dict) -> dict | None:
    day = inc.get("day")
    if isinstance(day, str) and day.isdigit():
        day = int(day)
    if not isinstance(day, int) or day < 1 or day > 31:
        return None

    title = str(inc.get("title", "")).strip()
    summary = str(inc.get("summary", "")).strip()
    if not title or not summary:
        return None

    links = []
    for lk in inc.get("links") or []:
        if isinstance(lk, dict) and lk.get("url"):
            links.append(
                {
                    "label": str(lk.get("label", "Source")).strip() or "Source",
                    "url": _safe_url(str(lk.get("url", ""))),
                }
            )
    if len(links) < 2:
        links.append({"label": "BleepingComputer", "url": "https://www.bleepingcomputer.com/"})

    return {
        "day": day,
        "event": {
            "title": title,
            "summary": summary,
            "services": str(inc.get("services", "Not specified")).strip() or "Not specified",
            "duration": str(inc.get("duration", "Not specified")).strip() or "Not specified",
            "impact": str(inc.get("impact", "Not specified")).strip() or "Not specified",
            "links": links[:2],
        },
    }


def append_to_dec_events(current_html: str, normalized_items: list[dict]) -> str:
    by_day: dict[int, list[dict]] = {}
    for entry in normalized_items:
        by_day.setdefault(entry["day"], []).append(entry["event"])

    updated_html = current_html
    for day, new_events in sorted(by_day.items()):
        events_json = ",\n        ".join(json.dumps(ev, ensure_ascii=False) for ev in new_events)
        day_pattern = rf"(^\s*{day}\s*:\s*\[)(.*?)(\n\s*\],?)"
        match = re.search(day_pattern, updated_html, flags=re.MULTILINE | re.DOTALL)
        if match:
            existing_body = match.group(2).rstrip()
            sep = ",\n        " if existing_body.strip() else "\n        "
            replacement = f"{match.group(1)}{existing_body}{sep}{events_json}{match.group(3)}"
            updated_html = (
                updated_html[: match.start()] + replacement + updated_html[match.end() :]
            )
        else:
            dec_match = re.search(r"(const decEvents = \{\n)", updated_html)
            if not dec_match:
                raise RuntimeError("Could not locate decEvents in index.html.")
            new_day_block = f"    {day}: [\n        {events_json}\n      ],\n"
            insert_at = dec_match.end()
            updated_html = (
                updated_html[:insert_at] + new_day_block + updated_html[insert_at:]
            )

    return updated_html


def main() -> None:
    seen = set(json.loads(SEEN_FILE.read_text(encoding="utf-8"))) if SEEN_FILE.exists() else set()
    all_items = fetch_recent_items()
    fresh = [item for item in all_items if item["link"] not in seen]

    if not fresh:
        print("No unseen feed items.")
        return

    prompt = f"""Filter these cybersecurity news items and return ONLY a JSON array of confirmed cybersecurity breaches, active zero-day exploitations, ransomware attacks, or major infrastructure cyberattacks (exclude non-malicious outages, product deals, webinars, and opinion pieces). If none qualify, return [].

Each object in the JSON array must have:
- "day": integer day of December 2026 (1-31) based on when the incident occurred or was reported
- "title": concise incident title
- "summary": 1-2 sentence factual summary
- "services": affected systems/services
- "duration": reported timeline/duration
- "impact": reported impact or record/host count
- "links": array of 2 objects {{"label": "Source name", "url": "https://..."}} from the provided items

Items:
{json.dumps(fresh[:25], indent=2)}
"""
    raw_json = call_gemini(prompt).strip()
    raw_json = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_json, flags=re.IGNORECASE).strip()
    raw_incidents = json.loads(raw_json)

    seen.update(item["link"] for item in fresh)
    SEEN_FILE.write_text(json.dumps(sorted(seen), indent=2) + "\n", encoding="utf-8")

    normalized = [
        item for inc in raw_incidents if isinstance(inc, dict) and (item := normalize_incident(inc))
    ]
    if not normalized:
        print("No qualifying December calendar incidents found; index.html unchanged.")
        return

    current_html = HTML_FILE.read_text(encoding="utf-8")
    updated_html = append_to_dec_events(current_html, normalized)
    HTML_FILE.write_text(updated_html, encoding="utf-8")
    print(f"Added {len(normalized)} calendar incidents to index.html.")


if __name__ == "__main__":
    main()
