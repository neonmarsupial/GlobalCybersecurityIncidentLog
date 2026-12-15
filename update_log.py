import datetime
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
    "https://feeds.arstechnica.com/arstechnica/index",
]

SEEN_FILE = Path("seen_urls.json")
HTML_FILE = Path("index.html")
API_KEY = os.environ["GEMINI_API_KEY"]

# Fallback chain across less-congested available models
PRIMARY_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.1-flash-lite")
MODEL_CHAIN = [
    PRIMARY_MODEL,
    "gemini-3.6-flash",
    "gemini-4-hydrogen",
    "gemini-4-neon",
    "gemini-3.5-flash-lite",
]
# Deduplicate while preserving order
MODEL_CHAIN = list(dict.fromkeys(m for m in MODEL_CHAIN if m))


def fetch_recent_items(max_per_feed: int = 8) -> list[dict]:
    items = []
    for url in FEEDS:
        req = urllib.request.Request(url, headers={"User-Agent": "IncidentLogBot/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                root = ET.fromstring(resp.read())
        except Exception as exc:
            print(f"Skipping {url}: {exc}")
            continue

        # Handle standard RSS (<item>) and Atom (<entry>) feeds
        entries = root.findall(".//item")
        if not entries:
            entries = root.findall(".//{http://www.w3.org/2005/Atom}entry")

        for entry in entries[:max_per_feed]:
            title = (
                entry.findtext("title")
                or entry.findtext("{http://www.w3.org/2005/Atom}title")
                or ""
            ).strip()

            link = (entry.findtext("link") or "").strip()
            if not link:
                atom_link = entry.find("{http://www.w3.org/2005/Atom}link")
                if atom_link is not None:
                    link = (atom_link.attrib.get("href") or "").strip()

            pub_date = (
                entry.findtext("pubDate")
                or entry.findtext("{http://www.w3.org/2005/Atom}updated")
                or entry.findtext("{http://www.w3.org/2005/Atom}published")
                or ""
            ).strip()

            raw_desc = (
                entry.findtext("description")
                or entry.findtext("{http://www.w3.org/2005/Atom}summary")
                or entry.findtext("{http://www.w3.org/2005/Atom}content")
                or ""
            )
            desc = re.sub(r"<[^>]+>", "", raw_desc).strip()

            if title and link:
                items.append(
                    {
                        "title": title,
                        "link": link,
                        "pubDate": pub_date,
                        "summary": desc[:600],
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

    return data["candidates"][0]["content"]["parts"][0]["text"]


def call_gemini_with_fallback(prompt: str) -> tuple[str, str]:
    last_error = None
    for model_name in MODEL_CHAIN:
        for attempt in range(1, 4):
            try:
                text = _post_generate(model_name, prompt)
                return text, model_name
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace")
                last_error = f"{model_name} HTTP {exc.code}: {body[:300]}"
                print(f"Attempt {attempt} failed for {model_name}: HTTP {exc.code}")
                if exc.code == 404:
                    # Model unavailable on key; jump immediately to next model
                    break
                if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                    sleep_s = (2**attempt) + random.uniform(0.5, 2.0)
                    time.sleep(sleep_s)
                    continue
                break
            except Exception as exc:
                last_error = f"{model_name} error: {exc}"
                print(f"Attempt {attempt} failed for {model_name}: {exc}")
                if attempt < 3:
                    time.sleep((2**attempt) + random.uniform(0.5, 2.0))
                    continue
                break

    raise RuntimeError(f"All Gemini models failed. Last error: {last_error}")


def extract_existing_titles(html_text: str) -> list[str]:
    return re.findall(r'title:\s*"([^"]+)"', html_text)


def extract_qualifying_incidents(fresh_items: list[dict], existing_titles: list[str]) -> list[dict]:
    prompt = f"""You are a cybersecurity threat intelligence editor maintaining the "Global Cybersecurity Incident Log".
Review the candidate RSS items below and extract ONLY confirmed, significant cybersecurity incidents:
- Confirmed data breaches and extortion leaks
- Active zero-day exploitations or CISA KEV additions
- Major ransomware attacks or infrastructure cyberattacks
- Critical supply-chain compromises

EXCLUDE:
- Non-malicious IT outages, accidental misconfigurations without intrusion, software updates/patches without active exploitation, product reviews, webinars, opinion pieces, and duplicates of existing titles listed below.

Existing incident titles already on the site (do not duplicate these):
{json.dumps(existing_titles[-80:], indent=2)}

Return a JSON array of objects. If none qualify, return [].
Each object MUST use these exact keys:
- "day": integer 1 through 31 representing the December 2026 day the incident occurred or was disclosed (use null if it occurred in a different month/year).
- "title": concise, factual headline (string).
- "threatActor": confirmed or claimed threat group/nation-state, or "Unknown" if unattributed/unconfirmed, or "N/A" if not applicable (string).
- "summary": 1-2 sentence neutral, factual summary (string).
- "services": affected systems, platforms, or data types (string).
- "duration": disclosure date, dwell window, or containment status (string).
- "impact": concrete victim count, record volume, or operational impact (string).
- "links": array of at least 2 objects with {{"label": "Outlet Name", "url": "https://..."}} using the source article URL and a second relevant non-partisan advisory/coverage URL (e.g., CISA KEV or another outlet).

Candidate RSS items:
{json.dumps(fresh_items, indent=2)}
"""
    raw_text, used_model = call_gemini_with_fallback(prompt)
    print(f"Generated response using model: {used_model}")

    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text.strip())
    parsed = json.loads(cleaned)
    if not isinstance(parsed, list):
        raise ValueError("Expected a JSON list of incident objects from Gemini.")
    return parsed


def format_js_event(ev: dict, added_iso: str) -> str:
    links = []
    for lk in ev.get("links") or []:
        if isinstance(lk, dict) and lk.get("url"):
            links.append(
                {
                    "label": str(lk.get("label") or lk["url"]).strip(),
                    "url": str(lk["url"]).strip(),
                }
            )
    if len(links) < 2:
        links.append(
            {
                "label": "CISA Known Exploited Vulnerabilities Catalog",
                "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            }
        )

    event_obj = {
        "title": str(ev.get("title") or "Untitled Security Incident").strip(),
        "threatActor": str(ev.get("threatActor") or "Unknown").strip() or "Unknown",
        "addedDate": added_iso,
        "summary": str(ev.get("summary") or "").strip(),
        "services": str(ev.get("services") or "Not specified.").strip(),
        "duration": str(ev.get("duration") or "Disclosed December 2026.").strip(),
        "impact": str(ev.get("impact") or "Scope under investigation.").strip(),
        "links": links,
    }

    lines = ["      {"]
    for key in ("title", "threatActor", "addedDate", "summary", "services", "duration", "impact"):
        lines.append(f"        {key}: {json.dumps(event_obj[key], ensure_ascii=False)},")
    lines.append("        links: [")
    for idx, lk in enumerate(event_obj["links"]):
        comma = "," if idx < len(event_obj["links"]) - 1 else ""
        lines.append(
            f"          {{ label: {json.dumps(lk['label'], ensure_ascii=False)}, "
            f"url: {json.dumps(lk['url'], ensure_ascii=False)} }}{comma}"
        )
    lines.append("        ]")
    lines.append("      }")
    return "\n".join(lines)


def insert_into_dec_events(html_text: str, incidents: list[dict], added_iso: str) -> tuple[str, int]:
    dec_match = re.search(r"(const\s+decEvents\s*=\s*\{)(.*?)(\n  \};)", html_text, flags=re.DOTALL)
    if not dec_match:
        raise RuntimeError("Could not locate `const decEvents = { ... };` block in index.html.")

    prefix, body, suffix = dec_match.group(1), dec_match.group(2), dec_match.group(3)
    existing_titles_lower = {t.lower() for t in extract_existing_titles(html_text)}
    inserted_count = 0

    for ev in incidents:
        day = ev.get("day")
        if not isinstance(day, int) or not (1 <= day <= 31):
            print(f"Skipping non-December or undated item: {ev.get('title')}")
            continue

        title = str(ev.get("title") or "").strip()
        if not title or title.lower() in existing_titles_lower:
            continue

        js_entry = format_js_event(ev, added_iso)
        day_pattern = re.compile(rf"(\b{day}\s*:\s*\[)(.*?)(\n    \])", flags=re.DOTALL)
        day_match = day_pattern.search(body)

        if day_match:
            d_open, d_items, d_close = day_match.group(1), day_match.group(2), day_match.group(3)
            stripped = d_items.rstrip()
            if stripped:
                new_d_items = f"{stripped},\n{js_entry}"
            else:
                new_d_items = f"\n{js_entry}"
            body = body[: day_match.start()] + f"{d_open}{new_d_items}{d_close}" + body[day_match.end() :]
        else:
            # Create a new day key only when an actual qualifying incident exists
            new_day_block = f"\n    {day}: [\n{js_entry}\n    ]"
            if body.rstrip().endswith("]"):
                body = body.rstrip() + "," + new_day_block
            else:
                body = body.rstrip() + new_day_block

        existing_titles_lower.add(title.lower())
        inserted_count += 1

    updated_html = html_text[: dec_match.start()] + f"{prefix}{body}{suffix}" + html_text[dec_match.end() :]
    return updated_html, inserted_count


def main() -> None:
    seen = set(json.loads(SEEN_FILE.read_text(encoding="utf-8"))) if SEEN_FILE.exists() else set()
    fresh = [item for item in fetch_recent_items() if item["link"] not in seen]

    if not fresh:
        print("No unseen feed items.")
        return

    current_html = HTML_FILE.read_text(encoding="utf-8")
    existing_titles = extract_existing_titles(current_html)

    qualifying = extract_qualifying_incidents(fresh, existing_titles)
    added_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    added_count = 0
    if qualifying:
        updated_html, added_count = insert_into_dec_events(current_html, qualifying, added_iso)
        if added_count > 0:
            HTML_FILE.write_text(updated_html, encoding="utf-8")

    seen.update(item["link"] for item in fresh)
    SEEN_FILE.write_text(json.dumps(sorted(seen), indent=2) + "\n", encoding="utf-8")
    print(f"Processed {len(fresh)} unseen items; added {added_count} new incident(s) to index.html.")


if __name__ == "__main__":
    main()
