import datetime as dt
import email.utils
import json
import os
import pathlib
import random
import re
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

RSS_FEEDS = [
    "https://www.bleepingcomputer.com/feed/",
    "https://www.securityweek.com/feed/",
    "https://securityaffairs.com/feed/",
    "https://feeds.feedburner.com/TheHackersNews",
    "https://www.cisa.gov/news.xml",
]

MODELS = [
    "gemini-3.8-flash",
    "gemini-3.7-flash",
    "gemini-3.5-flash-lite",
]

INDEX_PATH = pathlib.Path("index.html")
SEEN_PATH = pathlib.Path("seen_urls.json")


def load_seen_urls() -> set[str]:
    if not SEEN_PATH.exists():
        return set()
    try:
        data = json.loads(SEEN_PATH.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {str(u).strip() for u in data if u}
        if isinstance(data, dict) and isinstance(data.get("urls"), list):
            return {str(u).strip() for u in data["urls"] if u}
    except Exception:
        pass
    return set()


def save_seen_urls(urls: set[str]) -> None:
    SEEN_PATH.write_text(json.dumps(sorted(urls), indent=2) + "\n", encoding="utf-8")


def parse_force_days() -> set[int]:
    raw = os.environ.get("FORCE_DAYS", "").strip()
    days: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if part.isdigit():
            val = int(part)
            if 1 <= val <= 31:
                days.add(val)
    return days


def entry_day_if_dec_2026(pub_date: str) -> int | None:
    if not pub_date:
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(pub_date)
        if parsed.year == 2026 and parsed.month == 12:
            return parsed.day
    except Exception:
        pass
    return None


def fetch_feed_items(max_per_feed: int = 8) -> list[dict]:
    items: list[dict] = []
    headers = {"User-Agent": "Mozilla/5.0 (compatible; IncidentLogBot/1.0)"}
    for url in RSS_FEEDS:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as resp:
                xml_bytes = resp.read()
            root = ET.fromstring(xml_bytes)
            entries = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
            for entry in entries[:max_per_feed]:
                title = (entry.findtext("title") or entry.findtext("{http://www.w3.org/2005/Atom}title") or "").strip()
                link = (entry.findtext("link") or "").strip()
                if not link:
                    link_el = entry.find("{http://www.w3.org/2005/Atom}link")
                    if link_el is not None:
                        link = (link_el.attrib.get("href") or "").strip()
                pub = (
                    entry.findtext("pubDate")
                    or entry.findtext("{http://www.w3.org/2005/Atom}updated")
                    or ""
                ).strip()
                desc = (
                    entry.findtext("description")
                    or entry.findtext("{http://www.w3.org/2005/Atom}summary")
                    or ""
                ).strip()
                if link:
                    items.append({"title": title, "link": link, "pubDate": pub, "summary": desc[:800]})
        except Exception as exc:
            print(f"Feed warning ({url}): {exc}")
    return items


def call_gemini(prompt: str, api_key: str) -> tuple[str, str]:
    last_err = ""
    for model in MODELS:
        endpoint = (
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            f"?key={api_key}"
        )
        payload = json.dumps({
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"responseMimeType": "application/json"},
        }).encode("utf-8")

        for attempt in range(1, 4):
            try:
                req = urllib.request.Request(
                    endpoint,
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=180) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                text = body["candidates"][0]["content"]["parts"][0]["text"]
                return text, model
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")
                last_err = f"{model}: HTTP {exc.code} {detail}"
                if exc.code in (429, 500, 502, 503, 504):
                    time.sleep(min(20, (2 ** attempt) + random.uniform(0, 2)))
                    continue
                break
            except Exception as exc:
                last_err = f"{model}: {exc}"
                time.sleep(min(15, 2 ** attempt))
    raise RuntimeError(f"Gemini API error: {last_err}")


def extract_incidents(items: list[dict], batch_date: str, api_key: str) -> tuple[list[dict], str]:
    prompt = f"""
You are updating a cybersecurity incident log for {batch_date}.
From these RSS items, extract only concrete cybersecurity incidents, breaches, zero-days, outages, or major AI-security advisories.
Return a JSON array of objects with keys:
- "day": integer 1-31 for December 2026 if applicable, else null
- "title": string
- "actor": string (default "Unknown")
- "category": one of "zeroday", "breach", "disruption", "advisory", "ai"
- "ai": boolean (true if AI/LLM tooling, agentic exploitation, AI-assisted intrusion, or AI supply-chain compromise)
- "ai_notes": string or null
- "summary": string
- "services": string
- "duration": string
- "impact": string
- "link": string
- "link_label": string

Items:
{json.dumps(items, ensure_ascii=False)}
"""
    raw, used_model = call_gemini(prompt, api_key)
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip(), flags=re.S)
    parsed = json.loads(cleaned)
    if not isinstance(parsed, list):
        return [], used_model
    return parsed, used_model


def insert_into_dec_events(html: str, day: int, event_obj: dict) -> str:
    serialized = json.dumps(event_obj, ensure_ascii=False)
    pattern = rf'(\b{day}\s*:\s*\[)'
    if re.search(pattern, html):
        return re.sub(pattern, rf'\1\n        {serialized},', html, count=1)

    anchor = "const decEvents = {"
    if anchor not in html:
        return html
    block = f"\n    {day}: [\n        {serialized}\n    ],"
    return html.replace(anchor, anchor + block, 1)


def main() -> None:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Missing GEMINI_API_KEY")

    batch_date = dt.date.today().isoformat()
    force_days = parse_force_days()
    seen_urls = load_seen_urls()
    feed_items = fetch_feed_items(max_per_feed=8)

    candidates: list[dict] = []
    for item in feed_items:
        day = entry_day_if_dec_2026(item.get("pubDate", ""))
        forced = day is not None and day in force_days
        if item["link"] in seen_urls and not forced:
            continue
        candidates.append(item)

    if not candidates:
        print("No unseen feed items.")
        print("Summary: model=none added=0")
        return

    extracted, used_model = extract_incidents(candidates[:25], batch_date, api_key)
    html = INDEX_PATH.read_text(encoding="utf-8")
    added = 0

    for ev in extracted:
        day = ev.get("day")
        if not isinstance(day, int) or not (1 <= day <= 31):
            continue
        ai_flag = bool(ev.get("ai", False)) or ev.get("category") == "ai"
        entry = {
            "title": (ev.get("title") or "").strip(),
            "actor": (ev.get("actor") or "Unknown").strip() or "Unknown",
            "isNew": True,
            "ai": ai_flag,
            "addedOn": batch_date,
            "summary": (ev.get("summary") or "").strip(),
            "services": (ev.get("services") or "Not specified.").strip(),
            "duration": (ev.get("duration") or "Not specified.").strip(),
            "impact": (ev.get("impact") or "Not specified.").strip(),
            "links": [
                {
                    "label": (ev.get("link_label") or "Source Report").strip(),
                    "url": (ev.get("link") or "https://www.cisa.gov/known-exploited-vulnerabilities-catalog").strip(),
                }
            ],
        }
        if ev.get("ai_notes"):
            entry["ai_notes"] = str(ev["ai_notes"]).strip()
        if not entry["title"]:
            continue
        html = insert_into_dec_events(html, day, entry)
        added += 1

    if added > 0:
        html = re.sub(
            r'const LATEST_BATCH_DATE = "[^"]+";',
            f'const LATEST_BATCH_DATE = "{batch_date}";',
            html,
            count=1,
        )
        INDEX_PATH.write_text(html, encoding="utf-8")

    for item in candidates:
        seen_urls.add(item["link"])
    save_seen_urls(seen_urls)
    print(f"Summary: model={used_model} added={added}")


if __name__ == "__main__":
    main()
