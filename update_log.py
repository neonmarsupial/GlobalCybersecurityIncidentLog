from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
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

MODEL_CHAIN = list(
    dict.fromkeys(
        [
            m.strip()
            for m in (
                os.environ.get(
                    "GEMINI_MODEL_CHAIN",
                    "gemini-3.1-flash-lite,gemini-3.6-flash,gemini-4-hydrogen,gemini-4-neon",
                ).split(",")
            )
            if m.strip()
        ]
    )
)

VALID_CATEGORIES = {"zeroday", "breach", "disruption", "advisory"}
REQUEST_TIMEOUT = 180
MAX_ATTEMPTS_PER_MODEL = 3
RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504}


def _as_text(value, default: str) -> str:
    if isinstance(value, list):
        joined = ", ".join(str(x).strip() for x in value if str(x).strip())
        return joined or default
    text = str(value or "").strip()
    return text or default


def parse_force_days() -> set[int]:
    raw = os.environ.get("FORCE_DAYS", "")
    days: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if token.isdigit():
            val = int(token)
            if 1 <= val <= 31:
                days.add(val)
    return days


def matches_force_day(item: dict, force_days: set[int]) -> bool:
    if not force_days:
        return False
    pub_date = (item.get("pubDate") or "").strip()
    if not pub_date:
        return False

    try:
        dt = parsedate_to_datetime(pub_date)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        if dt_utc.year == 2026 and dt_utc.month == 12 and dt_utc.day in force_days:
            return True
    except Exception:
        pass

    m_rfc = re.search(r"\b(\d{1,2})\s+Dec\b", pub_date, flags=re.IGNORECASE)
    if m_rfc and int(m_rfc.group(1)) in force_days:
        return True
    m_iso = re.search(r"\b2026-12-(\d{2})\b", pub_date)
    if m_iso and int(m_iso.group(1)) in force_days:
        return True
    return False


def fetch_recent_items(max_per_feed: int = 10) -> list[dict]:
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
                        "summary": desc[:400],
                    }
                )
    return items


def _post_generate(model_name: str, prompt: str) -> str:
    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model_name}:generateContent"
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
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": API_KEY,
        },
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


def call_gemini(prompt: str) -> tuple[str, str]:
    last_error = None

    for model_name in MODEL_CHAIN:
        for attempt in range(1, MAX_ATTEMPTS_PER_MODEL + 1):
            try:
                text = _post_generate(model_name, prompt)
                print(f"Generated response using model: {model_name}", flush=True)
                return text, model_name
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace")
                last_error = (
                    f"Gemini API error ({model_name}, attempt {attempt}): "
                    f"HTTP {exc.code} {exc.reason} - {body}"
                )
                print(last_error, flush=True)
                if exc.code not in RETRYABLE_HTTP_CODES:
                    break
            except (TimeoutError, urllib.error.URLError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
                last_error = (
                    f"Gemini API error ({model_name}, attempt {attempt}): {exc}"
                )
                print(last_error, flush=True)

            if attempt < MAX_ATTEMPTS_PER_MODEL:
                delay = min(30.0, (4.0 * (2 ** (attempt - 1))) + random.uniform(0.5, 2.0))
                print(f"Waiting {delay:.1f}s before retry...", flush=True)
                time.sleep(delay)

    raise RuntimeError(last_error or "Unknown Gemini API error")


def parse_json_array(raw_text: str) -> list[dict]:
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text.strip(), flags=re.IGNORECASE).strip()
    match = re.search(r"\[.*\]", cleaned, flags=re.DOTALL)
    json_str = match.group(0) if match else cleaned
    parsed = json.loads(json_str)
    if not isinstance(parsed, list):
        raise ValueError("Expected a JSON array from Gemini.")
    return parsed


def _safe_url(url: str) -> str:
    cleaned = url.strip()
    if cleaned.startswith(("https://", "http://")):
        return cleaned
    return "#"


def _normalize_category(value, title: str, summary: str) -> str:
    raw = str(value or "").strip().lower()
    if raw in VALID_CATEGORIES:
        return raw
    text = f"{title} {summary}".lower()
    if re.search(r"cve-|zero-day|0-day|\bkev\b|pre-patch|unpatched", text):
        return "zeroday"
    if re.search(r"risk warning|advisory|sanction|cutoff", text):
        return "advisory"
    if re.search(r"ransomware|ddos|denial-of-service|offline|shutdown|disrupt|malware", text):
        return "disruption"
    return "breach"


def _normalize_verified(value, actor: str, summary: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"false", "0", "no", "unverified"}:
        return False
    text = f"{actor} {summary}".lower()
    if any(k in text for k in ("unverified", "unconfirmed", "forum", "social-media", "x and reddit", "alleged")):
        return False
    return True


def js_json(obj) -> str:
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
    )


def insert_december_events(html_text: str, new_incidents: list[dict], batch_date: str) -> tuple[str, int]:
    dec_match = re.search(r"(const decEvents = \{)(.*?)(\n  \};)", html_text, flags=re.DOTALL)
    if not dec_match:
        raise RuntimeError("Could not locate `const decEvents = { ... };` in index.html.")

    prefix, body, suffix = dec_match.group(1), dec_match.group(2), dec_match.group(3)
    by_day: dict[int, list[dict]] = {}

    for inc in new_incidents:
        if not isinstance(inc, dict):
            continue
        day = inc.get("december_day")
        if isinstance(day, str) and day.isdigit():
            day = int(day)
        if not isinstance(day, int) or not (1 <= day <= 31):
            continue

        title = _as_text(inc.get("title"), "")
        if not title or title in body:
            continue

        actor = _as_text(inc.get("actor"), "Unknown")
        summary = _as_text(inc.get("summary"), "")
        category = _normalize_category(inc.get("category"), title, summary)
        verified = _normalize_verified(inc.get("verified"), actor, summary)

        links = []
        for lk in inc.get("links") or []:
            if isinstance(lk, dict) and lk.get("url"):
                links.append(
                    {
                        "label": _as_text(lk.get("label"), str(lk["url"])),
                        "url": _safe_url(str(lk["url"])),
                    }
                )
        if not links and inc.get("url"):
            links.append(
                {
                    "label": _as_text(inc.get("source"), "Source"),
                    "url": _safe_url(str(inc["url"])),
                }
            )

        entry = {
            "title": title,
            "actor": actor,
            "category": category,
            "addedOn": batch_date,
            "summary": summary,
            "services": _as_text(inc.get("services"), "Not specified."),
            "duration": _as_text(inc.get("duration"), "Not specified."),
            "impact": _as_text(inc.get("impact"), "Not specified."),
            "links": links[:2],
        }
        if not verified:
            entry["verified"] = False

        by_day.setdefault(day, []).append(entry)

    if not by_day:
        return html_text, 0

    inserted_total = sum(len(v) for v in by_day.values())
    updated_body = body
    for day, items in sorted(by_day.items()):
        items_js = ",\n        ".join(js_json(ev) for ev in items)
        day_pattern = rf"(    {day}:\s*\[)(.*?)(\n    \],?)"
        m = re.search(day_pattern, updated_body, flags=re.DOTALL)
        if m:
            existing_inner = m.group(2).rstrip()
            sep = ",\n        " if existing_inner else "\n        "
            replacement = f"{m.group(1)}{existing_inner}{sep}{items_js}{m.group(3)}"
            updated_body = updated_body[: m.start()] + replacement + updated_body[m.end() :]
        else:
            updated_body = updated_body.rstrip().rstrip(",")
            new_block = f",\n    {day}: [\n        {items_js}\n    ]"
            updated_body = updated_body + new_block

    updated_html = f"{prefix}{updated_body}{suffix}"
    new_html = html_text[: dec_match.start()] + updated_html + html_text[dec_match.end() :]

    new_html = re.sub(
        r'const LATEST_BATCH_DATE = "[^"]+";',
        f'const LATEST_BATCH_DATE = "{batch_date}";',
        new_html,
        count=1,
    )
    pretty_date = datetime.now(timezone.utc).strftime("%b %d, %Y").replace(" 0", " ")
    new_html = re.sub(
        r'<p class="last-updated" id="last-updated">Last updated: [^<]+</p>',
        f'<p class="last-updated" id="last-updated">Last updated: {pretty_date}</p>',
        new_html,
        count=1,
    )
    return new_html, inserted_total


def main() -> None:
    force_days = parse_force_days()
    seen = set(json.loads(SEEN_FILE.read_text(encoding="utf-8"))) if SEEN_FILE.exists() else set()
    all_items = fetch_recent_items()

    candidates = [
        item for item in all_items
        if (item["link"] not in seen) or matches_force_day(item, force_days)
    ]

    if not candidates:
        print("No unseen or forced feed items.", flush=True)
        print("Summary: model=none (no candidate feed items)", flush=True)
        return

    batch_items = candidates[:30]
    batch_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    prompt = (
        "Extract ONLY genuine, notable cybersecurity incidents, breaches, attacks, actively "
        "exploited vulnerabilities, or major advisories/sanctions/cutoffs from these feed items. "
        "Return ONLY a valid JSON array (no markdown fences, no commentary). Each object must have:\n"
        '- "title": concise incident title\n'
        '- "december_day": integer 1-31 if the incident occurred/was reported in December 2026, else null\n'
        '- "actor": named threat group/nation-state/extortion group if reported, or "Unknown" if unknown/unattributed\n'
        '- "category": one of "zeroday", "breach", "disruption", or "advisory" (use "advisory" for non-breach warnings, sanctions, or preventive cutoffs)\n'
        '- "verified": boolean; false if the item rests solely on social media, forum claims, or unverified reports, otherwise true\n'
        '- "summary": 1-2 sentence summary\n'
        '- "services": affected systems/services\n'
        '- "duration": timeframe/duration\n'
        '- "impact": known impact/scope\n'
        '- "links": array of 1-2 objects with {"label": "...", "url": "..."}\n\n'
        "Feed items:\n"
        + json.dumps(batch_items, ensure_ascii=False)
    )

    raw_response, used_model = call_gemini(prompt)
    incidents = parse_json_array(raw_response)

    current_html = HTML_FILE.read_text(encoding="utf-8")
    updated_html, inserted_count = insert_december_events(current_html, incidents, batch_date)

    if inserted_count > 0 and updated_html != current_html:
        HTML_FILE.write_text(updated_html, encoding="utf-8")
        status_note = f"inserted {inserted_count} incident(s)"
    else:
        status_note = "no new December incidents inserted"

    seen.update(item["link"] for item in batch_items)
    SEEN_FILE.write_text(json.dumps(sorted(seen), indent=2) + "\n", encoding="utf-8")
    forced_label = f" | force_days={sorted(force_days)}" if force_days else ""
    print(f"Summary: model={used_model} | processed={len(batch_items)} | {status_note}{forced_label}", flush=True)


if __name__ == "__main__":
    main()
