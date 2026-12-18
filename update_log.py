from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse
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

REQUEST_TIMEOUT = 180
MAX_ATTEMPTS_PER_MODEL = 3
RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504}
MAX_BATCH = 30


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def js_json(obj) -> str:
    """JSON for embedding inside a <script> tag without letting text close it."""
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
    )


def pub_datetime_utc(pub_date: str):
    try:
        dt = parsedate_to_datetime((pub_date or "").strip())
    except Exception:
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _safe_url(url: str) -> str:
    cleaned = (url or "").strip()
    if cleaned.startswith(("https://", "http://")):
        return cleaned
    return "#"


def _as_text(value, default: str = "") -> str:
    if isinstance(value, list):
        text = ", ".join(str(x).strip() for x in value if str(x).strip())
        return text or default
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

    dt = pub_datetime_utc(pub_date)
    if dt and dt.year == 2026 and dt.month == 12 and dt.day in force_days:
        return True

    m_dmy = re.search(r"\b(\d{1,2})\s+Dec(?:ember)?(?:\s+2026)?\b", pub_date, flags=re.IGNORECASE)
    if m_dmy and int(m_dmy.group(1)) in force_days:
        return True

    m_mdy = re.search(r"\bDec(?:ember)?\s+(\d{1,2})(?:,\s*2026)?\b", pub_date, flags=re.IGNORECASE)
    if m_mdy and int(m_mdy.group(1)) in force_days:
        return True

    m_iso = re.search(r"\b2026-12-(\d{2})\b", pub_date)
    if m_iso and int(m_iso.group(1)) in force_days:
        return True

    return False


# ---------------------------------------------------------------------------
# Feeds
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Gemini
# ---------------------------------------------------------------------------

def parse_json_array(raw_text: str) -> list[dict]:
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text.strip(), flags=re.IGNORECASE).strip()
    match = re.search(r"\[.*\]", cleaned, flags=re.DOTALL)
    json_str = match.group(0) if match else cleaned
    parsed = json.loads(json_str)
    if not isinstance(parsed, list):
        raise ValueError("Expected a JSON array from Gemini.")
    return parsed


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
        raise RuntimeError(f"Gemini returned no candidates: {json.dumps(data)[:500]}")
    parts = candidates[0].get("content", {}).get("parts") or []
    text = "".join(part.get("text", "") for part in parts if "text" in part)
    if not text.strip():
        raise RuntimeError(f"Gemini returned empty text: {json.dumps(data)[:500]}")
    return text


def generate_incidents(prompt: str) -> tuple[list[dict], str]:
    """Try each model in order. Retries on transient errors and bad output,
    and falls through to the next model if a model keeps failing."""
    last_error = None

    for model_name in MODEL_CHAIN:
        for attempt in range(1, MAX_ATTEMPTS_PER_MODEL + 1):
            try:
                text = _post_generate(model_name, prompt)
                incidents = parse_json_array(text)
                print(f"Generated response using model: {model_name}", flush=True)
                return incidents, model_name
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace")[:500]
                last_error = (
                    f"Gemini API error ({model_name}, attempt {attempt}): "
                    f"HTTP {exc.code} {exc.reason} - {body}"
                )
                print(last_error, flush=True)
                if exc.code not in RETRYABLE_HTTP_CODES:
                    break  # e.g. 404 bad model name, 400, 403: go to next model
            except (TimeoutError, urllib.error.URLError, RuntimeError, ValueError) as exc:
                # ValueError covers JSONDecodeError and "not an array"
                last_error = f"Gemini error ({model_name}, attempt {attempt}): {exc}"
                print(last_error, flush=True)

            if attempt < MAX_ATTEMPTS_PER_MODEL:
                delay = min(30.0, (4.0 * (2 ** (attempt - 1))) + random.uniform(0.5, 2.0))
                print(f"Waiting {delay:.1f}s before retry...", flush=True)
                time.sleep(delay)

    raise RuntimeError(last_error or "Unknown Gemini API error")


# ---------------------------------------------------------------------------
# HTML insertion
# ---------------------------------------------------------------------------

def insert_december_events(
    html_text: str, new_incidents: list[dict], batch_items: list[dict]
) -> tuple[str, int]:
    dec_match = re.search(r"(const decEvents = \{)(.*?)(\n  \};)", html_text, flags=re.DOTALL)
    if not dec_match:
        raise RuntimeError("Could not locate `const decEvents = { ... };` in index.html.")

    prefix, body, suffix = dec_match.group(1), dec_match.group(2), dec_match.group(3)
    added_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    by_day: dict[int, list[dict]] = {}
    used_links: set[str] = set()

    for inc in new_incidents:
        if not isinstance(inc, dict):
            continue

        idx = inc.get("source_index")
        if isinstance(idx, str) and idx.isdigit():
            idx = int(idx)
        if isinstance(idx, bool) or not isinstance(idx, int) or not (0 <= idx < len(batch_items)):
            continue

        src = batch_items[idx]
        link = _safe_url(src.get("link", ""))
        if link == "#" or link in used_links or link in body:
            continue  # bad URL or already logged

        dt = pub_datetime_utc(src.get("pubDate", ""))
        if not dt or (dt.year, dt.month) != (2026, 12):
            continue  # day comes from the feed date, not the model

        title = _as_text(inc.get("title"))
        if not title:
            continue

        host = urlparse(link).netloc.removeprefix("www.")
        used_links.add(link)
        by_day.setdefault(dt.day, []).append(
            {
                "title": title,
                "threatActor": _as_text(inc.get("actor"), "Unknown"),
                "addedAt": added_at,
                "summary": _as_text(inc.get("summary"), "Not specified."),
                "services": _as_text(inc.get("services"), "Not specified."),
                "duration": _as_text(inc.get("duration"), "Not specified."),
                "impact": _as_text(inc.get("impact"), "Not specified."),
                "links": [{"label": host, "url": link}],
            }
        )

    if not by_day:
        return html_text, 0

    updated_body = body
    for day, items in sorted(by_day.items()):
        items_js = ",\n        ".join(js_json(ev) for ev in items)
        m = re.search(rf"(    {day}:\s*\[)(.*?)(\n    \],?)", updated_body, flags=re.DOTALL)
        if m:
            existing = m.group(2).rstrip()
            sep = ",\n        " if existing else "\n        "
            replacement = f"{m.group(1)}{existing}{sep}{items_js}{m.group(3)}"
            updated_body = updated_body[: m.start()] + replacement + updated_body[m.end():]
        else:
            stripped = updated_body.rstrip()
            if not stripped.endswith(","):
                stripped += ","  # previous last day had no trailing comma
            updated_body = stripped + f"\n    {day}: [\n        {items_js}\n    ],"

    new_html = (
        html_text[: dec_match.start()]
        + f"{prefix}{updated_body}{suffix}"
        + html_text[dec_match.end():]
    )
    return new_html, sum(len(v) for v in by_day.values())


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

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

    # Newest first, so no single feed dominates the batch
    epoch = datetime.min.replace(tzinfo=timezone.utc)
    candidates.sort(key=lambda i: pub_datetime_utc(i["pubDate"]) or epoch, reverse=True)

    batch_items = candidates[:MAX_BATCH]
    indexed = [{"index": i, **item} for i, item in enumerate(batch_items)]

    prompt = (
        "Extract ONLY genuine, notable cybersecurity incidents, breaches, attacks, or actively "
        "exploited vulnerabilities from these feed items. Skip opinion pieces, product news, "
        "advisories that are not incidents, and anything that is not a real security event. "
        "Return ONLY a valid JSON array (no markdown fences, no commentary). "
        "Use at most one object per feed item. Each object must have:\n"
        '- "source_index": the "index" value of the single feed item this incident comes from (integer)\n'
        '- "title": concise incident title (string)\n'
        '- "actor": named threat group/nation-state/extortion group if reported, or "Unknown" '
        "if unknown/unattributed (string)\n"
        '- "summary": 1-2 sentence summary (string)\n'
        '- "services": affected systems/services (string, not a list)\n'
        '- "duration": timeframe/duration (string)\n'
        '- "impact": known impact/scope (string)\n\n'
        "Only use facts present in the feed items. Do not invent URLs or details.\n\n"
        "Feed items:\n"
        + json.dumps(indexed, ensure_ascii=False)
    )

    incidents, used_model = generate_incidents(prompt)

    current_html = HTML_FILE.read_text(encoding="utf-8")
    updated_html, inserted_count = insert_december_events(current_html, incidents, batch_items)

    if inserted_count > 0 and updated_html != current_html:
        HTML_FILE.write_text(updated_html, encoding="utf-8")
        status_note = f"inserted {inserted_count} incident(s)"
    else:
        status_note = "no new December incidents inserted"

    seen.update(item["link"] for item in batch_items)
    SEEN_FILE.write_text(json.dumps(sorted(seen), indent=2) + "\n", encoding="utf-8")
    forced_label = f" | force_days={sorted(force_days)}" if force_days else ""
    print(
        f"Summary: model={used_model} | processed={len(batch_items)} | {status_note}{forced_label}",
        flush=True,
    )


if __name__ == "__main__":
    main()
