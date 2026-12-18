from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
import os
import random
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit, urlunsplit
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


def js_json(obj) -> str:
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
    )


def normalize_url(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    try:
        parts = urlsplit(cleaned)
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            return ""
        path = parts.path or "/"
        if path != "/":
            path = path.rstrip("/")
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, "", ""))
    except Exception:
        return cleaned


def parse_pub_timestamp(pub_date: str) -> float:
    raw = (pub_date or "").strip()
    if not raw:
        return 0.0
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).timestamp()
    except Exception:
        return 0.0


def extract_december_day(pub_date: str) -> int | None:
    raw = (pub_date or "").strip()
    if not raw:
        return None
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        if dt_utc.year == 2026 and dt_utc.month == 12:
            return dt_utc.day
    except Exception:
        pass

    for pattern in (
        r"\b2026-12-(\d{2})\b",
        r"\b(\d{1,2})\s+Dec(?:ember)?(?:,\s*2026|\s+2026)?\b",
        r"\bDec(?:ember)?\s+(\d{1,2})(?:,\s*2026)?\b",
    ):
        m = re.search(pattern, raw, flags=re.IGNORECASE)
        if m:
            day = int(m.group(1))
            if 1 <= day <= 31:
                return day
    return None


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
    day = extract_december_day(item.get("pubDate") or "")
    return day is not None and day in force_days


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
            norm = normalize_url(link)
            if title and norm:
                items.append(
                    {
                        "title": title,
                        "link": link,
                        "norm_url": norm,
                        "pubDate": pub_date,
                        "summary": desc[:400],
                    }
                )
    items.sort(key=lambda x: parse_pub_timestamp(x.get("pubDate") or ""), reverse=True)
    return items


def _post_generate(model_name: str, prompt: str) -> str:
    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model_name}:generateContent"
    )
    payload = js_json(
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


def _as_text(value, default: str = "") -> str:
    if isinstance(value, list):
        text = ", ".join(str(x).strip() for x in value if str(x).strip())
        return text or default
    text = str(value or "").strip()
    return text or default


def insert_december_events(
    html_text: str,
    new_incidents: list[dict],
    batch_items: list[dict],
    added_at_iso: str,
) -> tuple[str, int]:
    dec_match = re.search(r"(const decEvents = \{)(.*?)(\n  \};)", html_text, flags=re.DOTALL)
    if not dec_match:
        raise RuntimeError("Could not locate `const decEvents = { ... };` in index.html.")

    prefix, body, suffix = dec_match.group(1), dec_match.group(2), dec_match.group(3)
    existing_norm_urls = {
        normalize_url(u)
        for u in re.findall(r'"url"\s*:\s*"([^"]+)"', body)
        if normalize_url(u)
    }
    seen_batch_urls: set[str] = set()
    seen_batch_titles: set[str] = set()
    by_day: dict[int, list[dict]] = {}

    for inc in new_incidents:
        if not isinstance(inc, dict):
            continue

        src_idx = inc.get("source_index")
        matched_item = None
        if isinstance(src_idx, int) and 0 <= src_idx < len(batch_items):
            matched_item = batch_items[src_idx]

        day = extract_december_day(matched_item.get("pubDate") if matched_item else "")
        if day is None:
            raw_day = inc.get("december_day")
            if isinstance(raw_day, str) and raw_day.isdigit():
                raw_day = int(raw_day)
            if isinstance(raw_day, int) and 1 <= raw_day <= 31:
                day = raw_day
        if day is None:
            continue

        title = _as_text(inc.get("title"))
        if not title:
            continue
        norm_title = re.sub(r"\s+", " ", title.lower())
        if norm_title in seen_batch_titles or f'"{title}"' in body:
            continue

        allowed_by_norm = {
            item["norm_url"]: item for item in batch_items if item.get("norm_url")
        }
        links = []
        for lk in inc.get("links") or []:
            if isinstance(lk, dict) and lk.get("url"):
                cand_norm = normalize_url(str(lk["url"]))
                if cand_norm and cand_norm in allowed_by_norm:
                    src_entry = allowed_by_norm[cand_norm]
                    links.append(
                        {
                            "label": _as_text(lk.get("label") or src_entry["title"], src_entry["title"]),
                            "url": src_entry["link"],
                        }
                    )

        if not links and matched_item and matched_item.get("link"):
            links.append(
                {
                    "label": matched_item["title"],
                    "url": matched_item["link"],
                }
            )

        primary_norm = normalize_url(links[0]["url"]) if links else ""
        if primary_norm and (primary_norm in existing_norm_urls or primary_norm in seen_batch_urls):
            continue

        if primary_norm:
            seen_batch_urls.add(primary_norm)
            existing_norm_urls.add(primary_norm)
        seen_batch_titles.add(norm_title)

        by_day.setdefault(day, []).append(
            {
                "title": title,
                "threatActor": _as_text(inc.get("actor"), "Unknown"),
                "addedAt": added_at_iso,
                "summary": _as_text(inc.get("summary")),
                "services": _as_text(inc.get("services"), "Not specified."),
                "duration": _as_text(inc.get("duration"), "Not specified."),
                "impact": _as_text(inc.get("impact"), "Not specified."),
                "links": links[:2],
            }
        )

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
            stripped = updated_body.rstrip()
            if stripped and not stripped.endswith(","):
                stripped += ","
            new_block = f"\n    {day}: [\n        {items_js}\n    ],"
            updated_body = stripped + new_block

    updated_section = f"{prefix}{updated_body}{suffix}"
    new_html = html_text[: dec_match.start()] + updated_section + html_text[dec_match.end() :]
    return new_html, inserted_total


def main() -> None:
    force_days = parse_force_days()
    raw_seen = json.loads(SEEN_FILE.read_text(encoding="utf-8")) if SEEN_FILE.exists() else []
    seen = {normalize_url(u) or str(u).strip() for u in raw_seen if str(u).strip()}
    all_items = fetch_recent_items()

    candidates = [
        item for item in all_items
        if (item["norm_url"] not in seen) or matches_force_day(item, force_days)
    ]

    if not candidates:
        print("No unseen or forced feed items.", flush=True)
        print("Summary: model=none (no candidate feed items)", flush=True)
        return

    batch_items = candidates[:30]
    added_at_iso = datetime.now(timezone.utc).isoformat()

    prompt = (
        "Extract ONLY genuine, notable cybersecurity incidents, breaches, attacks, or actively "
        "exploited vulnerabilities from these feed items. Return ONLY a valid JSON array "
        "(no markdown fences, no commentary). Each object must have:\n"
        '- "source_index": integer index (0..N-1) of the matching item in Feed items\n'
        '- "title": concise incident title (string)\n'
        '- "december_day": integer 1-31 if the incident occurred/was reported in December 2026, else null\n'
        '- "actor": named threat group/nation-state/extortion group if reported, or "Unknown" if unknown/unattributed (string)\n'
        '- "summary": 1-2 sentence summary (string)\n'
        '- "services": affected systems/services (string, not a list)\n'
        '- "duration": timeframe/duration (string)\n'
        '- "impact": known impact/scope (string)\n'
        '- "links": array of 1-2 objects with {"label": "...", "url": "..."} using ONLY URLs from Feed items\n\n'
        "Feed items:\n"
        + js_json(batch_items)
    )

    raw_response, used_model = call_gemini(prompt)
    incidents = parse_json_array(raw_response)

    current_html = HTML_FILE.read_text(encoding="utf-8")
    updated_html, inserted_count = insert_december_events(
        current_html, incidents, batch_items, added_at_iso
    )

    if inserted_count > 0 and updated_html != current_html:
        HTML_FILE.write_text(updated_html, encoding="utf-8")
        status_note = f"inserted {inserted_count} incident(s)"
    else:
        status_note = "no new December incidents inserted"

    seen.update(item["norm_url"] for item in batch_items if item.get("norm_url"))
    SEEN_FILE.write_text(json.dumps(sorted(seen), indent=2) + "\n", encoding="utf-8")
    forced_label = f" | force_days={sorted(force_days)}" if force_days else ""
    print(f"Summary: model={used_model} | processed={len(batch_items)} | {status_note}{forced_label}", flush=True)


if __name__ == "__main__":
    main()
