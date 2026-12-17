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

INDEX_PATH = Path("index.html")
SEEN_URLS_PATH = Path("seen_urls.json")

FEEDS = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("Security Affairs", "https://securityaffairs.com/feed"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml"),
    ("Help Net Security", "https://www.helpnetsecurity.com/feed/"),
    ("Ars Technica Security", "https://feeds.arstechnica.com/arstechnica/index"),
]

MODEL_CHAIN = [
    "gemini-3.5-flash-lite",
    "gemini-3.7-flash",
    "gemini-3.8-flash",
]


def load_seen_urls() -> set[str]:
    if not SEEN_URLS_PATH.exists():
        return set()
    try:
        data = json.loads(SEEN_URLS_PATH.read_text(encoding="utf-8"))
        return set(data) if isinstance(data, list) else set()
    except Exception:
        return set()


def save_seen_urls(seen: set[str]) -> None:
    SEEN_URLS_PATH.write_text(json.dumps(sorted(seen), indent=2), encoding="utf-8")


def fetch_rss_items(limit_per_feed: int = 12) -> list[dict]:
    items = []
    headers = {"User-Agent": "GlobalCybersecurityIncidentLog/1.0"}
    for source_name, url in FEEDS:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=20) as resp:
                xml_bytes = resp.read()
            root = ET.fromstring(xml_bytes)
            for node in root.findall(".//item")[:limit_per_feed]:
                title = (node.findtext("title") or "").strip()
                link = (node.findtext("link") or "").strip()
                pub_date = (node.findtext("pubDate") or "").strip()
                desc = re.sub(r"<[^>]+>", " ", (node.findtext("description") or "")).strip()
                desc = re.sub(r"\s+", " ", desc)[:400]
                if title and link:
                    items.append(
                        {
                            "source": source_name,
                            "title": title,
                            "url": link,
                            "pubDate": pub_date,
                            "description": desc,
                        }
                    )
        except Exception as exc:
            print(f"Warning: failed to fetch {source_name} ({url}): {exc}")
    return items


def _post_generate(model_name: str, prompt: str, api_key: str) -> str:
    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model_name}:generateContent?key={api_key}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
        },
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    candidates = body.get("candidates") or []
    if not candidates:
        raise RuntimeError(f"Empty response from {model_name}")
    parts = candidates[0].get("content", {}).get("parts") or []
    return "".join(p.get("text", "") for p in parts).strip()


def call_gemini(prompt: str, api_key: str) -> tuple[str, str]:
    last_err = None
    for model_name in MODEL_CHAIN:
        for attempt in range(2):
            try:
                text = _post_generate(model_name, prompt, api_key)
                print(f"Generated response using model: {model_name}")
                return text, model_name
            except urllib.error.HTTPError as exc:
                last_err = exc
                wait = 2 ** attempt + random.uniform(0.5, 2.0)
                print(f"Gemini API error ({model_name}): HTTP {exc.code} — retrying in {wait:.1f}s")
                time.sleep(wait)
            except Exception as exc:
                last_err = exc
                wait = 2 ** attempt + random.uniform(0.5, 2.0)
                print(f"Gemini request error ({model_name}): {exc} — retrying in {wait:.1f}s")
                time.sleep(wait)
    raise RuntimeError(f"All Gemini models failed: {last_err}")


def extract_existing_dec_titles(html: str) -> list[dict]:
    match = re.search(r"const decEvents = \{(.*?)\n  \};", html, flags=re.DOTALL)
    if not match:
        return []
    block = match.group(1)
    entries = []
    current_day = None
    for line in block.splitlines():
        day_m = re.match(r"^\s*(\d+):\s*\[", line)
        if day_m:
            current_day = int(day_m.group(1))
        title_m = re.search(r'title:\s*"([^"]+)"', line)
        if title_m and current_day is not None:
            entries.append({"day": current_day, "title": title_m.group(1)})
    return entries


def format_event_js(ev: dict, indent: str = "      ") -> str:
    lines = [f"{indent}{{"]
    lines.append(f'{indent}  title: {json.dumps(ev["title"])},')
    lines.append(f'{indent}  actor: {json.dumps(ev.get("actor") or "Unknown")},')
    if ev.get("createdAt"):
        lines.append(f'{indent}  createdAt: {json.dumps(ev["createdAt"])},')
    if ev.get("updatedAt"):
        lines.append(f'{indent}  updatedAt: {json.dumps(ev["updatedAt"])},')
    lines.append(f'{indent}  summary: {json.dumps(ev["summary"])},')
    lines.append(f'{indent}  services: {json.dumps(ev.get("services") or "Undisclosed.")},')
    lines.append(f'{indent}  duration: {json.dumps(ev.get("duration") or "Undisclosed.")},')
    lines.append(f'{indent}  impact: {json.dumps(ev.get("impact") or "Undisclosed.")},')
    links = ev.get("links") or []
    if links:
        lines.append(f"{indent}  links: [")
        for idx, lnk in enumerate(links):
            comma = "," if idx < len(links) - 1 else ""
            lines.append(
                f'{indent}    {{ label: {json.dumps(lnk["label"])}, url: {json.dumps(lnk["url"])} }}{comma}'
            )
        lines.append(f"{indent}  ]")
    else:
        lines[-1] = lines[-1].rstrip(",")
    lines.append(f"{indent}}}")
    return "\n".join(lines)


def apply_updates_to_html(
    html: str, new_events: list[dict], updated_events: list[dict], run_ts: str
) -> tuple[str, int, int]:
    added_count = 0
    updated_count = 0

    # 1. Apply updates to existing entries by matching exact title
    for upd in updated_events:
        match_title = upd.get("matchTitle", "").strip()
        if not match_title:
            continue
        escaped = re.escape(match_title)
        obj_pat = re.compile(
            r'(\{\s*title:\s*"' + escaped + r'".*?\n      \})',
            flags=re.DOTALL,
        )
        m = obj_pat.search(html)
        if not m:
            continue
        old_obj = m.group(1)
        new_obj = old_obj
        for field in ("summary", "impact", "duration", "actor", "services"):
            val = upd.get(field)
            if val and isinstance(val, str):
                field_pat = re.compile(rf'({field}:\s*)"[^"]*"')
                if field_pat.search(new_obj):
                    new_obj = field_pat.sub(lambda fm: f"{fm.group(1)}{json.dumps(val)}", new_obj, count=1)

        if re.search(r'updatedAt:\s*"[^"]*"', new_obj):
            new_obj = re.sub(r'updatedAt:\s*"[^"]*"', f'updatedAt: {json.dumps(run_ts)}', new_obj)
        else:
            new_obj = re.sub(
                r'(title:\s*"' + escaped + r'",)',
                rf'\1\n        updatedAt: {json.dumps(run_ts)},',
                new_obj,
                count=1,
            )

        if new_obj != old_obj:
            html = html[: m.start()] + new_obj + html[m.end() :]
            updated_count += 1

    # 2. Insert brand-new events into decEvents[day]
    for ev in new_events:
        try:
            day = int(ev["day"])
        except Exception:
            continue
        ev["createdAt"] = run_ts
        ev.pop("updatedAt", None)
        ev_js = format_event_js(ev)

        day_pat = re.compile(rf"(\n    {day}: \[\n)(.*?)(\n    \])", flags=re.DOTALL)
        dm = day_pat.search(html)
        if dm:
            body = dm.group(2).rstrip()
            replacement = f"{dm.group(1)}{body},\n{ev_js}{dm.group(3)}"
            html = html[: dm.start()] + replacement + html[dm.end() :]
        else:
            dec_end = html.find("\n  };\n\n  function parseTimestamp")
            if dec_end == -1:
                continue
            insert_block = f",\n    {day}: [\n{ev_js}\n    ]"
            html = html[:dec_end] + insert_block + html[dec_end:]
        added_count += 1

    return html, added_count, updated_count


def main() -> None:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY environment variable is missing.")

    html = INDEX_PATH.read_text(encoding="utf-8")
    seen = load_seen_urls()
    all_items = fetch_rss_items()
    unseen = [item for item in all_items if item["url"] not in seen]

    if not unseen:
        print("No unseen feed items.")
        return

    existing_titles = extract_existing_dec_titles(html)
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    run_ts = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    prompt = f"""
You maintain a Global Cybersecurity Incident Log (December 2026).
Current UTC timestamp: {run_ts}

EXISTING DECEMBER 2026 INCIDENTS:
{json.dumps(existing_titles, indent=2)}

NEW RSS FEED ITEMS:
{json.dumps(unseen[:40], indent=2)}

Return STRICT JSON with two arrays:
{{
  "new_events": [
    {{
      "day": 17,
      "title": "Short clear headline",
      "actor": "Threat actor or Unknown",
      "summary": "1-2 concise factual sentences.",
      "services": "Affected systems/services.",
      "duration": "Reported date/window.",
      "impact": "Confirmed impact/scope.",
      "links": [{{"label": "Source — Title", "url": "https://..."}}]
    }}
  ],
  "updated_events": [
    {{
      "matchTitle": "Exact title from EXISTING DECEMBER 2026 INCIDENTS",
      "summary": "Updated summary only if meaningful new facts exist",
      "impact": "Optional updated impact string"
    }}
  ]
}}

Rules:
- Only include major cybersecurity breaches, zero-days, KEV additions, ransomware, or government/enterprise cyberattacks.
- Do NOT duplicate an existing incident inside new_events.
- Only include an entry in updated_events if the RSS items provide a meaningful factual update (new victim count, attribution, restoration, patch/KEV deadline, or official confirmation) to an already-listed incident.
- Return empty arrays if nothing qualifies.
"""

    raw_text, model_used = call_gemini(prompt, api_key)
    data = json.loads(raw_text)
    new_events = data.get("new_events") or []
    updated_events = data.get("updated_events") or []

    updated_html, added_n, updated_n = apply_updates_to_html(html, new_events, updated_events, run_ts)

    for item in unseen:
        seen.add(item["url"])
    save_seen_urls(seen)

    if added_n > 0 or updated_n > 0:
        INDEX_PATH.write_text(updated_html, encoding="utf-8")
        print(f"Summary: model={model_used}, added={added_n}, updated={updated_n}")
    else:
        print(f"Summary: model={model_used}, no qualifying new or updated December incidents.")


if __name__ == "__main__":
    main()
