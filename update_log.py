import html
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

START_MARKER = "<!-- AUTO-UPDATED INCIDENTS START -->"
END_MARKER = "<!-- AUTO-UPDATED INCIDENTS END -->"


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
        return html.escape(cleaned, quote=True)
    return "#"


def render_incident_articles(incidents: list[dict]) -> list[str]:
    articles = []
    for inc in incidents:
        title = html.escape(str(inc.get("title", "")).strip())
        date_str = html.escape(str(inc.get("date", "")).strip())
        summary = html.escape(str(inc.get("summary", "")).strip())
        services = html.escape(str(inc.get("services", "Not specified")).strip())
        duration = html.escape(str(inc.get("duration", "Not specified")).strip())
        impact = html.escape(str(inc.get("impact", "Not specified")).strip())
        links = inc.get("links") or []

        link_items = "".join(
            f'<li><a href="{_safe_url(lk.get("url", ""))}" target="_blank" rel="noopener noreferrer">'
            f'{html.escape(str(lk.get("label", "Source")).strip())}</a></li>'
            for lk in links
            if isinstance(lk, dict) and lk.get("url")
        )
        further_html = f"\n  <ul class=\"further-reading\">{link_items}</ul>" if link_items else ""

        articles.append(
            f"""<article class="incident-entry">
  <h3>{title} <span>({date_str})</span></h3>
  <p>{summary}</p>
  <ul>
    <li><strong>Services:</strong> {services}</li>
    <li><strong>Duration:</strong> {duration}</li>
    <li><strong>Impact:</strong> {impact}</li>
  </ul>{further_html}
</article>"""
        )
    return articles


def insert_appended_incidents(current_html: str, new_articles: list[str]) -> str:
    appended_chunk = "\n" + "\n".join(new_articles) + "\n"

    if START_MARKER in current_html and END_MARKER in current_html:
        start_idx = current_html.index(START_MARKER) + len(START_MARKER)
        end_idx = current_html.index(END_MARKER, start_idx)
        existing_block = current_html[start_idx:end_idx]

        # If </section> is inside the block, insert new articles right before </section>
        close_sec_idx = existing_block.rfind("</section>")
        if close_sec_idx != -1:
            updated_block = (
                existing_block[:close_sec_idx].rstrip()
                + appended_chunk
                + existing_block[close_sec_idx:]
            )
        else:
            updated_block = existing_block.rstrip() + appended_chunk

        return current_html[:start_idx] + updated_block + current_html[end_idx:]

    section_html = (
        f"\n{START_MARKER}\n"
        f'<section class="auto-incidents">\n'
        f"<h2>Recent Automated Feed Incidents</h2>"
        f"{appended_chunk}"
        f"</section>\n"
        f"{END_MARKER}\n"
    )
    if "</body>" in current_html:
        return current_html.replace("</body>", f"{section_html}</body>", 1)

    raise RuntimeError("Could not find markers or </body> in index.html.")


def main() -> None:
    seen = set(json.loads(SEEN_FILE.read_text(encoding="utf-8"))) if SEEN_FILE.exists() else set()
    all_items = fetch_recent_items()
    fresh = [item for item in all_items if item["link"] not in seen]

    if not fresh:
        print("No unseen feed items.")
        return

    prompt = f"""Filter these cybersecurity news items and return ONLY a JSON array of confirmed cybersecurity breaches, active zero-day exploitations, ransomware attacks, or major infrastructure cyberattacks (exclude non-malicious outages, product deals, webinars, and opinion pieces). If none qualify, return [].

Each object in the JSON array must have:
- "title": concise incident title
- "date": publication or incident date string
- "summary": 1-2 sentence factual summary
- "services": affected systems/services
- "duration": reported timeline/duration
- "impact": reported impact or record/host count
- "links": array of 1-2 objects {{"label": "Source name", "url": "https://..."}} from the provided items

Items:
{json.dumps(fresh[:25], indent=2)}
"""
    raw_json = call_gemini(prompt).strip()
    raw_json = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_json, flags=re.IGNORECASE).strip()
    incidents = json.loads(raw_json)

    seen.update(item["link"] for item in fresh)
    SEEN_FILE.write_text(json.dumps(sorted(seen), indent=2) + "\n", encoding="utf-8")

    if not incidents:
        print("No qualifying cyber incidents found; index.html unchanged.")
        return

    current_html = HTML_FILE.read_text(encoding="utf-8")
    new_articles = render_incident_articles(incidents)
    updated_html = insert_appended_incidents(current_html, new_articles)

    HTML_FILE.write_text(updated_html, encoding="utf-8")
    print(f"Appended {len(new_articles)} qualifying incidents to index.html.")


if __name__ == "__main__":
    main()
