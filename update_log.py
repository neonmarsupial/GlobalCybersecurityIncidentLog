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
PRIMARY_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")
FALLBACK_MODELS = [
    m.strip()
    for m in os.environ.get(
        "GEMINI_FALLBACK_MODELS", "gemini-3.7-flash,gemini-3.5-flash-lite"
    ).split(",")
    if m.strip()
]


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


def list_available_models() -> list[str]:
    url = f"https://generativelanguage.googleapis.com/v1beta/models?key={API_KEY}"
    try:
        with urllib.request.urlopen(url, timeout=20) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return [m.get("name", "") for m in payload.get("models", [])]
    except Exception as exc:
        return [f"<could not list models: {exc}>"]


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
    with urllib.request.urlopen(req, timeout=90) as resp:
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
        if m not in models_to_try:
            models_to_try.append(m)

    last_error = None
    for model_name in models_to_try:
        for attempt in range(1, 3):
            try:
                text = _post_generate(model_name, prompt)
                print(f"Generated response using model: {model_name}")
                return text
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace")
                last_error = (
                    f"Gemini API error ({model_name}, attempt {attempt}): "
                    f"HTTP {exc.code} {exc.reason} — {body}"
                )
                print(last_error)
                if exc.code in (429, 500, 503) and attempt < 2:
                    time.sleep(5 * attempt)
                    continue
                break

    models = list_available_models()
    raise RuntimeError(f"{last_error} | Available models: {models}")


def main() -> None:
    seen = set(json.loads(SEEN_FILE.read_text(encoding="utf-8"))) if SEEN_FILE.exists() else set()
    fresh = [item for item in fetch_recent_items() if item["link"] not in seen]

    if not fresh:
        print("No unseen feed items.")
        return

    current_html = HTML_FILE.read_text(encoding="utf-8")
    prompt = f"""You maintain the single-file HTML page Global Cybersecurity Incident Log.
Review the candidate news items below and add ONLY confirmed cybersecurity breaches, active zero-day exploitations, ransomware incidents, or major infrastructure cyberattacks (exclude non-malicious outages, product deals, webinars, and opinion pieces).

Rules:
1. Preserve the exact existing layout, CSS, centered masthead ("Global Cybersecurity Incident Log"), single synchronized Expand/Collapse toggle button, rotating inline SVG chevrons, monthly sections, and all existing entries.
2. Match the existing collapsible date and nested event-summary structure (Services, Duration, Impact, threat actor attribution when reported, and a Further reading block with at least 2 non-partisan links per incident).
3. If none of the candidate items qualify, return the existing HTML unchanged.
4. Output ONLY raw HTML with no markdown code fences.

Candidate items (JSON):
{json.dumps(fresh, indent=2)}

Current index.html:
{current_html}
"""
    updated_html = call_gemini(prompt).strip()
    updated_html = re.sub(r"^```(?:html)?\s*|\s*```$", "", updated_html, flags=re.IGNORECASE).strip()

    if "Global Cybersecurity Incident Log" in updated_html and "</html>" in updated_html:
        HTML_FILE.write_text(updated_html + "\n", encoding="utf-8")
    else:
        raise RuntimeError("Gemini output did not look like a complete index.html file.")

    seen.update(item["link"] for item in fresh)
    SEEN_FILE.write_text(json.dumps(sorted(seen), indent=2) + "\n", encoding="utf-8")
    print(f"Processed {len(fresh)} new feed items.")


if __name__ == "__main__":
    main()
