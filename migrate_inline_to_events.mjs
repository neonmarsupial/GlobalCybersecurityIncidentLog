import fs from "node:fs";

if (fs.existsSync("events.json")) throw new Error("events.json already exists; refusing to overwrite");

const html = fs.readFileSync("index.html", "utf8");
const m = html.match(/<script>([\s\S]*?)<\/script>/);
if (!m) throw new Error("inline <script> not found");
const js = m[1].split("let sortOrder")[0];
const d = new Function(
  js + ";return {LATEST_BATCH_DATE, septemberDates, octoberDates, novemberDates, decEvents};"
)();

const MON = { Jan:1, Feb:2, Mar:3, Apr:4, May:5, Jun:6, Jul:7, Aug:8, Sep:9, Oct:10, Nov:11, Dec:12 };
const CATS = new Set(["zeroday", "breach", "disruption", "advisory"]);
const ISO = /^\d{4}-\d{2}-\d{2}$/;
const AI_HEURISTIC = /\b(ai|agentic|llm|artex|claude|codex|litellm|cursor)\b/;
const pad = (n) => String(n).padStart(2, "0");
const str = (v, f = "") => (typeof v === "string" && v.trim() ? v.trim() : f);
const isoOrNull = (v) => (typeof v === "string" && ISO.test(v) ? v : null);
const year = d.LATEST_BATCH_DATE.slice(0, 4);

function parseLabel(label) {
  let x = label.match(/^([A-Z][a-z]{2}) (\d{1,2})(?:\s*[–-]\s*\d{1,2})?, (\d{4})$/);
  if (x) return { date: `${x[3]}-${pad(MON[x[1]])}-${pad(x[2])}`, precision: "day" };
  x = label.match(/^([A-Z][a-z]{2}) (\d{4})$/);
  if (x) return { date: `${x[2]}-${pad(MON[x[1]])}-01`, precision: "month" };
  throw new Error(`Unparseable day label: ${label}`);
}

function classify(ev, actor) {
  if (CATS.has(ev.category)) return ev.category;
  const t = `${ev.title || ""} ${ev.summary || ""} ${actor}`.toLowerCase();
  if (/cve-|zero-day|0-day|\bkev\b|pre-patch|unpatched/.test(t)) return "zeroday";
  if (/risk warning|advisory|n\/a \(/.test(t)) return "advisory";
  if (/ransomware|ddos|denial-of-service|offline|shutdown|cutoff|disrupt|malware|turntag|compromised fortigate/.test(t)) return "disruption";
  return "breach";
}

function slugBase(date, title) {
  let s = title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  s = s.replace(/-{2,}/g, "-").slice(0, 64).replace(/^-+|-+$/g, "");
  return `${date}-${s || "incident"}`;
}

const rep = { inferredCat: [], aiNotesFilled: [], aiHeuristicOnly: [], addedOnFallback: 0,
              linksDropped: 0, dupSkipped: [], sameUrl: [] };

function cleanLinks(links, title) {
  const out = [], seen = new Set();
  for (const l of Array.isArray(links) ? links : []) {
    let url;
    try {
      const u = new URL(String((l && l.url) || "").trim());
      if (u.protocol !== "https:") throw new Error("not https");
      u.hash = "";
      url = u.href;
    } catch { rep.linksDropped++; console.warn("dropped link:", title, l && l.url); continue; }
    if (seen.has(url)) continue;
    seen.add(url);
    out.push({ label: str(l.label, new URL(url).hostname), url });
  }
  return out;
}

// flatten inline arrays
const flat = [];
for (const day of [...d.septemberDates, ...d.octoberDates, ...d.novemberDates]) {
  const { date, precision } = parseLabel(day.label);
  day.events.forEach((ev) => flat.push({ ev, date, precision }));
}
for (const [day, evs] of Object.entries(d.decEvents)) {
  evs.forEach((ev) => flat.push({ ev, date: `${year}-12-${pad(day)}`, precision: "day" }));
}

const usedIds = new Set();
const titleDateSeen = new Set();
const urlOwners = new Map();
const events = [];

for (const { ev, date, precision } of flat) {
  const title = str(ev.title);
  const tdKey = `${title.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim()}|${date}`;
  if (titleDateSeen.has(tdKey)) { rep.dupSkipped.push(`${date} ${title}`); continue; }
  titleDateSeen.add(tdKey);

  const actor = str(ev.threatActor ?? ev.actor, "Unknown");
  const category = classify(ev, actor);
  if (!CATS.has(ev.category)) rep.inferredCat.push(`${category.padEnd(10)} ${date} ${title}`);

  const ai = ev.ai === true;
  let aiNotes = str(ev.aiNotes ?? ev.ai_notes);
  if (ai && !aiNotes) { aiNotes = "AI / agentic context flagged."; rep.aiNotesFilled.push(title); }
  if (!ai && AI_HEURISTIC.test(`${title} ${ev.summary || ""} ${ev.services || ""}`.toLowerCase())) {
    rep.aiHeuristicOnly.push(`${date} ${title}`);
  }

  let addedOn = isoOrNull(ev.addedOn) ?? isoOrNull(ev.createdAt) ?? isoOrNull(ev.addedAt) ?? isoOrNull(ev.addedDate);
  if (!addedOn) { addedOn = date; rep.addedOnFallback++; }

  let id = slugBase(date, title), n = 2;
  const base = id;
  while (usedIds.has(id)) id = `${base}-${n++}`;
  usedIds.add(id);

  const links = cleanLinks(ev.links, title);
  links.forEach((l) => urlOwners.set(l.url, [...(urlOwners.get(l.url) || []), title]));

  events.push({
    id, date, datePrecision: precision, title, category, actor,
    verified: ev.verified !== false,
    ai, aiNotes,
    summary: str(ev.summary, "Details pending verification."),
    services: str(ev.services, "Not specified."),
    duration: str(ev.duration, "Not specified."),
    impact: str(ev.impact, "Not specified."),
    addedOn,
    updatedOn: isoOrNull(ev.updatedOn) ?? isoOrNull(ev.updatedAt),
    links
  });
}

events.sort((a, b) => (a.date === b.date ? (a.id < b.id ? 1 : -1) : a.date < b.date ? 1 : -1));

// same checks as the workflow validator
const ID_RE = /^\d{4}-\d{2}-\d{2}-[a-z0-9]+(-[a-z0-9]+)*$/;
for (const e of events) {
  if (!ID_RE.test(e.id) || e.id.slice(0, 10) !== e.date) throw new Error(`bad id: ${e.id}`);
  if (!ISO.test(e.date) || Number.isNaN(Date.parse(e.date))) throw new Error(`bad date: ${e.title}`);
  if (e.date > d.LATEST_BATCH_DATE) throw new Error(`future date: ${e.title}`);
  if (e.ai && !e.aiNotes) throw new Error(`ai without notes: ${e.title}`);
}

fs.writeFileSync("events.json",
  JSON.stringify({ schemaVersion: 1, lastUpdated: d.LATEST_BATCH_DATE, events }, null, 2) + "\n");

for (const [url, titles] of urlOwners) if (titles.length > 1) rep.sameUrl.push(`${url}\n    ${titles.join("\n    ")}`);
const cats = events.reduce((a, e) => ((a[e.category] = (a[e.category] || 0) + 1), a), {});

console.log(`\nwrote events.json: ${events.length} events (inline entries: ${flat.length})`);
console.log("categories:", cats);
console.log(`\ncategory inferred by regex (review these): ${rep.inferredCat.length}`);
rep.inferredCat.forEach((x) => console.log("  " + x));
console.log(`\nai=true but no notes (filled with placeholder): ${rep.aiNotesFilled.length}`);
rep.aiNotesFilled.forEach((x) => console.log("  " + x));
console.log(`\nai=false, but old text-regex would have tagged AI (decide each): ${rep.aiHeuristicOnly.length}`);
rep.aiHeuristicOnly.forEach((x) => console.log("  " + x));
console.log(`\naddedOn fell back to event date: ${rep.addedOnFallback}`);
console.log(`links dropped (non-https/invalid): ${rep.linksDropped}`);
console.log(`exact duplicates skipped (same title + date): ${rep.dupSkipped.length}`);
rep.dupSkipped.forEach((x) => console.log("  " + x));
console.log(`\nsame URL on multiple events (likely dupes): ${rep.sameUrl.length}`);
rep.sameUrl.forEach((x) => console.log("  " + x));
