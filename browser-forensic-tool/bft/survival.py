"""'What survived' analysis: the tool's headline feature.

Existing tools (Hindsight, Autopsy Recent Activity, BrowsingHistoryView) list
what is in the live databases. Examiners care more about what the user tried
to hide. This module:

1. Correlates every site across *all* evidence sources (live history, deleted
   SQLite rows, carved records, cache, cookies, favicons, sessions, shortcuts,
   storage, file slack, deleted files, RAM / process dumps / pagefile, DNS cache)
   and gives each site a verdict, e.g. "deleted from history, survived in cache
   + RAM" or "RAM/DNS only: consistent with Incognito/InPrivate".
2. Detects anti-forensic activity: deleted-ID gaps in History (with the time
   window they fall in), clear-browsing-data timestamps, recovered deleted
   rows, privacy/cleaner extensions, residue without history, private-mode
   indicators.
3. Builds a survival timeline: the user's activity ordered in time, each event
   marked with the sources that still prove it.
"""

from __future__ import annotations

import csv
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse

from .timeutil import webkit_to_iso

# Source columns, in display order: (key, label, group)
SOURCES = [
    ("history", "Live history", "history"),
    ("deleted_rows", "Deleted SQLite rows", "recovered"),
    ("carved", "Carved from History", "recovered"),
    ("downloads", "Downloads", "history"),
    ("cache", "Cache", "residue"),
    ("cookies", "Cookies", "residue"),
    ("favicons", "Favicons", "residue"),
    ("sessions", "Sessions/tabs", "residue"),
    ("typed", "Shortcuts/predictor/top sites", "residue"),
    ("storage", "Local Storage/IndexedDB", "residue"),
    ("bookmarks", "Bookmarks", "residue"),
    ("slack", "File slack", "recovered"),
    ("deleted_file", "Deleted files", "recovered"),
    ("ram", "RAM / process dump / pagefile", "volatile"),
    ("dns", "DNS cache", "volatile"),
]
PRIVACY_EXT = re.compile(r"vpn|proxy|incognito|privacy|history|clean|eraser|wipe|tor\b|anonym|cookie", re.I)
_TWO_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go"}


def site_of(host_or_url: str) -> str:
    """Registrable site, approximated (example.co.uk, mail.example.com -> example.com)."""
    h = host_or_url or ""
    if "://" in h:
        try:
            h = urlparse(h).hostname or ""
        except ValueError:
            return ""
    h = h.lower().lstrip(".").rstrip(".")
    if not h or re.fullmatch(r"[\d.:\[\]]+", h):
        return h
    parts = h.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# ------------------------------------------------------------------ DNS ----

def parse_dns(path: Path) -> list[dict]:
    """Accepts `ipconfig /displaydns` output, `Get-DnsClientCache | Export-Csv`
    output, or a plain list of host names (one per line)."""
    raw = Path(path).read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig", "replace")
    names = {}
    if "Record Name" in text:  # ipconfig /displaydns (English)
        rec = {}
        for line in text.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip(" .").lower()
            v = v.strip()
            if k == "record name":
                rec = {"name": v.lower()}
                names.setdefault(v.lower(), {"name": v.lower(), "type": "", "ttl": "", "data": ""})
            elif rec and k == "record type":
                names[rec["name"]]["type"] = v
            elif rec and k == "time to live":
                names[rec["name"]]["ttl"] = v
            elif rec and ("record" in k and k != "record name"):
                names[rec["name"]]["data"] = v
    elif text.lstrip().startswith(("#TYPE", '"Entry"', '"Name"', "Entry,", "Name,")) or "Entry" in text[:300]:
        lines = [l for l in text.splitlines() if not l.startswith("#")]
        for row in csv.DictReader(lines):
            n = (row.get("Entry") or row.get("Name") or "").strip().lower()
            if n:
                names.setdefault(n, {"name": n, "type": row.get("Type", ""), "ttl": row.get("TimeToLive", ""),
                                     "data": row.get("Data", "")})
    else:
        for line in text.splitlines():
            n = line.strip().lower()
            if n and "." in n and " " not in n:
                names.setdefault(n, {"name": n, "type": "", "ttl": "", "data": ""})
    return sorted(names.values(), key=lambda r: r["name"])


# ------------------------------------------------------------- survival ----

def _add(index, site, src, browser, when="", url=""):
    if not site:
        return
    e = index[site]
    e["sources"].add(src)
    if browser:
        e["browsers"].add(browser)
    if when:
        e["times"].append(when)
    if url and len(e["urls"]) < 5 and url not in e["urls"]:
        e["urls"].append(url)


def build_survival(f: dict, mem: dict | None, dns: list[dict] | None) -> list[dict]:
    index = defaultdict(lambda: {"sources": set(), "browsers": set(), "times": [], "urls": []})
    b = lambda r: f"{r.get('browser', '')} {r.get('version', '')}".strip()  # noqa: E731
    for u in f.get("urls", []):
        _add(index, site_of(u["url"]), "history", b(u), u.get("last_visit_utc", ""), u["url"])
    for v in f.get("visits", []):
        _add(index, site_of(v["url"]), "history", b(v), v.get("visit_utc", ""))
    for r in f.get("recovered_records", []):
        if str(r.get("url", "")).startswith("(url_id"):
            continue
        _add(index, site_of(r["url"]), "deleted_rows", b(r), r.get("last_visit_utc", ""), r["url"])
    for r in f.get("carved_deleted_urls", []):
        _add(index, site_of(r["url"]), "carved", b(r), "", r["url"])
    for d in f.get("downloads", []):
        for u in filter(None, (d.get("url_chain", "").split(" -> ")[0], d.get("tab_url"))):
            _add(index, site_of(u), "downloads", b(d), d.get("start_utc", ""), u)
    for key in ("cache", "code_cache"):
        for r in f.get(key, []):
            site = site_of(r.get("top_frame_site") or r["url"])
            _add(index, site, "cache", b(r), "", r["url"])
            if r.get("top_frame_site"):
                _add(index, site_of(r["url"]), "cache", b(r), "", r["url"])
    for c in f.get("cookies", []):
        _add(index, site_of(c.get("host_key", "")), "cookies", b(c), c.get("creation_utc_iso", ""))
    for r in f.get("favicons", []):
        _add(index, site_of(r.get("page_url", "")), "favicons", b(r), "", r.get("page_url", ""))
    for r in f.get("sessions", []):
        _add(index, site_of(r["url"]), "sessions", b(r), "", r["url"])
    for key in ("shortcuts", "predictor", "top_sites"):
        for r in f.get(key, []):
            _add(index, site_of(r.get("url", "")), "typed", b(r), r.get("last_access_utc", ""), r.get("url", ""))
    for key in ("local_storage", "session_storage", "indexeddb"):
        for r in f.get(key, []):
            _add(index, site_of(r.get("origin", "")), "storage", b(r))
    for r in f.get("bookmarks", []):
        _add(index, site_of(r.get("url", "")), "bookmarks", b(r), r.get("date_added_utc", ""), r.get("url", ""))
    for r in f.get("logins", []):
        _add(index, site_of(r.get("origin_url", "")), "typed", b(r), r.get("date_created_iso", ""))
    for r in f.get("legacy_edge", []):
        u = str(r.get("url", "")).split("@", 1)[-1]
        _add(index, site_of(u), "history", "edge-legacy", r.get("accessed_utc", ""), u)
    for r in f.get("slack", []):
        for u in r.get("urls", []):
            _add(index, site_of(u), "slack", "", "", u)
    for r in f.get("deleted_files", []):
        for u in r.get("urls", []):
            _add(index, site_of(u), "deleted_file", "", r.get("mtime", ""), u)
    if mem:
        for r in mem.get("urls", []):
            _add(index, site_of(r["url"]), "ram", r.get("process_browser", ""), "", r["url"])
    for r in dns or []:
        _add(index, site_of(r["name"]), "dns", "")

    rows = []
    for site, e in index.items():
        s = e["sources"]
        verdict, rank = _verdict(s)
        times = sorted(t for t in e["times"] if t)
        row = {"site": site, "verdict": verdict, "rank": rank,
               "browsers": ", ".join(sorted(x for x in e["browsers"] if x)),
               "first_seen_utc": times[0] if times else "", "last_seen_utc": times[-1] if times else "",
               "sources": len(s), "example_urls": " | ".join(e["urls"][:3])}
        for key, label, _g in SOURCES:
            row[label] = "Y" if key in s else ""
        rows.append(row)
    rows.sort(key=lambda r: (r["rank"], r["site"]))
    return rows


def _verdict(s: set) -> tuple[str, int]:
    recovered = s & {"deleted_rows", "carved", "slack", "deleted_file"}
    residue = s & {"cache", "cookies", "favicons", "sessions", "typed", "storage", "bookmarks", "downloads"}
    volatile = s & {"ram", "dns"}
    if "history" in s:
        if "deleted_rows" in s or "carved" in s:
            return "Partly deleted: some history rows removed, recovered", 3
        return "In live history", 9
    if recovered:
        extra = sorted(recovered | residue | volatile)
        return "DELETED from history; recovered/survived in " + ", ".join(extra), 1
    if residue and not volatile:
        return "Not in history; survived only in " + ", ".join(sorted(residue)) + " (history cleared?)", 2
    if residue and volatile:
        return "Not in history; survived in " + ", ".join(sorted(residue | volatile)), 2
    if volatile:
        return "RAM/DNS only: consistent with Incognito/InPrivate (or cleared, not yet flushed)", 0
    return "Other", 8


# -------------------------------------------------------- anti-forensics ---

def _gaps(ids: list[int], seq: int | None):
    ids = sorted(set(i for i in ids if isinstance(i, int)))
    gaps = []
    prev = 0
    for i in ids:
        if i - prev > 1:
            gaps.append((prev + 1, i - 1))
        prev = i
    if seq and seq > prev:
        gaps.append((prev + 1, seq))
    return gaps


def detect_antiforensics(f: dict, mem: dict | None, dns: list[dict] | None, survival: list[dict]) -> list[dict]:
    out = []

    def add(sev, indicator, who, detail, evidence):
        out.append({"severity": sev, "indicator": indicator, "browser": who.get("browser", ""),
                    "version": who.get("version", ""), "profile": who.get("profile", ""), "detail": detail,
                    "evidence": evidence})

    seqs = {(s["browser"], s["version"], s["profile"], s.get("user")): s for s in f.get("history_sequences", [])}
    groups = defaultdict(lambda: {"urls": [], "visits": []})
    for u in f.get("urls", []):
        groups[(u["browser"], u["version"], u["profile"], u.get("user"))]["urls"].append(u)
    for v in f.get("visits", []):
        groups[(v["browser"], v["version"], v["profile"], v.get("user"))]["visits"].append(v)
    for key in set(groups) | set(seqs):
        g = groups[key]
        who = {"browser": key[0], "version": key[1], "profile": key[2]}
        seq = seqs.get(key, {})
        vis = {v["id"]: v for v in g["visits"] if isinstance(v.get("id"), int)}
        vgaps = _gaps(list(vis), seq.get("seq_visits"))
        missing = sum(b - a + 1 for a, b in vgaps)
        if missing:
            ids = sorted(vis)
            windows = []
            for a, b in vgaps[:10]:
                before = max((i for i in ids if i < a), default=None)
                after = min((i for i in ids if i > b), default=None)
                t0 = vis[before]["visit_utc"] if before else "start of history"
                t1 = vis[after]["visit_utc"] if after else "end (most recent visits deleted)"
                windows.append(f"ids {a}-{b} ({b - a + 1}) between {t0} and {t1}")
            add("HIGH", "Deleted visits (gaps in visits.id AUTOINCREMENT sequence)", who,
                f"{missing} visit IDs missing in {len(vgaps)} gap(s); "
                f"{len(vis)} visits remain (sqlite_sequence max={seq.get('seq_visits')})",
                "; ".join(windows))
        ugaps = _gaps([u["id"] for u in g["urls"] if isinstance(u.get("id"), int)], seq.get("seq_urls"))
        umiss = sum(b - a + 1 for a, b in ugaps)
        if umiss:
            add("MEDIUM", "Deleted URL rows (gaps in urls.id)", who,
                f"{umiss} URL IDs missing in {len(ugaps)} gap(s). Chromium also expires >90-day-old URLs, so "
                "check whether the gap is older than 90 days before concluding deletion.",
                "; ".join(f"{a}-{b}" for a, b in ugaps[:10]))
    rec = defaultdict(list)
    for r in f.get("recovered_records", []):
        if r["table"] == "urls" and r["status"] == "deleted":
            rec[(r["browser"], r["version"], r["profile"])].append(r)
    for (br, ver, prof), rows in rec.items():
        times = sorted(r["last_visit_utc"] for r in rows if r["last_visit_utc"])
        add("HIGH", "Deleted history records recovered", {"browser": br, "version": ver, "profile": prof},
            f"{len({r['url'] for r in rows})} deleted URLs recovered with visit counts"
            + (f", last visits {times[0]} to {times[-1]}" if times else ""),
            "see Deleted/recovered section")
    for p in f.get("preferences", []):
        for k, v in (p.get("clear_browsing_data_indicators") or {}).items():
            add("HIGH", "Clear-browsing-data timestamp", p, f"{k} = {v}", p.get("source_file", "Preferences"))
        for eid, e in (p.get("extensions") or {}).items():
            if PRIVACY_EXT.search(e.get("name", "")):
                add("MEDIUM", "Privacy / cleaner / VPN extension installed", p,
                    f"{e.get('name')} {e.get('version')} (installed {e.get('install_time')})", eid)
        if str(p.get("incognito_mode_availability", "")) == "2":
            add("LOW", "Incognito forced by policy/preference", p, "incognito.mode_availability = 2", "Preferences")
    for e in f.get("extensions", []):
        if PRIVACY_EXT.search(e.get("name", "")):
            add("MEDIUM", "Privacy / cleaner / VPN extension present on disk", e,
                f"{e.get('name')} {e.get('version')}; permissions: {e.get('permissions')}", e.get("id", ""))
    residue = [r for r in survival if r["rank"] == 2]
    if residue:
        add("MEDIUM", "Sites with residue but no history", {},
            f"{len(residue)} site(s) appear in cache/cookies/favicons/sessions etc. but not in history",
            ", ".join(r["site"] for r in residue[:15]))
    private = [r for r in survival if r["rank"] == 0]
    if private:
        add("HIGH", "Private-browsing indicators (RAM/DNS only)", {},
            f"{len(private)} site(s) seen only in RAM, process dumps, pagefile or DNS cache",
            ", ".join(r["site"] for r in private[:15]))
    if mem:
        for s in mem.get("searches", []):
            if s.get("memory_only"):
                add("HIGH", "Search term found only in memory", {"browser": ""}, s["term"], s["url"])
        for p in mem.get("processes", []):
            if p.get("process_type") == "renderer" and p.get("browser"):
                add("INFO", "Renderer process dump supplied", p, f"{p.get('name')} pid {p.get('pid')} "
                    f"({p.get('source')})", "Task Manager / procdump minidump")
    for r in f.get("slack", []):
        if r.get("urls"):
            add("HIGH", "URLs in file slack (remnants of an earlier file version)", {},
                f"{r['path']}: {len(r['urls'])} URL(s)", ", ".join(r["urls"][:5]))
    for r in f.get("deleted_files", []):
        add("MEDIUM", "Deleted browser file recovered", {}, f"{r['path']} ({r['size']} bytes)",
            ", ".join(r.get("urls", [])[:5]))
    for inst in f.get("installations", []):
        n_urls = sum(1 for u in f.get("urls", []) if u["browser"] == inst["browser"] and u["version"] == inst["version"])
        n_cache = sum(1 for u in f.get("cache", []) if u["browser"] == inst["browser"] and u["version"] == inst["version"])
        if n_urls == 0 and n_cache > 0:
            add("HIGH", "Empty history but populated cache", inst, f"0 URLs in History, {n_cache} cached resources",
                inst["label"])
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    out.sort(key=lambda r: (order[r["severity"]], r["indicator"], r["browser"], r["version"], r["detail"]))
    return out


def survival_timeline(f: dict, survival: list[dict]) -> list[dict]:
    """Activity in time order, with the sources that still prove each event."""
    by_site = {r["site"]: r for r in survival}
    ev = []
    for v in f.get("visits", []):
        ev.append((v["visit_utc"], v["url"], "visit (live)", v))
    for r in f.get("recovered_records", []):
        if r.get("last_visit_utc") and not str(r["url"]).startswith("(url_id"):
            ev.append((r["last_visit_utc"], r["url"], f"{r['table']} row ({r['status']})", r))
    for d in f.get("downloads", []):
        ev.append((d.get("start_utc", ""), d.get("url_chain", "") or d.get("tab_url", ""), "download", d))
    for r in f.get("deleted_files", []):
        for u in r.get("urls", []):
            ev.append((r.get("mtime", ""), u, "deleted file", {}))
    out = []
    seen = set()
    for t, url, kind, r in sorted(ev, key=lambda x: (x[0] or "9999", x[1], x[2])):
        if not t or (t, url, kind) in seen:
            continue
        seen.add((t, url, kind))
        s = by_site.get(site_of(url), {})
        proof = [label for key, label, _g in SOURCES if s.get(label) == "Y"]
        out.append({"utc": t, "browser": f"{r.get('browser', '')} {r.get('version', '')}".strip(),
                    "event": kind, "url": url, "site_verdict": s.get("verdict", ""),
                    "still_provable_from": ", ".join(proof)})
    # undated volatile-only sites go at the end
    for s in survival:
        if s["rank"] == 0:
            out.append({"utc": "(volatile, undated)", "browser": s["browsers"], "event": "seen in RAM/DNS only",
                        "url": s["example_urls"] or s["site"], "site_verdict": s["verdict"],
                        "still_provable_from": ", ".join(l for k, l, _g in SOURCES if s.get(l) == "Y")})
    return out
