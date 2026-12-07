"""Report writer: HTML (for the examiner/report screenshots), CSV per artefact,
JSON (machine-readable) and the Chrome vs Edge evidence-location table."""

from __future__ import annotations

import csv
import html
import json
from collections import OrderedDict
from pathlib import Path

from . import __version__, TOOL_NAME
from .knowledge import comparison_rows

CSS = """
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1d1d1f;max-width:1400px}
h1{font-size:22px;margin-bottom:4px}h2{font-size:18px;margin-top:32px;border-bottom:2px solid #ddd;padding-bottom:4px}
h3{font-size:15px;margin-top:20px}
table{border-collapse:collapse;width:100%;font-size:12px;margin:8px 0}
th,td{border:1px solid #d0d0d0;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f2f2f2;position:sticky;top:0}
tr:nth-child(even) td{background:#fafafa}
.ok{color:#0a7d27;font-weight:600}.bad{color:#b00020;font-weight:600}.muted{color:#777}
.kpi{display:inline-block;border:1px solid #ddd;border-radius:6px;padding:8px 14px;margin:4px 8px 4px 0}
.kpi b{display:block;font-size:20px}
nav a{margin-right:12px;font-size:13px}
code{background:#f4f4f4;padding:1px 4px}
"""


def _cell(v, maxlen=300):
    if isinstance(v, (dict, list)):
        v = json.dumps(v, default=str)
    s = "" if v is None else str(v)
    if len(s) > maxlen:
        s = s[:maxlen] + "..."
    return html.escape(s)


def _table(rows, cols=None, limit=500):
    if not rows:
        return "<p class='muted'>None found.</p>"
    cols = cols or list(OrderedDict.fromkeys(k for r in rows[:50] for k in r.keys()))
    out = ["<table><tr>" + "".join(f"<th>{html.escape(c)}</th>" for c in cols) + "</tr>"]
    for r in rows[:limit]:
        out.append("<tr>" + "".join(f"<td>{_cell(r.get(c, ''))}</td>" for c in cols) + "</tr>")
    out.append("</table>")
    if len(rows) > limit:
        out.append(f"<p class='muted'>Showing {limit} of {len(rows)} rows. Full data in the CSV export.</p>")
    return "".join(out)


def write_csv(path: Path, rows: list[dict]):
    if not rows:
        return
    cols = list(OrderedDict.fromkeys(k for r in rows for k in r.keys()))
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: (json.dumps(v, default=str) if isinstance(v, (dict, list)) else v) for k, v in r.items()})


def write_locations(out_dir: Path):
    rows = comparison_rows()
    write_csv(out_dir / "evidence_locations_chrome_vs_edge.csv", rows)
    md = ["| " + " | ".join(rows[0].keys()) + " |", "|" + "---|" * len(rows[0])]
    for r in rows:
        md.append("| " + " | ".join(str(v).replace("|", "\\|").replace("\n", " ") for v in r.values()) + " |")
    (out_dir / "evidence_locations_chrome_vs_edge.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return rows


def observed_matrix(f) -> list[dict]:
    """Pivot: artefact x installation -> where it was found and how many records."""
    labels = sorted({m["installation"] for m in f["artefact_matrix"]})
    by = OrderedDict()
    for m in f["artefact_matrix"]:
        row = by.setdefault((m["category"], m["artefact"]), {"Category": m["category"], "Artefact": m["artefact"]})
        key = m["installation"]
        prev = row.get(key, "")
        if m["found"]:
            cell = f"{m['profile']}: {m['found_path']}" + (f" ({m['records']} rec)" if m["records"] not in ("", None)
                                                           else "")
            row[key] = (prev + "; " if prev and prev != "not found" else "") + cell
        elif not prev:
            row[key] = "not found"
    rows = list(by.values())
    for r in rows:
        for l in labels:
            r.setdefault(l, "n/a")
    return rows


def summary_counts(f) -> dict:
    keys = ["urls", "visits", "downloads", "searches", "cookies", "logins", "autofill", "bookmarks", "sessions",
            "cache", "recovered_records", "carved_deleted_urls", "slack", "deleted_files", "user_actions",
            "legacy_edge"]
    by_browser = {}
    for k in keys:
        for r in f.get(k, []):
            b = f"{r.get('browser', 'image')} {r.get('version', '')}".strip()
            by_browser.setdefault(b, {}).setdefault(k, 0)
            by_browser[b][k] += 1
    return by_browser


def write_report(case, f, custody, mem=None):
    out = case.report_dir
    csv_dir = out / "csv"
    csv_dir.mkdir(exist_ok=True)
    locations = write_locations(out)
    matrix = observed_matrix(f)
    write_csv(out / "observed_locations_matrix.csv", matrix)
    for k, rows in f.items():
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            write_csv(csv_dir / f"{k}.csv", rows)
    if mem:
        write_csv(csv_dir / "memory_urls.csv", mem["urls"])
        write_csv(csv_dir / "memory_searches.csv", mem["searches"])
        write_csv(csv_dir / "memory_processes.csv", mem["processes"])
    findings = {k: v for k, v in f.items()}
    findings["memory"] = mem
    (out / "findings.json").write_text(json.dumps(findings, indent=1, sort_keys=True, default=str), encoding="utf-8")

    integ = custody["integrity_verification"]
    counts = summary_counts(f)
    top_urls = sorted(f["urls"], key=lambda u: (-(u.get("visit_count") or 0), u["url"]))
    H = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>BFT report - {html.escape(case.case_id)}</title>"
         f"<style>{CSS}</style></head><body>"]
    H.append(f"<h1>Browser Forensic Report: Chrome vs Edge</h1><div class='muted'>{TOOL_NAME} v{__version__} | "
             f"Case <b>{html.escape(case.case_id)}</b> | Examiner {html.escape(case.examiner)} | "
             f"{custody['started_utc']} to {custody['finished_utc']} (UTC)</div>")
    H.append("<nav>" + "".join(f"<a href='#{a}'>{t}</a>" for a, t in [
        ("survived", "What survived"), ("integrity", "Integrity"), ("locations", "Evidence locations"), ("observed", "Observed"),
        ("history", "History & counts"), ("actions", "User actions"), ("recovered", "Deleted/recovered"),
        ("slack", "File slack"), ("ram", "RAM"), ("legacy", "Legacy Edge"), ("other", "Other artefacts"),
        ("timeline", "Timeline"), ("custody", "Custody")]) + "</nav>")

    surv = f.get("survival", [])
    af = f.get("antiforensics", [])
    n_del = sum(1 for r in surv if r["rank"] == 1)
    n_res = sum(1 for r in surv if r["rank"] == 2)
    n_priv = sum(1 for r in surv if r["rank"] == 0)
    n_high = sum(1 for r in af if r["severity"] == "HIGH")
    H.append("<h2 id='survived'>0. What survived the user's attempts to hide activity</h2>"
             "<p>Every site is correlated across all evidence sources: live history, deleted SQLite rows, carved "
             "records, cache, cookies, favicons, sessions, typed-input stores, web storage, file slack, deleted "
             "files, RAM / process dumps / pagefile and the DNS cache. Sites are ordered by how strongly they suggest "
             "concealment.</p>"
             f"<div class='kpi'><b>{n_high}</b>high-severity anti-forensic indicators</div>"
             f"<div class='kpi'><b>{n_priv}</b>sites only in RAM/DNS (private mode)</div>"
             f"<div class='kpi'><b>{n_del}</b>sites deleted from history but recovered</div>"
             f"<div class='kpi'><b>{n_res}</b>sites with residue but no history</div>")
    H.append("<h3>Anti-forensics indicators</h3>" + _table(af, ["severity", "indicator", "browser", "version",
                                                               "profile", "detail", "evidence"], 200))
    from .survival import SOURCES
    H.append("<h3>Cross-source survival matrix (per site)</h3>" + _table(
        [r for r in surv if r["rank"] < 9] + [r for r in surv if r["rank"] == 9],
        ["site", "verdict", "browsers", "first_seen_utc", "last_seen_utc"] + [l for _k, l, _g in SOURCES]
        + ["example_urls"], 300))
    H.append("<h3>Survival timeline: what the user did and what still proves it</h3>" + _table(
        f.get("survival_timeline", []), ["utc", "browser", "event", "url", "still_provable_from", "site_verdict"],
        400))
    st = "<span class='ok'>PASS: all evidence unchanged</span>" if integ["all_unchanged"] else \
        "<span class='bad'>FAIL: evidence changed, see audit log</span>"
    H.append(f"<h2 id='integrity'>1. Forensic soundness verification</h2><p>{st}. "
             f"{integ['items_checked']} acquired items re-hashed (SHA-256) after analysis; "
             f"{integ['large_sources']} large source(s) (disk image / RAM dump) re-hashed. "
             f"Errors logged: {len(custody['errors'])}. Audit log: <code>audit_log.jsonl</code> (hash-chained). "
             f"Manifest: <code>evidence_manifest.sha256</code>.</p>")
    if custody["large_sources"]:
        H.append(_table([{"source": k, **v} for k, v in custody["large_sources"].items()]))
    H.append("<h3>Installations found</h3>" + _table(
        [{k: v for k, v in i.items() if k != "profiles"} | {"profiles": ", ".join(
            p["name"] + (f" ({p['display_name']})" if p["display_name"] else "") for p in i["profiles"])}
         for i in f["installations"]]))
    H.append("<h3>Records per browser</h3>" + _table([{"browser": b, **c} for b, c in sorted(counts.items())]))

    H.append("<h2 id='locations'>2. Potential evidence locations: Chrome vs Edge (reference table)</h2>"
             "<p>Exported as <code>evidence_locations_chrome_vs_edge.csv/.md</code> for the report.</p>"
             + _table(locations, limit=1000))
    H.append("<h2 id='observed'>3. Locations observed in this case</h2>" + _table(matrix, limit=1000))

    H.append("<h2 id='history'>4. Visit history and visit counts</h2><h3>Most visited URLs</h3>" + _table(
        top_urls, ["browser", "version", "profile", "url", "title", "visit_count", "typed_count", "last_visit_utc"],
        200))
    H.append("<h3>Individual visits</h3>" + _table(
        f["visits"], ["browser", "version", "profile", "visit_utc", "url", "transition_text", "duration_s",
                      "from_visit"], 300))
    H.append("<h3>Downloads</h3>" + _table(f["downloads"], ["browser", "version", "profile", "start_utc",
                                                           "target_path", "url_chain", "received_bytes",
                                                           "state_text", "danger_type", "opened", "mime_type"]))
    H.append("<h3>Search terms</h3>" + _table(f["searches"], ["browser", "version", "profile", "term", "url",
                                                            "last_visit_utc"]))

    H.append("<h2 id='actions'>5. User actions</h2><p>Actions inferred from typed/form/keyword transitions, "
             "searches, downloads, bookmarks, autofill, shortcuts, saved logins and clear-data indicators.</p>"
             + _table(f["user_actions"], ["utc", "browser", "version", "profile", "action", "detail"], 400))

    H.append("<h2 id='recovered'>6. Deleted and superseded records</h2><h3>Records recovered from SQLite "
             "free-list / WAL / journal</h3>" + _table(f["recovered_records"], [
                 "browser", "version", "profile", "source", "table", "url", "title", "visit_count", "typed_count",
                 "last_visit_utc", "status", "page"]))
    H.append("<h3>URLs carved from History not present in live tables</h3>" + _table(
        f["carved_deleted_urls"], ["browser", "version", "profile", "url", "offset", "page", "in_freelist_page"]))
    H.append("<h3>Deleted files recovered from the disk image</h3>" + _table(f["deleted_files"]))

    H.append("<h2 id='slack'>7. File slack</h2>")
    if not f.get("image_mode"):
        H.append("<p class='muted'>File slack requires a disk image source (--image); a logical/mounted folder does "
                 "not expose cluster slack.</p>")
    H.append(_table(f["slack"], ["path", "block_size", "logical_size", "slack_bytes", "non_zero_bytes", "urls",
                                 "preview", "item", "reason"]))

    H.append("<h2 id='ram'>8. RAM analysis</h2>")
    if mem:
        mo = [u for u in mem["urls"] if u["memory_only"]]
        H.append(f"<div class='kpi'><b>{len(mem['urls'])}</b>distinct URLs in RAM</div>"
                 f"<div class='kpi'><b>{len(mo)}</b>found only in RAM</div>"
                 f"<div class='kpi'><b>{len(mem['processes'])}</b>browser processes</div>"
                 f"<p>Volatility: {html.escape(str(mem['volatility']))}</p>")
        H.append("<h3>Memory sources</h3>" + _table(mem.get("dumps", []), ["path", "kind", "sha256", "size", "image",
                                                                          "pid", "process_type", "full_memory"]))
        H.append("<h3>Browser processes</h3>" + _table(mem["processes"]))
        H.append("<h3>Search terms in RAM</h3>" + _table(mem["searches"], limit=200))
        H.append("<h3>URLs in RAM not found on disk (possible Incognito/InPrivate or cleared)</h3>" + _table(
            mo, ["url", "occurrences", "found_in", "process_browser", "first_offset"], 300))
        H.append("<h3>Top domains in RAM</h3>" + _table(mem["domains"], limit=50))
    else:
        H.append("<p class='muted'>No memory dump supplied (--memory).</p>")

    if f.get("dns_cache"):
        H.append("<h3>DNS client cache</h3>" + _table(f["dns_cache"], limit=300))
    H.append("<h2 id='legacy'>9. Legacy Edge (EdgeHTML)</h2>" + _table(f["legacy_edge"], limit=300))

    H.append("<h2 id='other'>10. Other artefacts</h2>")
    for key, title, cols in [
        ("cookies", "Cookies", ["browser", "version", "profile", "host_key", "name", "creation_utc_iso",
                                "last_access_utc_iso", "expires_utc_iso", "value_stored"]),
        ("logins", "Saved logins (passwords not decrypted)", ["browser", "version", "profile", "origin_url",
                                                               "username_value", "date_created_iso",
                                                               "date_last_used_iso", "times_used", "password_stored"]),
        ("autofill", "Autofill", None), ("bookmarks", "Bookmarks / favorites", None),
        ("top_sites", "Top sites", None), ("shortcuts", "Omnibox shortcuts", None),
        ("predictor", "Network action predictor", None), ("sessions", "Session/tab URLs", None),
        ("cache", "Cached resource URLs", ["browser", "version", "profile", "url", "top_frame_site", "format",
                                          "file", "file_mtime_utc"]),
        ("local_storage", "Local Storage origins", None), ("indexeddb", "IndexedDB origins", None),
        ("extensions", "Extensions", None), ("preferences", "Preferences", None),
        ("local_state", "Local State", None), ("edge_collections", "Edge Collections", None),
        ("parse_errors", "Parse errors", None)]:
        H.append(f"<h3>{title}</h3>" + _table(f.get(key, []), cols, 200))

    H.append("<h2 id='timeline'>11. Unified timeline (UTC)</h2>" + _table(
        f["timeline"], ["utc", "browser", "version", "profile", "event", "detail", "extra"], 1000))

    H.append("<h2 id='custody'>12. Chain of custody</h2>" + _table(
        custody["evidence_items"], ["item_id", "origin", "source", "sha256", "md5", "size", "copy_verified",
                                    "acquired_utc", "source_mtime", "final_sha256", "unchanged"], 2000))
    H.append("</body></html>")
    (out / "report.html").write_text("".join(H), encoding="utf-8")
    return out / "report.html"
