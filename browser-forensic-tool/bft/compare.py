"""Cross-validation against another tool's export (NIST CFTT-style comparison).

Works with any CSV that has a URL column and (optionally) a visit-count
column, e.g. Hindsight (save the XLSX 'Timeline' sheet as CSV),
NirSoft BrowsingHistoryView ('URL', 'Visit Count') or Autopsy
'Web History' CSV export. Visit-level exports are collapsed per URL.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .report import write_csv


def _pick(cols, *cands):
    low = {c.lower().strip(): c for c in cols}
    for cand in cands:
        if cand in low:
            return low[cand]
    for c in cols:
        lc = c.lower()
        if all(w in lc for w in cands[0].split()):
            return c
    return None


def compare(case_dir: Path, other: Path, name: str, browser: str | None = None) -> dict:
    f = json.loads((Path(case_dir) / "report" / "findings.json").read_text(encoding="utf-8"))
    ours = {}
    for u in f.get("urls", []):
        if browser and not u["browser"].startswith(browser):
            continue
        ours[u["url"]] = max(ours.get(u["url"], 0), u.get("visit_count") or 0)
    raw = Path(other).read_bytes()
    text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig", "replace")
    rows = list(csv.DictReader(text.splitlines()))
    if not rows:
        raise SystemExit("Empty CSV")
    cols = list(rows[0].keys())
    ucol = _pick(cols, "url", "page url", "location")
    vcol = _pick(cols, "visit count", "visit_count", "visits", "count")
    if not ucol:
        raise SystemExit(f"No URL column found in {other}; columns: {cols}")
    theirs, visit_rows = {}, {}
    for r in rows:
        u = (r.get(ucol) or "").strip()
        if not u.startswith(("http", "file", "ftp", "chrome", "edge")):
            continue
        visit_rows[u] = visit_rows.get(u, 0) + 1
        try:
            vc = int(float(r.get(vcol) or 0)) if vcol else 0
        except ValueError:
            vc = 0
        theirs[u] = max(theirs.get(u, 0), vc)
    if not vcol:
        theirs = visit_rows
    both = sorted(set(ours) & set(theirs))
    detail = []
    for u in sorted(set(ours) | set(theirs)):
        detail.append({"url": u, "bft_visit_count": ours.get(u, ""), f"{name}_visit_count": theirs.get(u, ""),
                       "in_bft": u in ours, f"in_{name}": u in theirs,
                       "count_match": (ours.get(u) == theirs.get(u)) if u in ours and u in theirs else ""})
    agree = sum(1 for u in both if ours[u] == theirs[u])
    summary = {"tool": name, "bft_urls": len(ours), f"{name}_urls": len(theirs), "in_both": len(both),
               "only_bft": len(set(ours) - set(theirs)), f"only_{name}": len(set(theirs) - set(ours)),
               "visit_count_agreement": f"{agree}/{len(both)}",
               "note": "BFT also reports deleted/RAM/slack evidence that live-database tools do not list; "
                       "this comparison covers live history only."}
    out = Path(case_dir) / "report"
    write_csv(out / f"compare_{name}.csv", detail)
    (out / f"compare_{name}.json").write_text(json.dumps({"summary": summary}, indent=1), encoding="utf-8")
    return {"summary": summary, "detail": detail}
