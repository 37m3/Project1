"""Validation against ground truth (test methodology).

Ground-truth CSV columns (header required):
  browser            chrome | edge | edge-legacy | any
  url                exact URL the tester visited (or a substring with match=contains)
  expected_visit_count   optional integer
  expected_in        history | recovered | carved | memory | slack | cache | sessions | any
  match              exact (default) | contains
  note               free text

Output: per-row result and a summary (detection rate, visit-count accuracy)
written to report/validation.csv and report/validation.json.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .report import write_csv

LOCS = {
    "history": ["urls"], "recovered": ["recovered_records"], "carved": ["carved_deleted_urls"],
    "cache": ["cache"], "sessions": ["sessions"], "slack": ["slack"], "deleted": ["deleted_files"],
    "legacy": ["legacy_edge"],
}


def _match(candidate: str, url: str, mode: str) -> bool:
    if not candidate:
        return False
    return url in candidate if mode == "contains" else candidate == url


def validate(case_dir: Path, gt_path: Path) -> dict:
    case_dir = Path(case_dir)
    f = json.loads((case_dir / "report" / "findings.json").read_text(encoding="utf-8"))
    mem = f.get("memory") or {}
    results = []
    with open(gt_path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            url, browser = row["url"].strip(), (row.get("browser") or "any").strip().lower()
            mode = (row.get("match") or "exact").strip().lower()
            where, counts = [], []
            for loc, keys in LOCS.items():
                for k in keys:
                    for r in f.get(k, []):
                        if browser != "any" and not str(r.get("browser", browser)).startswith(browser) \
                                and k not in ("slack", "deleted_files"):
                            continue
                        if k in ("slack", "deleted_files"):
                            hit = any(_match(u, url, mode) for u in r.get("urls", []))
                        else:
                            hit = _match(r.get("url", ""), url, mode)
                        if hit:
                            where.append(loc)
                            if k == "urls":
                                counts.append(r.get("visit_count"))
            for r in mem.get("urls", []):
                if _match(r["url"], url, mode):
                    where.append("memory")
                    break
            where = sorted(set(where))
            exp_in = (row.get("expected_in") or "any").strip().lower()
            found = bool(where) if exp_in == "any" else exp_in in where
            exp_cnt = (row.get("expected_visit_count") or "").strip()
            cnt_ok = ""
            if exp_cnt:
                cnt_ok = int(exp_cnt) in [c for c in counts if c is not None]
            results.append({"browser": browser, "url": url, "expected_in": exp_in, "found": found,
                            "found_in": ", ".join(where), "expected_visit_count": exp_cnt,
                            "tool_visit_count": ", ".join(str(c) for c in counts), "visit_count_correct": cnt_ok,
                            "note": row.get("note", "")})
    n = len(results)
    found = sum(1 for r in results if r["found"])
    cnt_rows = [r for r in results if r["visit_count_correct"] != ""]
    cnt_ok = sum(1 for r in cnt_rows if r["visit_count_correct"])
    summary = {"ground_truth_items": n, "detected": found, "detection_rate": round(found / n, 4) if n else None,
               "visit_count_checks": len(cnt_rows), "visit_count_correct": cnt_ok,
               "visit_count_accuracy": round(cnt_ok / len(cnt_rows), 4) if cnt_rows else None,
               "missed": [r["url"] for r in results if not r["found"]]}
    out = case_dir / "report"
    write_csv(out / "validation.csv", results)
    (out / "validation.json").write_text(json.dumps({"summary": summary, "results": results}, indent=1),
                                         encoding="utf-8")
    return {"summary": summary, "results": results}
