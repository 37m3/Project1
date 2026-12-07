"""Orchestrates acquisition -> parsing -> recovery -> correlation."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse

from . import discovery, legacy_edge, recovery
from .knowledge import ARTEFACTS
from .parsers import chromium as P
from .timeutil import webkit_to_iso

SQLITE_PARSERS = {
    "cookies": P.parse_cookies, "login_data": P.parse_logins, "top_sites": P.parse_top_sites,
    "shortcuts": P.parse_shortcuts, "network_action_predictor": P.parse_predictor, "favicons": P.parse_favicons,
}
FILES_PARSERS = {
    "sessions": P.parse_sessions, "cache": P.parse_cache, "code_cache": P.parse_cache,
    "local_storage": P.parse_leveldb_origins, "session_storage": P.parse_leveldb_origins,
    "indexeddb": P.parse_indexeddb, "extensions": P.parse_extensions,
}
RECORD_KEYS = ["urls", "visits", "downloads", "searches", "cookies", "logins", "autofill", "keywords", "bookmarks",
               "top_sites", "shortcuts", "predictor", "favicons", "sessions", "cache", "code_cache", "local_storage",
               "session_storage", "indexeddb", "extensions", "preferences", "local_state", "edge_collections",
               "recovered_records", "carved_deleted_urls", "slack", "deleted_files", "legacy_edge", "user_actions",
               "timeline", "artefact_matrix", "parse_errors"]


class Analyzer:
    def __init__(self, case, cache_limit_mb=512):
        self.case = case
        self.f = {k: [] for k in RECORD_KEYS}
        self.f["installations"] = []
        self.f["integrity"] = {}
        self.items_by_path: dict[str, object] = {}
        self.cache_limit = cache_limit_mb * 1024 * 1024

    # ------------------------------------------------------------ helpers --
    def _item(self, path: Path, base: Path):
        key = str(Path(path).resolve())
        if key in self.items_by_path:
            return self.items_by_path[key]
        try:
            rel = "filesystem/" + Path(path).resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            rel = "filesystem/" + Path(path).name
        item = self.case.acquire_file(path, rel)
        if item:
            self.items_by_path[key] = item
        return item

    def _tag(self, rows, inst, prof):
        for r in rows:
            r.setdefault("browser", inst.browser)
            r.setdefault("version", inst.version)
            r.setdefault("profile", prof)
            r.setdefault("user", inst.user)
        return rows

    # ------------------------------------------------------------- disk ----
    def analyse_tree(self, root: Path, base: Path, browser_hint=None):
        installs = discovery.discover(root, browser_hint)
        self.case.audit.log("discovery", root=str(root), installations=[i.label for i in installs])
        for inst in installs:
            self.f["installations"].append({
                "label": inst.label, "browser": inst.browser, "family": inst.family, "version": inst.version,
                "version_source": inst.version_source, "user": inst.user, "user_data": str(inst.user_data),
                "profiles": [{"name": p.name, "display_name": p.display_name, "path": str(p.path)}
                             for p in inst.profiles]})
            for a in discovery.all_userdata_artefacts():
                files = discovery.artefact_files(inst.user_data, a)
                items = [self._item(f, base) for f in files]
                self._matrix(inst, "(User Data)", a, inst.user_data, files, items)
                if a["id"] == "local_state" and items and items[0]:
                    self.f["local_state"] += self._tag([P.parse_local_state(Path(items[0].pristine))], inst, "")
            for prof in inst.profiles:
                self._analyse_profile(inst, prof, base)
        for leg in discovery.find_legacy_edge(root):
            self._analyse_legacy(leg, base)
        return installs

    def _matrix(self, inst, prof_name, a, base_dir, files, items, records=None):
        found = ""
        if files:
            try:
                found = Path(files[0]).relative_to(base_dir).as_posix()
            except ValueError:
                found = Path(files[0]).name
        self.f["artefact_matrix"].append({
            "installation": inst.label, "browser": inst.browser, "version": inst.version, "profile": prof_name,
            "artefact_id": a["id"], "artefact": a["name"], "category": a["category"], "found": bool(files),
            "found_path": found, "files": len(files), "bytes": sum(i.size for i in items if i),
            "sha256": items[0].sha256 if len(items) == 1 and items[0] else ("multiple" if items else ""),
            "records": records if records is not None else "",
        })

    def _analyse_profile(self, inst, prof, base):
        pname = prof.name
        acquired = []
        # Pass 1: acquire everything first, so SQLite companions (-wal/-journal)
        # are in the evidence store before any working copy is made.
        for a in discovery.all_profile_artefacts():
            if a["browsers"] == "edge" and inst.family == "chrome":
                continue
            files = discovery.artefact_files(prof.path, a)
            items = [i for i in (self._item(f, base) for f in files) if i]
            acquired.append((a, files, items))
        # Pass 2: parse working copies.
        for a, files, items in acquired:
            n = None
            try:
                n = self._parse(a, inst, pname, items)
            except Exception as exc:  # keep going; record the failure
                self.f["parse_errors"].append({"browser": inst.browser, "profile": pname, "artefact": a["id"],
                                               "error": f"{type(exc).__name__}: {exc}"})
                self.case.error("parse_error", artefact=a["id"], profile=pname, error=str(exc))
            self._matrix(inst, pname, a, prof.path, files, items, n)

    def _parse(self, a, inst, pname, items):
        if not items:
            return None
        aid = a["id"]
        if aid == "history":
            wc = self.case.working_copy(items[0])
            h = P.parse_history(wc)
            for k in ("urls", "visits", "downloads", "searches"):
                self.f[k] += self._tag(h[k], inst, pname)
            self.f.setdefault("history_sequences", []).append(
                {"browser": inst.browser, "version": inst.version, "profile": pname, "user": inst.user,
                 **{f"seq_{k}": v for k, v in h["sequence"].items()}})
            self._recover_history(items[0], h, inst, pname)
            return len(h["urls"])
        if aid in SQLITE_PARSERS:
            rows = []
            for it in items:
                r = SQLITE_PARSERS[aid](self.case.working_copy(it))
                for x in r:
                    x["source_file"] = Path(it.pristine).name
                rows += r
            key = {"login_data": "logins", "network_action_predictor": "predictor"}.get(aid, aid)
            self.f[key] += self._tag(rows, inst, pname)
            return len(rows)
        if aid == "web_data":
            w = P.parse_web_data(self.case.working_copy(items[0]))
            self.f["autofill"] += self._tag(w["autofill"], inst, pname)
            self.f["keywords"] += self._tag(w["keywords"], inst, pname)
            return len(w["autofill"])
        if aid == "bookmarks":
            rows = []
            for it in items:
                for b in P.parse_bookmarks(Path(it.pristine)):
                    b["source_file"] = Path(it.pristine).name
                    rows.append(b)
            self.f["bookmarks"] += self._tag(rows, inst, pname)
            return len(rows)
        if aid == "preferences":
            for it in items:
                p = P.parse_preferences(Path(it.pristine))
                p["source_file"] = Path(it.pristine).name
                self.f["preferences"] += self._tag([p], inst, pname)
            return len(items)
        if aid in FILES_PARSERS:
            paths = [Path(i.pristine) for i in items]
            rows = FILES_PARSERS[aid](paths, self.cache_limit) if aid in ("cache", "code_cache") \
                else FILES_PARSERS[aid](paths)
            self.f[aid] += self._tag(rows, inst, pname)
            return len(rows)
        if aid == "edge_collections":
            g = P.parse_generic_sqlite(self.case.working_copy(items[0]))
            rows = [{"table": t, "rows": v["rows"], "columns": ", ".join(v["columns"]),
                     "sample": v["sample"][:20]} for t, v in g.items()]
            self.f["edge_collections"] += self._tag(rows, inst, pname)
            return sum(max(0, v["rows"]) for v in g.values())
        if aid == "history_journal":
            return len(items)
        return len(items)  # presence-only artefacts

    def _recover_history(self, item, h, inst, pname):
        pristine = Path(item.pristine)
        db = pristine.read_bytes()
        wal = pristine.with_name(pristine.name + "-wal")
        jrn = pristine.with_name(pristine.name + "-journal")
        rec = recovery.recover_sqlite(db, wal.read_bytes() if wal.exists() else None,
                                      jrn.read_bytes() if jrn.exists() else None)
        live = {(u["url"], u.get("visit_count")) for u in h["urls"]}
        live_urls = {u["url"] for u in h["urls"]}
        for d in h["downloads"]:
            live_urls.update(filter(None, [d.get("tab_url"), d.get("referrer"), d.get("site_url")]))
            live_urls.update(d.get("url_chain", "").split(" -> "))
        out = []
        seen = set()
        id_to_url = {u["id"]: u["url"] for u in h["urls"]}
        live_visits = {(v.get("id"), v.get("visit_time")) for v in h["visits"]}  # stale page copies are not deletions
        for key in ("freelist_records", "wal_records", "journal_records"):
            for r in rec[key]:
                if recovery.looks_like_urls_row(r["values"]):
                    id_to_url.setdefault(r["rowid"], r["values"][1])
        sources = [("SQLite free-list page", "freelist_records"), ("WAL frame", "wal_records"),
                   ("rollback journal", "journal_records")]
        free_pages = set(recovery.freelist_pages(db))
        ps = (rec["header"] or {}).get("page_size", 4096)

        def add_url_row(src, page, rowid, url, title, vc, tc, lvt):
            k = (url, vc, lvt)
            if (url, vc) in live or k in seen:
                return
            seen.add(k)
            out.append({"source": src, "page": page, "table": "urls", "rowid": rowid, "url": url,
                        "title": title, "visit_count": vc, "typed_count": tc,
                        "last_visit_utc": webkit_to_iso(lvt),
                        "status": "deleted" if url not in live_urls else "older version (count changed)"})

        for src, key in sources:
            for r in rec[key]:
                v = r["values"]
                if recovery.looks_like_urls_row(v):
                    add_url_row(src, r.get("page"), r["rowid"], v[1], v[2] if isinstance(v[2], str) else "",
                                v[3], v[4], v[5])
                elif recovery.looks_like_visits_row(v):
                    if (r["rowid"], v[2]) in live_visits or (src, "v", r["rowid"]) in seen:
                        continue
                    seen.add((src, "v", r["rowid"]))
                    out.append({"source": src, "page": r.get("page"), "table": "visits", "rowid": r["rowid"],
                                "url": id_to_url.get(v[1], f"(url_id {v[1]})"), "title": "", "visit_count": "",
                                "typed_count": "", "last_visit_utc": webkit_to_iso(v[2]),
                                "status": "deleted visit (" + P.transition_text(v[4]) + ")"})
        # Signature carving catches records in live-page freeblocks and
        # unallocated areas that have no b-tree header any more.
        for blob, label in ((db, "History"), (jrn.read_bytes() if jrn.exists() else b"", "History-journal"),
                            (wal.read_bytes() if wal.exists() else b"", "History-wal")):
            for c in recovery.carve_url_records(blob):
                page = c["offset"] // ps + 1
                where = ("free-list page" if page in free_pages else "freeblock/unallocated in live page") \
                    if label == "History" else label
                add_url_row(f"record carving ({where})", page if label == "History" else "", "",
                            c["url"], c["title"], c["visit_count"], c["typed_count"], c["last_visit_time"])
        self.f["recovered_records"] += self._tag(out, inst, pname)
        live_origins = {f"{urlparse(u).scheme}://{urlparse(u).netloc}/" for u in live_urls if "://" in u}
        known = live_urls | {r["url"] for r in out}
        lengths = sorted({len(u) for u in known})
        carved = {}
        for off, url, _e in recovery.carve_urls(db, utf16=False):
            if url in live_origins or url in carved or any(url[:n] in known for n in lengths if n <= len(url)):
                continue
            carved[url] = off
        rows = [{"url": u, "offset": hex(o), "page": o // ps + 1,
                 "in_freelist_page": (o // ps + 1) in free_pages, "file": "History"}
                for u, o in sorted(carved.items(), key=lambda x: x[1])]
        self.f["carved_deleted_urls"] += self._tag(rows, inst, pname)
        self.case.audit.log("history_recovery", profile=pname, browser=inst.browser,
                            freelist_pages=len(free_pages), recovered=len(out), carved=len(rows),
                            wal_frames=rec["wal_frames"])

    def _analyse_legacy(self, leg, base):
        class _I:  # minimal installation stand-in for tagging
            browser, version, user, label = "edge-legacy", "EdgeHTML", leg["user"], f"edge-legacy ({leg['user']})"
        inst = _I()
        if leg["webcache"]:
            wc_dir = Path(leg["webcache"]).parent
            items = [self._item(f, base) for f in sorted(wc_dir.iterdir()) if f.is_file()]
            main = next((i for i in items if i and Path(i.pristine).name.lower() == "webcachev01.dat"), None)
            if main:
                work = self.case.working_copy(main, companions=())
                for it in items:
                    if it and it is not main:
                        self.case.working_copy(it, companions=())
                res = legacy_edge.parse_webcache(work)
                if "error" in res:
                    self.f["parse_errors"].append({"browser": "edge-legacy", "profile": "", "artefact": "WebCache",
                                                   "error": res["error"]})
                for e in res.get("entries", []):
                    self.f["legacy_edge"].append({"user": leg["user"], **e})
        for sp in leg["spartan"]:
            it = self._item(sp, base)
            if it:
                res = legacy_edge.parse_spartan(self.case.working_copy(it, companions=()))
                for fav in res.get("favorites", []):
                    self.f["legacy_edge"].append({"user": leg["user"], "container": "Favorites (spartan.edb)",
                                                  "url": fav.get("url"), "access_count": "",
                                                  "accessed_utc": fav.get("date_updated_utc")})
        self.case.audit.log("legacy_edge", user=leg["user"], entries=len(self.f["legacy_edge"]))

    # -------------------------------------------------------- correlation --
    def derive_user_actions(self):
        ua = []
        for v in self.f["visits"]:
            core = (v.get("transition") or 0) & 0xFF
            if core in (1, 7, 9):
                kind = {1: "Typed URL in address bar", 7: "Submitted a web form", 9: "Searched via omnibox keyword"}[core]
                ua.append({"utc": v["visit_utc"], "action": kind, "detail": v["url"], **_who(v)})
        for s in self.f["searches"]:
            ua.append({"utc": s.get("last_visit_utc", ""), "action": "Search term entered",
                       "detail": s.get("term", ""), **_who(s)})
        for d in self.f["downloads"]:
            ua.append({"utc": d.get("start_utc", ""), "action": f"Downloaded file ({d.get('state_text')})",
                       "detail": f"{d.get('target_path', '')} <- {d.get('url_chain', '') or d.get('tab_url', '')}",
                       **_who(d)})
            if d.get("opened"):
                ua.append({"utc": webkit_to_iso(d.get("last_access_time")), "action": "Opened downloaded file",
                           "detail": d.get("target_path", ""), **_who(d)})
        for b in self.f["bookmarks"]:
            if b.get("source_file") == "Bookmarks":
                ua.append({"utc": b.get("date_added_utc", ""), "action": "Added bookmark/favorite",
                           "detail": f"{b.get('name')} {b.get('url')}", **_who(b)})
        for a in self.f["autofill"]:
            ua.append({"utc": a.get("date_last_used_iso", ""), "action": f"Typed into form field '{a.get('name')}'",
                       "detail": f"{a.get('value')} (used {a.get('count')}x)", **_who(a)})
        for s in self.f["shortcuts"]:
            ua.append({"utc": s.get("last_access_utc", ""), "action": "Typed text in address bar (shortcut)",
                       "detail": f"'{s.get('text')}' -> {s.get('url')}", **_who(s)})
        for l in self.f["logins"]:
            ua.append({"utc": l.get("date_created_iso", ""), "action": "Saved a password",
                       "detail": f"{l.get('username_value')} @ {l.get('origin_url')}", **_who(l)})
        for p in self.f["preferences"]:
            for k, v in (p.get("clear_browsing_data_indicators") or {}).items():
                ua.append({"utc": v if isinstance(v, str) and v[:2] in ("19", "20") else "",
                           "action": "Cleared browsing data (indicator)", "detail": f"{k} = {v}", **_who(p)})
        ua.sort(key=lambda x: (x["utc"] or "9999", x["browser"], x["action"], str(x["detail"])))
        self.f["user_actions"] = ua

    def build_timeline(self):
        t = []
        for v in self.f["visits"]:
            t.append({"utc": v["visit_utc"], "event": "Page visit", "detail": v["url"],
                      "extra": v["transition_text"], **_who(v)})
        for u in self.f["urls"]:
            t.append({"utc": u["last_visit_utc"], "event": "URL last visited",
                      "detail": u["url"], "extra": f"visit_count={u.get('visit_count')}", **_who(u)})
        for c in self.f["cookies"]:
            t.append({"utc": c.get("creation_utc_iso", ""), "event": "Cookie created",
                      "detail": f"{c.get('host_key')} {c.get('name')}", "extra": "", **_who(c)})
        for r in self.f["recovered_records"]:
            t.append({"utc": r["last_visit_utc"], "event": f"RECOVERED {r['table']} ({r['source']})",
                      "detail": r["url"], "extra": r["status"], **_who(r)})
        for e in self.f["legacy_edge"]:
            t.append({"utc": e.get("accessed_utc", ""), "event": f"Legacy Edge {e.get('container')}",
                      "detail": e.get("url", ""), "extra": f"AccessCount={e.get('access_count')}",
                      "browser": "edge-legacy", "version": "EdgeHTML", "profile": "", "user": e.get("user", "")})
        for a in self.f["user_actions"]:
            if not a["action"].startswith(("Typed URL",)):
                t.append({"utc": a["utc"], "event": a["action"], "detail": a["detail"], "extra": "", **_who(a)})
        t = [x for x in t if x["utc"]]
        t.sort(key=lambda x: (x["utc"], x["browser"], x["event"], str(x["detail"])))
        self.f["timeline"] = t

    def disk_url_index(self) -> dict:
        idx = defaultdict(set)
        for key in ("urls", "cache", "sessions", "recovered_records", "carved_deleted_urls", "favicons"):
            for r in self.f[key]:
                u = r.get("url") or r.get("page_url")
                if u:
                    idx[u].add(f"{r.get('browser')} {r.get('version')} [{key}]")
        for r in self.f["legacy_edge"]:
            idx[r.get("url", "").split("@", 1)[-1]].add("edge-legacy [webcache]")
        return idx


def _who(r):
    return {"browser": r.get("browser", ""), "version": r.get("version", ""), "profile": r.get("profile", ""),
            "user": r.get("user", "")}
