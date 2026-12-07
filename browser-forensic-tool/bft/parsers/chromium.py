"""Parsers for Chromium-family (Chrome / Edge 79+) artefacts.

All parsers receive *working copies* (never originals) and are tolerant to
schema differences between browser versions: they select only the columns
that exist in the database they are given.
"""

from __future__ import annotations

import json
import re
import sqlite3
import struct
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from ..recovery import carve_urls
from ..timeutil import webkit_to_iso, unix_to_iso

TRANSITION_CORE = {0: "LINK", 1: "TYPED", 2: "AUTO_BOOKMARK", 3: "AUTO_SUBFRAME", 4: "MANUAL_SUBFRAME",
                   5: "GENERATED", 6: "AUTO_TOPLEVEL", 7: "FORM_SUBMIT", 8: "RELOAD", 9: "KEYWORD",
                   10: "KEYWORD_GENERATED"}
TRANSITION_QUALIFIERS = {0x00800000: "BLOCKED", 0x01000000: "FORWARD_BACK", 0x02000000: "FROM_ADDRESS_BAR",
                         0x04000000: "HOME_PAGE", 0x08000000: "FROM_API", 0x10000000: "CHAIN_START",
                         0x20000000: "CHAIN_END", 0x40000000: "CLIENT_REDIRECT", 0x80000000: "SERVER_REDIRECT"}
DOWNLOAD_STATE = {0: "IN_PROGRESS", 1: "COMPLETE", 2: "CANCELLED", 3: "BUG_DATA", 4: "INTERRUPTED"}


def transition_text(t) -> str:
    try:
        t = int(t) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return ""
    quals = [n for bit, n in TRANSITION_QUALIFIERS.items() if t & bit]
    return TRANSITION_CORE.get(t & 0xFF, str(t & 0xFF)) + ("|" + "|".join(quals) if quals else "")


def open_db(path: Path) -> sqlite3.Connection:
    """Open a working copy read-only. Falls back to immutable mode if the
    read-only open fails (e.g. WAL without -shm)."""
    uri = Path(path).resolve().as_uri()
    try:
        con = sqlite3.connect(f"{uri}?mode=ro", uri=True)
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.DatabaseError:
        con = sqlite3.connect(f"{uri}?mode=ro&immutable=1", uri=True)
    con.row_factory = sqlite3.Row
    con.text_factory = lambda b: b.decode("utf-8", "replace")
    return con


def columns(con, table) -> list[str]:
    try:
        return [r[1] for r in con.execute(f'PRAGMA table_info("{table}")')]
    except sqlite3.DatabaseError:
        return []


def tables(con) -> list[str]:
    return [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]


def select(con, table, wanted, order=None, alias=None):
    have = set(columns(con, table))
    cols = [c for c in wanted if c in have]
    if not cols:
        return []
    sql = f'SELECT {", ".join(chr(34) + c + chr(34) for c in cols)} FROM "{table}"'
    if order and order in have:
        sql += f' ORDER BY "{order}"'
    return [dict(r) for r in con.execute(sql)]


# ------------------------------------------------------------------ History --

def parse_history(path: Path) -> dict:
    con = open_db(path)
    out = {"urls": [], "visits": [], "downloads": [], "searches": [], "schema": {}, "sequence": {}}
    try:
        out["sequence"] = {r[0]: r[1] for r in con.execute("SELECT name, seq FROM sqlite_sequence")}
    except sqlite3.DatabaseError:
        pass
    for t in ("urls", "visits", "downloads", "downloads_url_chains", "keyword_search_terms", "segments"):
        out["schema"][t] = columns(con, t)
    urls = select(con, "urls", ["id", "url", "title", "visit_count", "typed_count", "last_visit_time", "hidden"],
                  order="id")
    by_id = {}
    for u in urls:
        u["last_visit_utc"] = webkit_to_iso(u.get("last_visit_time"))
        by_id[u["id"]] = u
        out["urls"].append(u)
    for v in select(con, "visits", ["id", "url", "visit_time", "from_visit", "transition", "visit_duration",
                                    "is_known_to_sync", "opener_visit"], order="id"):
        u = by_id.get(v.get("url"), {})
        v["url_id"] = v.pop("url", None)
        v["url"] = u.get("url", "")
        v["title"] = u.get("title", "")
        v["visit_utc"] = webkit_to_iso(v.get("visit_time"))
        v["transition_text"] = transition_text(v.get("transition"))
        v["duration_s"] = round((v.get("visit_duration") or 0) / 1e6, 1)
        out["visits"].append(v)
    chains = {}
    for c in select(con, "downloads_url_chains", ["id", "chain_index", "url"], order="chain_index"):
        chains.setdefault(c["id"], []).append(c["url"])
    for d in select(con, "downloads", ["id", "guid", "current_path", "target_path", "start_time", "end_time",
                                       "received_bytes", "total_bytes", "state", "danger_type", "interrupt_reason",
                                       "opened", "last_access_time", "referrer", "site_url", "tab_url",
                                       "tab_referrer_url", "mime_type", "original_mime_type"], order="id"):
        d["start_utc"] = webkit_to_iso(d.get("start_time"))
        d["end_utc"] = webkit_to_iso(d.get("end_time"))
        d["state_text"] = DOWNLOAD_STATE.get(d.get("state"), str(d.get("state")))
        d["url_chain"] = " -> ".join(chains.get(d.get("id"), []))
        out["downloads"].append(d)
    for s in select(con, "keyword_search_terms", ["keyword_id", "url_id", "term", "normalized_term"]):
        u = by_id.get(s.get("url_id"), {})
        s["url"] = u.get("url", "")
        s["last_visit_utc"] = u.get("last_visit_utc", "")
        out["searches"].append(s)
    con.close()
    return out


# ------------------------------------------------------------- Other SQLite --

def _enc_scheme(blob) -> str:
    if not blob:
        return "none"
    b = bytes(blob[:3])
    if b in (b"v10", b"v11"):
        return b.decode() + " (AES-GCM, key in Local State, DPAPI-protected)"
    if b == b"v20":
        return "v20 (app-bound encryption, Chrome 127+)"
    return "DPAPI blob (pre-v80)"


def parse_cookies(path: Path) -> list[dict]:
    con = open_db(path)
    rows = select(con, "cookies", ["host_key", "name", "path", "creation_utc", "expires_utc", "last_access_utc",
                                   "last_update_utc", "is_secure", "is_httponly", "is_persistent", "samesite",
                                   "source_scheme", "encrypted_value", "value"], order="creation_utc")
    for r in rows:
        enc = r.pop("encrypted_value", None)
        plain = r.pop("value", "")
        r["value_stored"] = "plaintext" if plain else _enc_scheme(enc)
        for k in ("creation_utc", "expires_utc", "last_access_utc", "last_update_utc"):
            if k in r:
                r[k + "_iso"] = webkit_to_iso(r[k])
    con.close()
    return rows


def parse_logins(path: Path) -> list[dict]:
    con = open_db(path)
    rows = select(con, "logins", ["origin_url", "action_url", "signon_realm", "username_value", "password_value",
                                  "date_created", "date_last_used", "date_password_modified", "times_used",
                                  "blacklisted_by_user"], order="date_created")
    for r in rows:
        r["password_stored"] = _enc_scheme(r.pop("password_value", None))  # never decrypted
        for k in ("date_created", "date_last_used", "date_password_modified"):
            if k in r:
                r[k + "_iso"] = webkit_to_iso(r[k])
    con.close()
    return rows


def parse_web_data(path: Path) -> dict:
    con = open_db(path)
    autofill = select(con, "autofill", ["name", "value", "count", "date_created", "date_last_used"],
                      order="date_created")
    for r in autofill:
        r["date_created_iso"] = unix_to_iso(r.get("date_created"))
        r["date_last_used_iso"] = unix_to_iso(r.get("date_last_used"))
    keywords = select(con, "keywords", ["short_name", "keyword", "url", "last_visited", "usage_count"])
    cards = len(select(con, "credit_cards", ["guid"]))
    con.close()
    return {"autofill": autofill, "keywords": keywords, "credit_cards_count": cards}


def parse_top_sites(path: Path) -> list[dict]:
    con = open_db(path)
    rows = select(con, "top_sites", ["url", "url_rank", "title"], order="url_rank")
    if not rows:
        rows = select(con, "thumbnails", ["url", "url_rank", "title", "last_updated"], order="url_rank")
    con.close()
    return rows


def parse_shortcuts(path: Path) -> list[dict]:
    con = open_db(path)
    rows = select(con, "omni_box_shortcuts", ["text", "fill_into_edit", "url", "contents", "last_access_time",
                                              "number_of_hits"], order="last_access_time")
    for r in rows:
        r["last_access_utc"] = webkit_to_iso(r.get("last_access_time"))
    con.close()
    return rows


def parse_predictor(path: Path) -> list[dict]:
    con = open_db(path)
    rows = select(con, "network_action_predictor", ["user_text", "url", "number_of_hits", "number_of_misses"])
    con.close()
    return rows


def parse_favicons(path: Path) -> list[dict]:
    con = open_db(path)
    rows = select(con, "icon_mapping", ["page_url", "icon_id"], order="page_url")
    con.close()
    return rows


def parse_generic_sqlite(path: Path, max_rows=500) -> dict:
    con = open_db(path)
    out = {}
    for t in tables(con):
        cols = columns(con, t)
        try:
            n = con.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0]
            sample = [{k: (v if not isinstance(v, bytes) else f"<{len(v)} bytes>") for k, v in dict(r).items()}
                      for r in con.execute(f'SELECT * FROM "{t}" LIMIT {max_rows}')]
        except sqlite3.DatabaseError:
            n, sample = -1, []
        out[t] = {"columns": cols, "rows": n, "sample": sample}
    con.close()
    return out


# ---------------------------------------------------------------- JSON etc --

def _load_json(path: Path) -> dict:
    try:
        return json.loads(Path(path).read_bytes().decode("utf-8", "replace"))
    except ValueError:
        return {}


def parse_bookmarks(path: Path) -> list[dict]:
    data = _load_json(path)
    out = []

    def walk(node, folder):
        if node.get("type") == "url":
            out.append({"name": node.get("name", ""), "url": node.get("url", ""), "folder": folder,
                        "date_added_utc": webkit_to_iso(node.get("date_added")),
                        "date_last_used_utc": webkit_to_iso(node.get("date_last_used"))})
        for ch in node.get("children", []) or []:
            walk(ch, folder + "/" + node.get("name", "") if node.get("type") == "folder" else folder)

    for root_name, root in (data.get("roots") or {}).items():
        if isinstance(root, dict):
            walk(root, root_name)
    return out


def _find_keys(obj, pred, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else k
            if pred(p, v):
                yield p, v
            yield from _find_keys(v, pred, p)


def parse_preferences(path: Path) -> dict:
    p = _load_json(path)
    accounts = [{"email": a.get("email", ""), "full_name": a.get("full_name", ""), "gaia": a.get("gaia", "")}
                for a in p.get("account_info", []) or [] if isinstance(a, dict)]
    clear = {k: (webkit_to_iso(v) or v) for k, v in _find_keys(
        p, lambda k, v: "clear" in k.lower() and ("time" in k.lower() or "date" in k.lower())
        and isinstance(v, (str, int)))}
    exts = {}
    for eid, e in ((p.get("extensions") or {}).get("settings") or {}).items():
        if isinstance(e, dict):
            m = e.get("manifest") or {}
            exts[eid] = {"name": m.get("name", ""), "version": m.get("version", ""),
                         "install_time": webkit_to_iso(e.get("install_time") or e.get("first_install_time")),
                         "state": e.get("state", "")}
    return {
        "profile_name": (p.get("profile") or {}).get("name", ""),
        "accounts": accounts,
        "download_directory": (p.get("download") or {}).get("default_directory", ""),
        "savefile_directory": (p.get("savefile") or {}).get("default_directory", ""),
        "last_browser_version": (p.get("extensions") or {}).get("last_chrome_version", ""),
        "clear_browsing_data_indicators": clear,
        "extensions": exts,
        "incognito_mode_availability": (p.get("incognito") or {}).get("mode_availability", ""),
    }


def parse_local_state(path: Path) -> dict:
    p = _load_json(path)
    oc = p.get("os_crypt") or {}
    return {
        "profiles": {k: {"name": v.get("name", ""), "user_name": v.get("user_name", ""),
                         "active_time": unix_to_iso(v.get("active_time"))}
                     for k, v in ((p.get("profile") or {}).get("info_cache") or {}).items() if isinstance(v, dict)},
        "last_used_profile": (p.get("profile") or {}).get("last_used", ""),
        "os_crypt_key_present": bool(oc.get("encrypted_key")),
        "app_bound_key_present": bool(oc.get("app_bound_encrypted_key")),
    }


# -------------------------------------------------------- raw-byte artefacts --

def parse_sessions(files: list[Path]) -> list[dict]:
    """SNSS session/tab files: record each URL with the file it came from.
    (Full SNSS command parsing is not needed to locate the evidence.)"""
    out = []
    for f in files:
        data = Path(f).read_bytes()
        magic = data[:4]
        seen = set()
        for off, url, enc in carve_urls(data):
            if url in seen:
                continue
            seen.add(url)
            out.append({"file": Path(f).name, "snss": magic == b"SNSS", "offset": off, "url": url})
    return out


SIMPLE_MAGIC = struct.pack("<Q", 0xFCFB6D1BA7725C30)


def parse_cache(files: list[Path], max_bytes=512 * 1024 * 1024) -> list[dict]:
    """Extract cached resource URLs from blockfile or simple-cache files."""
    out, seen, total = [], set(), 0
    for f in files:
        f = Path(f)
        try:
            size = f.stat().st_size
        except OSError:
            continue
        total += size
        if total > max_bytes:
            break
        data = f.read_bytes()
        mtime = unix_to_iso(f.stat().st_mtime)
        if data[:8] == SIMPLE_MAGIC and len(data) >= 20:
            klen = struct.unpack("<I", data[12:16])[0]
            key = data[20:20 + klen].decode("utf-8", "replace")
            url = key.split(" ")[-1] if " " in key else key
            top = ""
            if key.startswith("1/0/_dk_") or key.startswith("_dk_"):
                parts = key.split(" ")
                top = parts[0].split("_dk_", 1)[-1] if parts else ""
            if url not in seen:
                seen.add(url)
                out.append({"file": f.name, "format": "simple", "url": url, "top_frame_site": top,
                            "file_mtime_utc": mtime})
            continue
        fmt = "blockfile" if f.name.startswith(("data_", "index", "f_")) else "other"
        for off, url, enc in carve_urls(data, utf16=False):
            if url.startswith("_dk_"):
                url = url.split(" ")[-1]
            if url in seen:
                continue
            seen.add(url)
            out.append({"file": f.name, "format": fmt, "url": url, "top_frame_site": "", "file_mtime_utc": mtime})
    return out


ORIGIN_RE = re.compile(rb"_(https?://[A-Za-z0-9.\-:\[\]]+)")


def parse_leveldb_origins(files: list[Path]) -> list[dict]:
    seen = {}
    for f in files:
        if not Path(f).name.endswith((".ldb", ".log")):
            continue
        for m in ORIGIN_RE.finditer(Path(f).read_bytes()):
            o = m.group(1).decode("ascii", "ignore")
            seen.setdefault(o, Path(f).name)
    return [{"origin": o, "file": fn} for o, fn in sorted(seen.items())]


def parse_indexeddb(files: list[Path]) -> list[dict]:
    origins = {}
    for f in files:
        for part in Path(f).parts:
            if part.endswith((".indexeddb.leveldb", ".indexeddb.blob")):
                o = part.rsplit(".indexeddb", 1)[0]
                origins.setdefault(o, part)
    return [{"origin": o.replace("_", "://", 1).rsplit("_", 1)[0], "folder": d} for o, d in sorted(origins.items())]


def parse_extensions(files: list[Path]) -> list[dict]:
    out = []
    for f in files:
        f = Path(f)
        if f.name == "manifest.json":
            m = _load_json(f)
            out.append({"id": f.parent.parent.name, "version_dir": f.parent.name, "name": m.get("name", ""),
                        "version": m.get("version", ""), "permissions": ", ".join(map(str, m.get("permissions", [])))})
    return out


def search_terms_from_url(url: str) -> str:
    try:
        u = urlparse(url)
    except ValueError:
        return ""
    q = parse_qs(u.query)
    for key in ("q", "p", "query", "search_query", "text", "wd"):
        if key in q and q[key]:
            return q[key][0]
    return ""
