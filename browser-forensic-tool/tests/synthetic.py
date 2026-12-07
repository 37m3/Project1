"""Builds synthetic but schema-faithful Chrome/Edge evidence for automated tests
and for demonstrating the tool without real case data.

Layout produced under <root>/Users:
  alice : Chrome 90 (old layout: Default/Cookies, Current Session, Cache/ blockfile)
          Edge 90   (old layout)
  bob   : Chrome 131 (new layout: Network/Cookies, Sessions/, Cache/Cache_Data simple cache, v20 cookies)
          Edge 131  (new layout + Collections), History in WAL mode with uncheckpointed frames
Each History has known visits, a download, a search, and *deleted* URLs that
should be recovered from the SQLite free-list with their visit counts.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import struct
import tempfile
from pathlib import Path

WEBKIT_2025 = 13_380_000_000_000_000  # ~2025-01-01 in WebKit microseconds

HISTORY_SCHEMA = """
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL,incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL);
CREATE TABLE downloads(id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,referrer VARCHAR NOT NULL,site_url VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT NULL,by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,etag VARCHAR NOT NULL,last_modified VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL,original_mime_type VARCHAR(255) NOT NULL);
CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index));
CREATE TABLE keyword_search_terms (keyword_id INTEGER NOT NULL,url_id INTEGER NOT NULL,term LONGVARCHAR NOT NULL,normalized_term LONGVARCHAR NOT NULL);
"""


def ground_truth(tag: str):
    """Known visits for one installation: (url, title, visits, typed)."""
    return [
        (f"https://www.{tag}-news.example/article/1", f"{tag} news", 3, 0),
        (f"https://mail.{tag}.example/inbox", f"{tag} mail", 5, 2),
        (f"https://www.google.com/search?q={tag}+forensic+evidence", "search", 1, 0),
        (f"https://files.{tag}.example/report.pdf", "download page", 1, 0),
        (f"https://bank.{tag}.example/login", "bank login", 2, 1),
    ]


def deleted_truth(tag: str):
    return [(f"https://deleted-{tag}-{i:03d}.example/secret/page", f"deleted page {i} " + "x" * 200, 7, 1)
            for i in range(120)]


def make_history(path: Path, tag: str, wal: bool = False):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmpdir = Path(tempfile.mkdtemp())
    db = tmpdir / "History"
    con = sqlite3.connect(db)
    con.execute("PRAGMA page_size=4096")
    con.execute("PRAGMA secure_delete=OFF")
    con.execute("PRAGMA auto_vacuum=NONE")
    con.executescript(HISTORY_SCHEMA)
    t = WEBKIT_2025
    rows = deleted_truth(tag) + ground_truth(tag)
    for i, (url, title, vc, tc) in enumerate(rows):
        t += 60_000_000
        cur = con.execute("INSERT INTO urls(url,title,visit_count,typed_count,last_visit_time) VALUES(?,?,?,?,?)",
                          (url, title, vc, tc, t))
        uid = cur.lastrowid
        for k in range(vc):
            trans = (1 if k < tc else 0) | 0x30000000
            con.execute("INSERT INTO visits(url,visit_time,from_visit,transition,visit_duration) VALUES(?,?,?,?,?)",
                        (uid, t - (vc - k) * 1_000_000, 0, trans, 5_000_000))
        if "search?q=" in url:
            con.execute("INSERT INTO keyword_search_terms VALUES(2,?,?,?)", (uid, f"{tag} forensic evidence",
                                                                            f"{tag} forensic evidence"))
        if url.endswith("report.pdf"):
            con.execute("INSERT INTO downloads VALUES(1,'guid-1',?,?,?,1048576,1048576,1,0,0,x'',?,1,?,0,'',"
                        "'',?, '', 'GET','','','','','application/pdf','application/pdf')",
                        (rf"C:\Users\x\Downloads\{tag}-report.pdf", rf"C:\Users\x\Downloads\{tag}-report.pdf",
                         t, t + 2_000_000, t + 9_000_000, url))
            con.execute("INSERT INTO downloads_url_chains VALUES(1,0,?)", (url,))
    con.commit()
    # User clears part of their history -> rows/pages go to the free-list.
    con.execute("DELETE FROM visits WHERE url IN (SELECT id FROM urls WHERE url LIKE 'https://deleted-%')")
    con.execute("DELETE FROM urls WHERE url LIKE 'https://deleted-%'")
    con.commit()
    if wal:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA wal_autocheckpoint=0")
        t += 60_000_000
        # a later visit only in the WAL (not checkpointed)
        con.execute("UPDATE urls SET visit_count=visit_count+1, last_visit_time=? WHERE url LIKE 'https://mail.%'",
                    (t,))
        con.commit()
        shutil.copyfile(db, path)
        shutil.copyfile(str(db) + "-wal", str(path) + "-wal")
        con.close()
    else:
        con.close()
        shutil.copyfile(db, path)
    shutil.rmtree(tmpdir, ignore_errors=True)


def make_sqlite(path: Path, script: str, rows: list[tuple[str, tuple]]):
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(script)
    for sql, args in rows:
        con.execute(sql, args)
    con.commit()
    con.close()


def make_profile(user_data: Path, tag: str, version: str, new_layout: bool, edge: bool, wal=False):
    prof = user_data / "Default"
    prof.mkdir(parents=True, exist_ok=True)
    (user_data / "Last Version").write_text(version)
    (user_data / "Local State").write_text(json.dumps({
        "profile": {"info_cache": {"Default": {"name": f"{tag} person", "user_name": f"{tag}@example.com",
                                               "active_time": 1735689600.0}}, "last_used": "Default"},
        "os_crypt": {"encrypted_key": "RFBBUEk=", **({"app_bound_encrypted_key": "QVBQQg=="} if new_layout else {})},
        "user_experience_metrics": {"stability": {"stats_version": version + "-64"}}}))
    make_history(prof / "History", tag, wal=wal)
    cookie_path = prof / ("Network/Cookies" if new_layout else "Cookies")
    prefix = b"v20" if new_layout and not edge else b"v10"
    make_sqlite(cookie_path, "CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT, "
                             "path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, "
                             "last_access_utc INTEGER, encrypted_value BLOB);",
                [("INSERT INTO cookies VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (WEBKIT_2025 + 1, f".{tag}.example", "session", "", "/", WEBKIT_2025 + 10 ** 12, 1, 1,
                   WEBKIT_2025 + 5, prefix + b"\x00" * 30))])
    make_sqlite(prof / "Login Data", "CREATE TABLE logins(origin_url TEXT, action_url TEXT, username_value TEXT, "
                                     "password_value BLOB, signon_realm TEXT, date_created INTEGER, "
                                     "times_used INTEGER, date_last_used INTEGER);",
                [("INSERT INTO logins VALUES(?,?,?,?,?,?,?,?)",
                  (f"https://bank.{tag}.example/login", "", f"{tag}_user", b"v10" + b"\x01" * 20,
                   f"https://bank.{tag}.example/", WEBKIT_2025 + 3, 4, WEBKIT_2025 + 9))])
    make_sqlite(prof / "Web Data", "CREATE TABLE autofill(name TEXT, value TEXT, value_lower TEXT, "
                                   "date_created INTEGER, date_last_used INTEGER, count INTEGER);"
                                   "CREATE TABLE keywords(id INTEGER, short_name TEXT, keyword TEXT, url TEXT);",
                [("INSERT INTO autofill VALUES(?,?,?,?,?,?)",
                  ("email", f"{tag}@example.com", f"{tag}@example.com", 1735689600, 1735776000, 3))])
    make_sqlite(prof / "Top Sites", "CREATE TABLE top_sites(url TEXT, url_rank INTEGER, title TEXT);",
                [("INSERT INTO top_sites VALUES(?,?,?)", (f"https://mail.{tag}.example/inbox", 0, "mail"))])
    make_sqlite(prof / "Shortcuts", "CREATE TABLE omni_box_shortcuts(id TEXT, text TEXT, fill_into_edit TEXT, "
                                    "url TEXT, contents TEXT, last_access_time INTEGER, number_of_hits INTEGER);",
                [("INSERT INTO omni_box_shortcuts VALUES(?,?,?,?,?,?,?)",
                  ("1", "mai", f"mail.{tag}.example", f"https://mail.{tag}.example/inbox", "mail",
                   WEBKIT_2025 + 7, 2))])
    (prof / "Bookmarks").write_text(json.dumps({"roots": {"bookmark_bar": {"type": "folder", "name": "Bar",
        "children": [{"type": "url", "name": "Bank", "url": f"https://bank.{tag}.example/",
                      "date_added": str(WEBKIT_2025 + 100)}]}}}))
    (prof / "Preferences").write_text(json.dumps({
        "profile": {"name": f"{tag} person"},
        "account_info": [{"email": f"{tag}@example.com", "full_name": f"{tag.title()} Tester"}],
        "download": {"default_directory": rf"C:\Users\{tag}\Downloads"},
        "browser": {"last_clear_browsing_data_time": str(WEBKIT_2025 + 400 * 60_000_000)},
        "extensions": {"last_chrome_version": version}}))
    session_urls = [f"https://mail.{tag}.example/inbox", f"https://tab-open-{tag}.example/"]
    snss = b"SNSS" + struct.pack("<i", 3) + b"".join(struct.pack("<H", len(u)) + u.encode() for u in session_urls)
    if new_layout:
        (prof / "Sessions").mkdir(exist_ok=True)
        (prof / "Sessions" / "Session_13380000000000000").write_bytes(snss)
        (prof / "Sessions" / "Tabs_13380000000000000").write_bytes(snss)
        cache = prof / "Cache" / "Cache_Data"
        cache.mkdir(parents=True, exist_ok=True)
        for i, u in enumerate([f"https://cdn.{tag}.example/app.js", f"https://img.{tag}.example/logo.png"]):
            key = f"1/0/_dk_https://{tag}.example https://{tag}.example {u}".encode()
            hdr = struct.pack("<QIII", 0xFCFB6D1BA7725C30, 5, len(key), 0)
            (cache / f"{i:016x}_0").write_bytes(hdr + key + b"\x00" * 64)
        (cache / "index").write_bytes(b"\x00" * 64)
    else:
        (prof / "Current Session").write_bytes(snss)
        (prof / "Current Tabs").write_bytes(snss)
        cache = prof / "Cache"
        cache.mkdir(exist_ok=True)
        (cache / "data_1").write_bytes(b"\x00" * 32 + f"https://cdn.{tag}.example/app.js".encode() + b"\x00" * 64)
        (cache / "index").write_bytes(b"\x00" * 64)
    ls = prof / "Local Storage" / "leveldb"
    ls.mkdir(parents=True, exist_ok=True)
    (ls / "000003.log").write_bytes(b"\x00META:https://mail." + tag.encode() + b".example\x00_https://mail."
                                    + tag.encode() + b".example\x00\x01key")
    (prof / "IndexedDB" / f"https_mail.{tag}.example_0.indexeddb.leveldb").mkdir(parents=True, exist_ok=True)
    (prof / "IndexedDB" / f"https_mail.{tag}.example_0.indexeddb.leveldb" / "CURRENT").write_text("MANIFEST-000001")
    ext = prof / "Extensions" / "abcdefghijklmnopabcdefghijklmnop" / "1.0.0_0"
    ext.mkdir(parents=True, exist_ok=True)
    (ext / "manifest.json").write_text(json.dumps({"name": "Free VPN", "version": "1.0.0",
                                                   "permissions": ["proxy", "tabs"]}))
    (prof / "Visited Links").write_bytes(b"VLnk" + os.urandom(64))
    if edge:
        make_sqlite(prof / "Collections" / "collectionsSQLite",
                    "CREATE TABLE collections(id TEXT, title TEXT, date_created INTEGER);"
                    "CREATE TABLE items(id TEXT, title TEXT, source TEXT, date_created INTEGER);",
                    [("INSERT INTO collections VALUES(?,?,?)", ("c1", "Evidence research", 1735689600)),
                     ("INSERT INTO items VALUES(?,?,?,?)", ("i1", "Saved page", f"https://saved.{tag}.example/",
                                                            1735689601))])


def build_tree(root: Path) -> dict:
    """Create the full synthetic volume. Returns the installation plan."""
    plan = {
        ("alice", "chrome"): ("chrome90", "90.0.4430.212", False, False, False),
        ("alice", "edge"): ("edge90", "90.0.818.66", False, True, False),
        ("bob", "chrome"): ("chrome131", "131.0.6778.86", True, False, False),
        ("bob", "edge"): ("edge131", "131.0.2903.70", True, True, True),
    }
    for (user, browser), (tag, ver, new, edge, wal) in plan.items():
        sub = "Google/Chrome" if browser == "chrome" else "Microsoft/Edge"
        make_profile(root / "Users" / user / "AppData/Local" / sub / "User Data", tag, ver, new, edge, wal)
    return plan


def build_memory_dump(path: Path, size=8 * 1024 * 1024):
    data = bytearray(os.urandom(size))
    entries = [
        (b"https://mail.chrome131.example/inbox", 1000),
        (b"https://incognito-only.example/private?q=hidden+search", 4_000_000),
        ("https://inprivate-edge.example/secret".encode("utf-16-le"), 6_000_000),
        (b"https://www.bing.com/search?q=how+to+delete+browser+history", 7_000_000),
    ]
    for blob, off in entries:
        data[off - 1] = 0
        data[off:off + len(blob)] = blob
        data[off + len(blob)] = 0
        data[off + len(blob) + 1] = 0
    path.write_bytes(bytes(data))
    return [b.decode("utf-16-le") if b[1:2] == b"\x00" else b.decode() for b, _ in entries]


if __name__ == "__main__":
    import sys
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "synthetic_evidence")
    build_tree(out / "volume")
    build_memory_dump(out / "memory.raw")
    print(f"Synthetic evidence written to {out}")


def write_ground_truth(path: Path):
    """Ground truth for the synthetic scenario, in the format `bft validate` reads."""
    import csv
    rows = []
    for browser, tag in (("chrome", "chrome90"), ("edge", "edge90"), ("chrome", "chrome131"), ("edge", "edge131")):
        for url, _t, vc, _tc in ground_truth(tag):
            if tag == "edge131" and "mail." in url:
                vc += 1  # extra visit only present in the uncheckpointed WAL
            rows.append({"browser": browser, "url": url, "expected_visit_count": vc, "expected_in": "history",
                         "match": "exact", "note": "live history"})
        for url, _t, _vc, _tc in deleted_truth(tag)[40::20]:  # rows on pages later freed
            rows.append({"browser": browser, "url": url, "expected_visit_count": "", "expected_in": "recovered",
                         "match": "exact", "note": "deleted by user; recover from SQLite"})
    rows.append({"browser": "any", "url": "https://incognito-only.example/private?q=hidden+search",
                 "expected_visit_count": "", "expected_in": "memory", "match": "exact", "note": "Incognito, RAM only"})
    rows.append({"browser": "any", "url": "https://inprivate-edge.example/secret", "expected_visit_count": "",
                 "expected_in": "memory", "match": "exact", "note": "InPrivate, UTF-16 in RAM"})
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return rows


def build_minidump(path: Path, image=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                   pid=4242, ptype="renderer", urls=("https://inprivate-tab.example/hidden-page",)):
    """Minimal but structurally valid full-memory minidump, like Task Manager's
    'Create dump file' on an msedge.exe renderer (InPrivate tab) process."""
    name = image.encode("utf-16-le")
    body = bytearray()
    cmdline = f'"{image}" --type={ptype} --lang=en-US --renderer-client-id=7'.encode("utf-16-le")
    body += os.urandom(4096) + cmdline + b"\x00\x00" + os.urandom(2048)
    for u in urls:
        body += u.encode("utf-16-le") + b"\x00\x00" + os.urandom(1024) + u.encode() + b"\x00" + os.urandom(1024)
    hdr_size, n_streams = 32, 3
    dir_rva = hdr_size
    ml_rva = dir_rva + 12 * n_streams
    ml = struct.pack("<I", 1)
    name_rva = ml_rva + 4 + 108
    module = struct.pack("<QIIII", 0x7FF600000000, 0x400000, 0, 0, name_rva) + b"\x00" * (108 - 24)
    ml += module
    mstr = struct.pack("<I", len(name)) + name + b"\x00\x00"
    misc_rva = name_rva + len(mstr)
    misc = struct.pack("<IIIIII", 24, 3, pid, 1735689600, 0, 0)
    m64_rva = misc_rva + len(misc)
    base_rva = m64_rva + 16 + 16
    m64 = struct.pack("<QQ", 1, base_rva) + struct.pack("<QQ", 0x10000000, len(body))
    directory = struct.pack("<III", 4, len(ml), ml_rva) + struct.pack("<III", 15, len(misc), misc_rva) + \
        struct.pack("<III", 9, len(m64), m64_rva)
    header = b"MDMP" + struct.pack("<IIIIIQ", 0xA793, n_streams, dir_rva, 0, 1735689600, 2)
    path.write_bytes(header + directory + ml + mstr + misc + m64 + bytes(body))


def build_dns_cache(path: Path):
    path.write_text("""
Windows IP Configuration

    inprivate-tab.example
    ----------------------------------------
    Record Name . . . . . : inprivate-tab.example
    Record Type . . . . . : 1
    Time To Live  . . . . : 212
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 203.0.113.7

    dns-only-site.example
    ----------------------------------------
    Record Name . . . . . : dns-only-site.example
    Record Type . . . . . : 1
    Time To Live  . . . . : 50
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 203.0.113.8
""", encoding="utf-8")
