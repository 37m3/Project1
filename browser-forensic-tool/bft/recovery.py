"""Deleted-data recovery from SQLite databases and raw bytes.

* URL carving (ASCII/UTF-8 and UTF-16LE) from any byte buffer
  (file slack, RAM, cache files, SNSS, journals).
* SQLite free-list walking: pages released by DELETE stay in the file until
  VACUUM. Leaf pages that still carry a b-tree header are parsed record by
  record, so deleted `urls` rows come back *with their visit_count*.
* WAL / rollback-journal page images: earlier versions of pages, parsed the
  same way to recover superseded or deleted rows.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

URL_RE_ASCII = re.compile(rb"(?:https?|ftp|file|chrome|edge)://[\x21-\x7e]{3,2048}")
URL_RE_UTF16 = re.compile(rb"(?:h\x00t\x00t\x00p\x00(?:s\x00)?|f\x00i\x00l\x00e\x00):\x00/\x00/\x00(?:[\x21-\x7e]\x00){3,1024}")
_TRAIL = ".,;:)'\"]>}"


def _clean(url: str) -> str:
    url = url.split('"')[0].split("'")[0].split("<")[0].split(">")[0].split("`")[0]
    while url and url[-1] in _TRAIL:
        url = url[:-1]
    return url


def carve_urls(data: bytes, base_offset: int = 0, utf16: bool = True):
    """Yield (offset, url, encoding)."""
    for m in URL_RE_ASCII.finditer(data):
        u = _clean(m.group().decode("ascii", "ignore"))
        if len(u) > 10:
            yield base_offset + m.start(), u, "ascii"
    if utf16:
        for m in URL_RE_UTF16.finditer(data):
            u = _clean(m.group().decode("utf-16-le", "ignore"))
            if len(u) > 10:
                yield base_offset + m.start(), u, "utf16le"


def carve_file_streaming(path: Path, chunk=16 * 1024 * 1024, overlap=4096, utf16=True, progress=None):
    """Carve URLs from a large file (RAM dump) in overlapping chunks."""
    size = Path(path).stat().st_size
    pos = 0
    seen_at = set()
    with open(path, "rb") as fh:  # read-only
        while pos < size:
            fh.seek(pos)
            data = fh.read(chunk + overlap)
            if not data:
                break
            for off, url, enc in carve_urls(data, pos, utf16):
                if off in seen_at:
                    continue
                seen_at.add(off)
                yield off, url, enc
            if len(seen_at) > 2_000_000:
                seen_at = {o for o in seen_at if o >= pos}
            pos += chunk
            if progress:
                progress(min(pos, size), size)


# ----------------------------------------------------------------- SQLite ---

def _varint(buf: bytes, i: int) -> tuple[int, int]:
    v = 0
    for k in range(9):
        if i + k >= len(buf):
            raise IndexError
        b = buf[i + k]
        if k == 8:
            return (v << 8) | b, i + 9
        v = (v << 7) | (b & 0x7F)
        if b < 0x80:
            return v, i + k + 1
    raise IndexError


def _decode_record(payload: bytes):
    hlen, i = _varint(payload, 0)
    if hlen < 2 or hlen > len(payload):
        return None
    types = []
    while i < hlen:
        t, i = _varint(payload, i)
        types.append(t)
    vals = []
    j = hlen
    for t in types:
        if t == 0:
            vals.append(None)
        elif 1 <= t <= 6:
            n = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}[t]
            if j + n > len(payload):
                return None
            vals.append(int.from_bytes(payload[j:j + n], "big", signed=True))
            j += n
        elif t == 7:
            if j + 8 > len(payload):
                return None
            vals.append(struct.unpack(">d", payload[j:j + 8])[0])
            j += 8
        elif t in (8, 9):
            vals.append(t - 8)
        elif t in (10, 11):
            return None
        else:
            n = (t - 12) // 2 if t % 2 == 0 else (t - 13) // 2
            if j + n > len(payload):
                vals.append(payload[j:].decode("utf-8", "replace") if t % 2 else payload[j:])
                j = len(payload)
                continue
            raw = payload[j:j + n]
            vals.append(raw.decode("utf-8", "replace") if t % 2 else raw)
            j += n
    return vals


def parse_leaf_page(page: bytes, page_size: int, hdr_off: int = 0):
    """Parse cells of a table b-tree leaf page (type 0x0D). Yields (rowid, values)."""
    if len(page) < hdr_off + 8 or page[hdr_off] != 0x0D:
        return
    ncells = struct.unpack(">H", page[hdr_off + 3:hdr_off + 5])[0]
    if ncells == 0 or ncells > page_size // 4:
        return
    usable = page_size
    max_local = usable - 35
    for c in range(ncells):
        p = hdr_off + 8 + 2 * c
        if p + 2 > len(page):
            break
        cell = struct.unpack(">H", page[p:p + 2])[0]
        if cell < hdr_off + 8 or cell >= len(page):
            continue
        try:
            plen, k = _varint(page, cell)
            rowid, k = _varint(page, k)
        except IndexError:
            continue
        local = plen if plen <= max_local else min(max_local, len(page) - k)
        payload = page[k:k + local]
        try:
            vals = _decode_record(payload)
        except (IndexError, ValueError):
            vals = None
        if vals:
            yield rowid, vals


def sqlite_header(data: bytes):
    if not data.startswith(b"SQLite format 3\x00") or len(data) < 100:
        return None
    ps = struct.unpack(">H", data[16:18])[0]
    ps = 65536 if ps == 1 else ps
    return {"page_size": ps, "page_count": struct.unpack(">I", data[28:32])[0],
            "freelist_trunk": struct.unpack(">I", data[32:36])[0],
            "freelist_count": struct.unpack(">I", data[36:40])[0]}


def freelist_pages(data: bytes) -> list[int]:
    h = sqlite_header(data)
    if not h:
        return []
    ps = h["page_size"]
    pages, trunk, guard = [], h["freelist_trunk"], 0
    while trunk and guard < 100000:
        guard += 1
        off = (trunk - 1) * ps
        if off + 8 > len(data):
            break
        nxt, n = struct.unpack(">II", data[off:off + 8])
        pages.append(trunk)
        for k in range(min(n, (ps - 8) // 4)):
            pages.append(struct.unpack(">I", data[off + 8 + 4 * k: off + 12 + 4 * k])[0])
        trunk = nxt
    return pages


def recover_sqlite(db_bytes: bytes, wal_bytes: bytes | None = None, journal_bytes: bytes | None = None):
    """Return dict with free-list records, WAL/journal records and carved URLs."""
    out = {"header": sqlite_header(db_bytes), "freelist_records": [], "wal_records": [], "journal_records": [],
           "freelist_urls": [], "wal_frames": 0}
    h = out["header"]
    if not h:
        return out
    ps = h["page_size"]
    for pno in freelist_pages(db_bytes):
        page = db_bytes[(pno - 1) * ps: pno * ps]
        for rowid, vals in parse_leaf_page(page, ps):
            out["freelist_records"].append({"page": pno, "rowid": rowid, "values": vals})
        for off, url, enc in carve_urls(page, (pno - 1) * ps, utf16=False):
            out["freelist_urls"].append({"page": pno, "offset": off, "url": url})
    if wal_bytes and len(wal_bytes) > 32 and struct.unpack(">I", wal_bytes[:4])[0] in (0x377F0682, 0x377F0683):
        wps = struct.unpack(">I", wal_bytes[8:12])[0] or ps
        pos, frame = 32, 0
        while pos + 24 + wps <= len(wal_bytes):
            pno = struct.unpack(">I", wal_bytes[pos:pos + 4])[0]
            page = wal_bytes[pos + 24: pos + 24 + wps]
            frame += 1
            hdr_off = 100 if pno == 1 else 0
            for rowid, vals in parse_leaf_page(page, wps, hdr_off):
                out["wal_records"].append({"frame": frame, "page": pno, "rowid": rowid, "values": vals})
            pos += 24 + wps
        out["wal_frames"] = frame
    if journal_bytes and len(journal_bytes) > 28:
        # Rollback journal: header padded to sector size, then records of
        # (4-byte page no, page data, 4-byte checksum).
        sector = struct.unpack(">I", journal_bytes[20:24])[0] or 512
        jps = struct.unpack(">I", journal_bytes[24:28])[0] or ps
        pos = sector if sector < len(journal_bytes) else 512
        while pos + 4 + jps <= len(journal_bytes):
            pno = struct.unpack(">I", journal_bytes[pos:pos + 4])[0]
            page = journal_bytes[pos + 4: pos + 4 + jps]
            hdr_off = 100 if pno == 1 else 0
            for rowid, vals in parse_leaf_page(page, jps, hdr_off):
                out["journal_records"].append({"page": pno, "rowid": rowid, "values": vals})
            pos += 4 + jps + 4
    return out


def looks_like_urls_row(vals) -> bool:
    """Heuristic match for a History `urls` row:
    (id NULL, url, title, visit_count, typed_count, last_visit_time, hidden, ...)."""
    return (len(vals) >= 6 and isinstance(vals[1], str) and "://" in vals[1][:20]
            and isinstance(vals[3], int) and isinstance(vals[4], int) and isinstance(vals[5], int))


def looks_like_visits_row(vals) -> bool:
    """visits: (id NULL, url INTEGER, visit_time, from_visit, transition, ...)."""
    return (len(vals) >= 5 and isinstance(vals[1], int) and isinstance(vals[2], int)
            and vals[2] > 10 ** 16 and isinstance(vals[4], int))


_URL_START = re.compile(rb"(?:https?|ftp|file)://")


def carve_url_records(data: bytes):
    """Signature-based carving of History `urls` records anywhere in a file
    (live-page freeblocks, free-list pages, unallocated space, journals, slack).

    A urls record body starts with the URL text, so for every URL we try to
    read the record header that must end immediately before it:
        [hlen][0x00 = NULL id][url type][title type][visit_count][typed_count]
        [last_visit_time][hidden] ...
    The header-length byte itself may be overwritten when the cell was freed,
    so it is not required to match. Yields dicts with the decoded columns.
    """
    for m in _URL_START.finditer(data):
        o = m.start()
        for h in range(7, 20):
            s = o - h
            if s < 0:
                break
            if data[s + 1] != 0x00:
                continue
            i, types = s + 2, []
            try:
                while i < o:
                    t, i = _varint(data, i)
                    types.append(t)
            except IndexError:
                continue
            if i != o or len(types) < 6:
                continue
            tu, tt = types[0], types[1]
            if tu < 13 or tu % 2 == 0 or not (tt == 0 or (tt >= 13 and tt % 2 == 1)):
                continue
            if not all(1 <= x <= 9 and x != 7 for x in types[2:6]):
                continue
            lu = (tu - 13) // 2
            lt = (tt - 13) // 2 if tt else 0
            url = data[o:o + lu]
            if len(url) != lu or not all(0x20 < b < 0x7F for b in url):
                continue
            j = o + lu
            title = data[j:j + lt].decode("utf-8", "replace")
            j += lt
            ints = []
            for t in types[2:6]:
                n = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 8: 0, 9: 0}[t]
                ints.append(t - 8 if t in (8, 9) else int.from_bytes(data[j:j + n], "big", signed=True))
                j += n
            vc, tc, lvt, hidden = ints
            if not (0 <= vc < 10_000_000 and 0 <= tc <= max(vc, 1_000_000) and 10 ** 16 < lvt < 2 * 10 ** 16
                    and hidden in (0, 1)):
                continue
            yield {"offset": s, "url": url.decode("ascii"), "title": title, "visit_count": vc, "typed_count": tc,
                   "last_visit_time": lvt, "hidden": hidden, "header_len_intact": data[s] == h}
            break
