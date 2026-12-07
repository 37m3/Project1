"""Legacy Microsoft Edge (EdgeHTML, Edge 20-44, Windows 10 2015-2021).

Stretch-goal module. Legacy Edge shares the WebCache ESE database with
Internet Explorer: %LOCALAPPDATA%\\Microsoft\\Windows\\WebCache\\WebCacheV01.dat.
Its 'Containers' table names per-purpose tables (Container_<n>) such as
History, MSHist*, Content (cache), Cookies and iedownload, whose rows carry
Url, AccessCount, AccessedTime and ModifiedTime.

Requires libesedb-python (pyesedb). WebCacheV01.dat taken from a live system
is usually in a "dirty shutdown" state: recover a COPY first with
`esentutl /r V01 /d` (run inside the copied folder), never on the original.
"""

from __future__ import annotations

import struct
from pathlib import Path

from .timeutil import filetime_to_iso

try:
    import pyesedb
except ImportError:  # pragma: no cover
    pyesedb = None

INTERESTING = ("history", "mshist", "content", "cookies", "iedownload", "domstore")


def _value(rec, i):
    try:
        if rec.is_long_value(i):
            lv = rec.get_value_data_as_long_value(i)
            return lv.get_data() if lv else None
        ctype = rec.get_column_type(i)
        if ctype in (pyesedb.column_types.TEXT, pyesedb.column_types.LARGE_TEXT):
            return rec.get_value_data_as_string(i)
        if ctype in (pyesedb.column_types.INTEGER_32BIT_SIGNED, pyesedb.column_types.INTEGER_32BIT_UNSIGNED,
                     pyesedb.column_types.INTEGER_16BIT_SIGNED, pyesedb.column_types.INTEGER_16BIT_UNSIGNED,
                     pyesedb.column_types.INTEGER_8BIT_UNSIGNED):
            return rec.get_value_data_as_integer(i)
        data = rec.get_value_data(i)
        if data is not None and len(data) == 8 and ctype in (pyesedb.column_types.INTEGER_64BIT_SIGNED,
                                                             pyesedb.column_types.DATE_TIME,
                                                             pyesedb.column_types.CURRENCY):
            return struct.unpack("<q", data)[0]
        return data
    except (OSError, IOError, ValueError, AttributeError):
        return None


def parse_webcache(path: Path, max_rows=100000) -> dict:
    if pyesedb is None:
        return {"error": "pyesedb not installed (pip install libesedb-python)"}
    db = pyesedb.file()
    try:
        db.open(str(path))
    except OSError as exc:
        return {"error": f"cannot open ESE database ({exc}); recover a copy with esentutl /r first"}
    out = {"containers": [], "entries": []}
    containers = db.get_table_by_name("Containers")
    if containers is None:
        db.close()
        return {"error": "no Containers table (not a WebCache database?)"}
    cols = [containers.get_column(i).name for i in range(containers.number_of_columns)]
    for r in range(containers.number_of_records):
        rec = containers.get_record(r)
        row = {cols[i]: _value(rec, i) for i in range(len(cols))}
        name = (row.get("Name") or "").strip("\x00")
        directory = (row.get("Directory") or "").strip("\x00")
        cid = row.get("ContainerId")
        out["containers"].append({"id": cid, "name": name, "directory": directory})
        if not name.lower().startswith(INTERESTING):
            continue
        table = db.get_table_by_name(f"Container_{cid}")
        if table is None:
            continue
        tcols = [table.get_column(i).name for i in range(table.number_of_columns)]
        for k in range(min(table.number_of_records, max_rows)):
            trec = table.get_record(k)
            v = {tcols[i]: _value(trec, i) for i in range(len(tcols))}
            url = v.get("Url") or ""
            if isinstance(url, bytes):
                url = url.decode("utf-16-le", "ignore")
            out["entries"].append({
                "container": name, "url": url.strip("\x00"), "access_count": v.get("AccessCount"),
                "accessed_utc": filetime_to_iso(v.get("AccessedTime")),
                "modified_utc": filetime_to_iso(v.get("ModifiedTime")),
                "created_utc": filetime_to_iso(v.get("CreationTime")),
                "expires_utc": filetime_to_iso(v.get("ExpiryTime")),
                "file": (v.get("Filename") or "") if isinstance(v.get("Filename"), str) else "",
                "edge_or_ie": "edge-legacy" if "microsoftedge" in directory.lower() else "ie/edge-legacy (shared)",
            })
    db.close()
    return out


def parse_spartan(path: Path) -> dict:
    """Favorites from spartan.edb."""
    if pyesedb is None:
        return {"error": "pyesedb not installed"}
    db = pyesedb.file()
    try:
        db.open(str(path))
    except OSError as exc:
        return {"error": str(exc)}
    out = []
    t = db.get_table_by_name("Favorites")
    if t is not None:
        cols = [t.get_column(i).name for i in range(t.number_of_columns)]
        for r in range(t.number_of_records):
            rec = t.get_record(r)
            row = {cols[i]: _value(rec, i) for i in range(len(cols))}
            out.append({"title": row.get("Title"), "url": row.get("URL"), "is_folder": row.get("IsFolder"),
                        "date_updated_utc": filetime_to_iso(row.get("DateUpdated"))})
    db.close()
    return {"favorites": out}
