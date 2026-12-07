"""RAM module.

1. Hash the memory dump in place (read-only) for the chain of custody.
2. If Volatility 3 is installed, list chrome.exe / msedge.exe processes
   (windows.pslist) and optionally dump each browser process (windows.memmap)
   so URLs can be attributed to Chrome or Edge.
3. Carve URLs (ASCII + UTF-16LE) from the dump or per-process dumps, count
   occurrences and cross-reference them with on-disk history: URLs found only
   in RAM are flagged (Incognito/InPrivate browsing, or cleared history).
"""

from __future__ import annotations

import csv
import io
import json
import re
import struct
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse

from .recovery import carve_file_streaming
from .parsers.chromium import search_terms_from_url
from .timeutil import unix_to_iso

BROWSER_PROCS = {"chrome.exe": "chrome", "msedge.exe": "edge", "microsoftedge.exe": "edge-legacy",
                 "microsoftedgecp.exe": "edge-legacy", "microsoftedgesh.exe": "edge-legacy"}
NOISE = ("http://www.w3.org/", "https://www.w3.org/", "http://schemas.", "http://ns.adobe.com", "http://crl.",
         "http://ocsp.", "http://www.microsoft.com/pki", "http://purl.org", "http://xml.org",
         "http://schemas.microsoft.com", "http://www.apache.org/licenses")


def find_volatility():
    for exe in ("vol", "vol3", "vol.py"):
        p = shutil.which(exe)
        if p:
            return [p]
    try:
        import volatility3  # noqa: F401
        return [sys.executable, "-m", "volatility3.cli"]
    except ImportError:
        return None


def run_vol(vol, dump: Path, plugin: str, extra=(), outdir: Path | None = None, timeout=3600):
    cmd = list(vol) + ["-q", "-r", "csv", "-f", str(dump)]
    if outdir:
        cmd += ["-o", str(outdir)]
    cmd += [plugin] + list(extra)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return cmd, res


def browser_processes(case, vol, dump: Path) -> list[dict]:
    cmd, res = run_vol(vol, dump, "windows.pslist")
    case.audit.log("volatility", cmd=" ".join(cmd), returncode=res.returncode)
    if res.returncode != 0:
        case.error("volatility_failed", plugin="windows.pslist", stderr=res.stderr[-500:])
        return []
    procs = []
    for row in csv.DictReader(io.StringIO(res.stdout)):
        name = (row.get("ImageFileName") or "").lower()
        if name in BROWSER_PROCS:
            procs.append({"pid": row.get("PID"), "ppid": row.get("PPID"), "name": row.get("ImageFileName"),
                          "browser": BROWSER_PROCS[name], "create_time": row.get("CreateTime"),
                          "exit_time": row.get("ExitTime"), "threads": row.get("Threads")})
    return procs


# ------------------------------------------------------------- minidump ---

MDMP_MODULE_LIST, MDMP_MEMORY64_LIST, MDMP_MISC_INFO, MDMP_SYSTEM_INFO = 4, 9, 15, 7
TYPE_RE = re.compile(r"--type=([a-z\-]+)")


def _mdmp_string(data: bytes, rva: int) -> str:
    if rva + 4 > len(data):
        return ""
    n = struct.unpack_from("<I", data, rva)[0]
    return data[rva + 4: rva + 4 + n].decode("utf-16-le", "ignore")


def parse_minidump(path: Path) -> dict | None:
    """Read the header of a Windows minidump (.DMP, e.g. Task Manager
    'Create dump file'): process image, PID, create time, process type."""
    with open(path, "rb") as fh:  # read-only
        head = fh.read(64 * 1024 * 1024)  # stream directory + module list live near the start
    if head[:4] != b"MDMP":
        return None
    nstreams, dir_rva = struct.unpack_from("<II", head, 8)
    info = {"format": "minidump", "image": "", "pid": "", "process_create_utc": "", "modules": 0,
            "memory_ranges": 0, "full_memory": False, "process_type": ""}
    for i in range(min(nstreams, 256)):
        off = dir_rva + 12 * i
        if off + 12 > len(head):
            break
        stype, size, rva = struct.unpack_from("<III", head, off)
        try:
            if stype == MDMP_MODULE_LIST and rva + 4 <= len(head):
                n = struct.unpack_from("<I", head, rva)[0]
                info["modules"] = n
                if n:
                    name_rva = struct.unpack_from("<I", head, rva + 4 + 20)[0]
                    info["image"] = _mdmp_string(head, name_rva)
            elif stype == MDMP_MISC_INFO and rva + 16 <= len(head):
                _size, flags, pid, ctime = struct.unpack_from("<IIII", head, rva)
                if flags & 1:
                    info["pid"] = pid
                if flags & 2 and ctime:
                    info["process_create_utc"] = unix_to_iso(ctime)
            elif stype == MDMP_MEMORY64_LIST and rva + 8 <= len(head):
                info["memory_ranges"] = struct.unpack_from("<Q", head, rva)[0]
                info["full_memory"] = True
        except struct.error:
            continue
    # process type (renderer, gpu-process, utility...) from the command line in the PEB
    m = re.search(rb"-\x00-\x00t\x00y\x00p\x00e\x00=\x00((?:[a-z\-]\x00){3,30})", head)
    if m is None:
        with open(path, "rb") as fh:
            chunk = fh.read(256 * 1024 * 1024)
        m = re.search(rb"-\x00-\x00t\x00y\x00p\x00e\x00=\x00((?:[a-z\-]\x00){3,30})", chunk)
    if m:
        info["process_type"] = m.group(1).decode("utf-16-le")
    elif info["image"]:
        info["process_type"] = "browser (main)"
    return info


def classify_dump(path: Path) -> str:
    name = path.name.lower()
    if name in ("pagefile.sys", "swapfile.sys") or name.startswith("pagefile"):
        return "pagefile"
    if name.startswith("hiberfil"):
        return "hiberfil"
    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic == b"MDMP":
        return "minidump"
    if magic in (b"PAGE", b"PAGEDU64"[:4]):
        return "crashdump"
    return "raw"


def _browser_from_image(image: str) -> str | None:
    base = image.replace("/", "\\").split("\\")[-1].lower()
    return BROWSER_PROCS.get(base)


def analyse_memory(case, dumps, disk_urls: dict, per_process=False, max_urls=200000):
    """dumps: one or more paths (raw RAM image, Task Manager / procdump .DMP,
    pagefile.sys, hiberfil.sys). disk_urls: {url: set(labels)} from disk."""
    if isinstance(dumps, (str, Path)):
        dumps = [dumps]
    dumps = [Path(d) for d in dumps]
    result = {"dumps": [], "volatility": None, "processes": [], "urls": [], "searches": [], "domains": []}
    sources = []  # (label, browser, path)
    vol = find_volatility()
    for dump in dumps:
        case.guard_source(dump)
        kind = classify_dump(dump)
        hashes = case.register_source_hash(dump, f"memory ({kind})")
        entry = {"path": str(dump), "kind": kind, "sha256": hashes["sha256"], "size": hashes["size"]}
        browser = None
        label = f"{dump.name} [{kind}]"
        if kind == "minidump":
            md = parse_minidump(dump) or {}
            entry.update(md)
            browser = _browser_from_image(md.get("image", ""))
            label = f"{dump.name} [{md.get('image', '').split(chr(92))[-1] or 'minidump'} pid {md.get('pid')} " \
                    f"{md.get('process_type')}]"
            result["processes"].append({"source": dump.name, "pid": md.get("pid"),
                                        "name": md.get("image", "").split("\\")[-1], "browser": browser or "",
                                        "process_type": md.get("process_type"),
                                        "create_time": md.get("process_create_utc"),
                                        "full_memory": md.get("full_memory")})
            case.audit.log("minidump", path=str(dump), **{k: md.get(k) for k in ("image", "pid", "process_type")})
            sources.append((label, browser, dump))
        elif kind == "raw" and vol:
            result["volatility"] = " ".join(vol)
            procs = browser_processes(case, vol, dump)
            for p in procs:
                p["source"] = dump.name
            result["processes"] += procs
            added = False
            if per_process and procs:
                outdir = case.work_dir / "memory_procs"
                outdir.mkdir(parents=True, exist_ok=True)
                for p in procs:
                    cmd, res = run_vol(vol, dump, "windows.memmap", ["--pid", str(p["pid"]), "--dump"], outdir)
                    case.audit.log("volatility", cmd=" ".join(cmd), returncode=res.returncode)
                    for f in outdir.glob(f"pid.{p['pid']}.*"):
                        sources.append((f"{p['name']} pid {p['pid']}", p["browser"], f))
                        added = True
            if not added:
                sources.append((label, None, dump))
        else:
            if kind == "raw":
                case.audit.log("volatility_unavailable", note="Volatility 3 not found; carving without "
                                                              "process attribution.")
            sources.append((label, None, dump))
        result["dumps"].append(entry)
    counts = Counter()
    first_off = {}
    attributed = defaultdict(set)
    seen_in = defaultdict(set)
    for label, browser, path in sources:
        for off, url, _enc in carve_file_streaming(path):
            if url.startswith(NOISE):
                continue
            counts[url] += 1
            first_off.setdefault(url, f"{Path(path).name}@{hex(off)}")
            seen_in[url].add(label)
            if browser:
                attributed[url].add(browser)
            if len(counts) > max_urls:
                break
        case.audit.log("memory_carved", source=label, distinct_urls=len(counts))
    domains = Counter()
    for url, n in counts.most_common():
        host = urlparse(url).hostname or ""
        domains[host] += n
        on_disk = sorted(disk_urls.get(url, ()))
        result["urls"].append({"url": url, "occurrences": n, "first_offset": first_off[url],
                               "process_browser": ",".join(sorted(attributed.get(url, ()))),
                               "found_in": "; ".join(sorted(seen_in[url])),
                               "also_on_disk": "; ".join(on_disk),
                               "memory_only": not on_disk})
        term = search_terms_from_url(url)
        if term:
            result["searches"].append({"term": term, "url": url, "occurrences": n, "memory_only": not on_disk})
    result["domains"] = [{"domain": d, "occurrences": n} for d, n in domains.most_common(200)]
    # backwards-compatible single-dump fields
    if result["dumps"]:
        result["sha256"] = ", ".join(d["sha256"] for d in result["dumps"])
        result["dump"] = ", ".join(d["path"] for d in result["dumps"])
    out = case.report_dir / "memory_findings.json"
    out.write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    return result
