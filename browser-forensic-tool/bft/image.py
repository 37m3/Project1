"""Disk-image module (The Sleuth Kit via pytsk3).

Reads a raw (dd) or EWF (E01, needs pyewf) image *without mounting it*,
which is inherently read-only. For every browser artefact it:
  * exports the logical file into the case evidence store (hashed),
  * recovers deleted files still listed in browser folders,
  * reads the file slack (bytes between the logical end of file and the end of
    its last allocated cluster) and stores it as a separate evidence item.
The exported tree mirrors the original paths, so the normal discovery and
parsers can run on it.
"""

from __future__ import annotations

from pathlib import Path

from .recovery import carve_urls
from .timeutil import unix_to_iso

try:
    import pytsk3
except ImportError:  # pragma: no cover
    pytsk3 = None

try:
    import pyewf
except ImportError:
    pyewf = None

BROWSER_DIRS = [
    ("AppData", "Local", "Google"),
    ("AppData", "Local", "Microsoft", "Edge"),
    ("AppData", "Local", "Microsoft", "Edge Beta"),
    ("AppData", "Local", "Microsoft", "Edge Dev"),
    ("AppData", "Local", "Microsoft", "Windows", "WebCache"),
    ("AppData", "Local", "Packages", "Microsoft.MicrosoftEdge_8wekyb3d8bbwe"),
]
GOOGLE_SUBDIRS = ("Chrome", "Chrome Beta", "Chrome SxS")
MAX_SLACK = 1024 * 1024


class _EwfImg(pytsk3.Img_Info if pytsk3 else object):  # pragma: no cover - needs E01
    def __init__(self, handle):
        self._h = handle
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def close(self):
        self._h.close()

    def read(self, offset, size):
        self._h.seek(offset)
        return self._h.read(size)

    def get_size(self):
        return self._h.get_media_size()


def open_image(path: Path):
    if pytsk3 is None:
        raise SystemExit("pytsk3 is required for disk images: pip install pytsk3")
    p = str(path)
    if p.lower().endswith((".e01", ".ex01")):
        if pyewf is None:
            raise SystemExit("pyewf (libewf-python) is required for E01 images: pip install libewf-python")
        h = pyewf.handle()
        h.open(pyewf.glob(p))
        return _EwfImg(h)
    return pytsk3.Img_Info(p)


def filesystems(img):
    out = []
    try:
        vol = pytsk3.Volume_Info(img)
        bs = vol.info.block_size
        for part in vol:
            if part.flags != pytsk3.TSK_VS_PART_FLAG_ALLOC or part.len < 2048:
                continue
            try:
                out.append((f"p{part.addr}", pytsk3.FS_Info(img, offset=part.start * bs), part.start * bs))
            except OSError:
                continue
    except OSError:
        pass
    if not out:
        out.append(("fs0", pytsk3.FS_Info(img, offset=0), 0))
    return out


def _name(f) -> str:
    return f.info.name.name.decode("utf-8", "replace")


def _is_dir(f) -> bool:
    return f.info.meta is not None and f.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR


def _deleted(f) -> bool:
    return bool(f.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)


def _child(d, name):
    for f in d:
        n = _name(f)
        if n.lower() == name.lower() and not _deleted(f):
            return f
    return None


def _walk(directory, rel: tuple, depth=0):
    if depth > 25:
        return
    for f in directory:
        n = _name(f)
        if n in (".", "..") or f.info.meta is None:
            continue
        if _is_dir(f):
            if _deleted(f):
                continue
            try:
                yield from _walk(f.as_directory(), rel + (n,), depth + 1)
            except OSError:
                continue
        else:
            yield f, rel + (n,)


def _times(meta) -> dict:
    return {"mtime": unix_to_iso(meta.mtime), "atime": unix_to_iso(meta.atime), "ctime": unix_to_iso(meta.ctime),
            "crtime": unix_to_iso(getattr(meta, "crtime", 0))}


def read_file(f, limit: int) -> bytes:
    size = f.info.meta.size
    data, off = bytearray(), 0
    while off < min(size, limit):
        n = min(4 * 1024 * 1024, size - off)
        try:
            chunk = f.read_random(off, n)
        except OSError:
            break
        if not chunk:
            break
        data += chunk
        off += len(chunk)
    return bytes(data)


def file_slack(img, fs, f, fs_offset=0) -> tuple[bytes, dict]:
    """Return (slack_bytes, info). Resident/compressed/sparse files have none."""
    size = f.info.meta.size
    bs = fs.info.block_size
    data_types = {pytsk3.TSK_FS_ATTR_TYPE_DEFAULT, pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA}
    for attr in f:
        if attr.info.type not in data_types:
            continue
        if attr.info.name not in (None, b"", b"$Data"):
            continue  # alternate data stream
        if not attr.info.flags & pytsk3.TSK_FS_ATTR_NONRES:
            return b"", {"reason": "resident (stored in MFT record; no cluster slack)"}
        runs = sorted([(r.offset, r.addr, r.len, r.flags) for r in attr], key=lambda x: x[0])
        blocks = []
        for _off, addr, ln, flags in runs:
            sparse = flags & (pytsk3.TSK_FS_ATTR_RUN_FLAG_SPARSE | pytsk3.TSK_FS_ATTR_RUN_FLAG_FILLER)
            blocks.extend([None if sparse else addr + k for k in range(ln)])
        first = size // bs
        within = size % bs
        if first >= len(blocks) or (within == 0 and first == len(blocks)):
            return b"", {"reason": "file ends exactly on a cluster boundary"}
        out = bytearray()
        for idx in range(first, len(blocks)):
            addr = blocks[idx]
            if addr is None:
                continue
            block = img.read(fs_offset + addr * bs, bs)
            out += block[within:] if idx == first else block
            if len(out) >= MAX_SLACK:
                break
        return bytes(out[:MAX_SLACK]), {"block_size": bs, "logical_size": size, "allocated_blocks": len(blocks),
                                        "last_block": blocks[-1], "slack_start_block": blocks[first]}
    return b"", {"reason": "no data attribute"}


def extract_browser_artefacts(case, image_path: Path, max_file_mb=512, max_total_mb=8192):
    """Export browser files from every filesystem in the image.
    Returns (view_roots, items_by_path, slack_findings, deleted_findings)."""
    img = open_image(image_path)
    view_roots, items_by_path, slack, deleted = [], {}, [], []
    total = 0
    for fs_label, fs, fs_off in filesystems(img):
        root_out = case.evidence_dir / "image" / fs_label
        try:
            users = _child(fs.open_dir("/"), "Users")
        except OSError:
            users = None
        if users is None or not _is_dir(users):
            continue
        case.audit.log("image_filesystem", fs=fs_label, offset=fs_off, block_size=fs.info.block_size)
        view_roots.append(root_out)
        for user in users.as_directory():
            uname = _name(user)
            if uname in (".", "..") or not _is_dir(user) or _deleted(user):
                continue
            for parts in BROWSER_DIRS:
                d = user.as_directory()
                node = None
                for part in parts:
                    node = _child(d, part)
                    if node is None or not _is_dir(node):
                        node = None
                        break
                    d = node.as_directory()
                if node is None:
                    continue
                if parts[-1] == "Google":
                    subdirs = [(s, _child(d, s)) for s in GOOGLE_SUBDIRS]
                    walks = [((s,), c.as_directory()) for s, c in subdirs if c is not None and _is_dir(c)]
                else:
                    walks = [((), d)]
                for extra, wdir in walks:
                    for f, rel in _walk(wdir, ("Users", uname) + parts + extra):
                        meta = f.info.meta
                        is_del = _deleted(f)
                        if parts[-1].startswith("Microsoft.MicrosoftEdge") and not rel[-1].lower().endswith(".edb"):
                            continue
                        if meta.size > max_file_mb * 1024 * 1024 or total > max_total_mb * 1024 * 1024:
                            case.audit.log("image_skip_large", path="/".join(rel), size=meta.size)
                            continue
                        data = read_file(f, meta.size)
                        total += len(data)
                        rel_path = "/".join(rel)
                        src = f"{image_path}::{fs_label}:/{rel_path}"
                        if is_del:
                            out_rel = f"image/{fs_label}/{rel_path}__DELETED_inode{meta.addr}"
                            item = case.acquire_bytes(data, out_rel, src, "image-deleted", "deleted file entry",
                                                      _times(meta))
                            items_by_path[str((case.evidence_dir / out_rel).resolve())] = item
                            urls = sorted({u for _o, u, _e in carve_urls(data)})
                            deleted.append({"path": rel_path, "inode": meta.addr, "size": meta.size,
                                            "recovered_bytes": len(data), "item": item.item_id, "urls": urls,
                                            **_times(meta)})
                            continue
                        item = case.acquire_bytes(data, f"image/{fs_label}/{rel_path}", src, "image", "",
                                                  _times(meta))
                        items_by_path[str((root_out / rel_path).resolve())] = item
                        try:
                            sbytes, info = file_slack(img, fs, f, fs_off)
                        except OSError as exc:
                            sbytes, info = b"", {"reason": f"error {exc}"}
                        if sbytes and sbytes.strip(b"\x00"):
                            sitem = case.acquire_bytes(sbytes, f"slack/{fs_label}/{rel_path}.slack",
                                                       src + " [file slack]", "slack", str(info))
                            hits = list(carve_urls(sbytes))
                            slack.append({"path": rel_path, "slack_bytes": len(sbytes),
                                          "non_zero_bytes": len(sbytes) - sbytes.count(0), "item": sitem.item_id,
                                          "urls": sorted({u for _o, u, _e in hits}),
                                          "preview": sbytes.strip(b"\x00")[:120].decode("latin-1")
                                          .encode("unicode_escape").decode(), **info})
    case.audit.log("image_extraction_done", files=len(items_by_path), deleted=len(deleted), slack=len(slack))
    return view_roots, items_by_path, slack, deleted
