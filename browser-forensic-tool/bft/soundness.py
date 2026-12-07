"""Forensic-soundness layer.

Every other module goes through this one to touch evidence. It enforces the
tool's soundness rules (see docs/FORENSIC_SOUNDNESS.md):

  R1  Source evidence is only ever opened read-only ("rb"); nothing is written
      to the source and the case directory may not live inside it.
  R2  Every source file is hashed (SHA-256 + MD5) at acquisition, copied to a
      pristine evidence store, and the copy is hashed and compared.
  R3  Analysis runs on a separate scratch copy, never on the pristine copy
      (SQLite may write -shm/-wal files or checkpoint when a DB is opened).
  R4  At the end, every source item is re-hashed and compared with its
      acquisition hash, proving the tool did not alter the evidence.
  R5  Every action is written to a hash-chained (tamper-evident) audit log
      with UTC timestamps, plus a chain-of-custody record.
  R6  Output is deterministic (sorted), so repeated runs give identical
      findings and can be compared by hash (repeatability).
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import platform
import shutil
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

from . import __version__, TOOL_NAME
from .timeutil import utc_now_iso, unix_to_iso

CHUNK = 1024 * 1024


def hash_file(path: Path | str) -> dict:
    sha256, md5 = hashlib.sha256(), hashlib.md5()
    size = 0
    with open(path, "rb") as fh:  # R1: read-only
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            sha256.update(block)
            md5.update(block)
            size += len(block)
    return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest(), "size": size}


def hash_bytes(data: bytes) -> dict:
    return {"sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest(), "size": len(data)}


class AuditLog:
    """Append-only JSON-lines log; each entry carries the hash of the previous
    entry, so deleting or editing a line breaks the chain (tamper evidence)."""

    def __init__(self, path: Path):
        self.path = path
        self.seq = 0
        self.prev = "0" * 64
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a", encoding="utf-8")

    def log(self, action: str, **details):
        self.seq += 1
        entry = {"seq": self.seq, "utc": utc_now_iso(), "action": action, "details": details, "prev_hash": self.prev}
        line = json.dumps(entry, sort_keys=True, default=str)
        self.prev = hashlib.sha256(line.encode()).hexdigest()
        self._fh.write(line + "\n")
        self._fh.flush()
        if os.environ.get("BFT_VERBOSE"):
            print(f"[{entry['utc']}] {action} {details}", file=sys.stderr)

    def close(self):
        self._fh.close()

    @staticmethod
    def verify_chain(path: Path) -> tuple[bool, int]:
        prev = "0" * 64
        n = 0
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if not line:
                    continue
                entry = json.loads(line)
                if entry.get("prev_hash") != prev:
                    return False, n
                prev = hashlib.sha256(line.encode()).hexdigest()
                n += 1
        return True, n


@dataclass
class EvidenceItem:
    item_id: str
    source: str             # original location (path, or image:path)
    pristine: str           # path of verified copy in case/evidence
    sha256: str
    md5: str
    size: int
    copy_verified: bool
    acquired_utc: str
    source_mtime: str = ""
    source_atime: str = ""
    source_ctime: str = ""
    origin: str = "filesystem"   # filesystem | image | image-deleted | slack | memory
    notes: str = ""
    final_sha256: str = ""
    unchanged: bool | None = None


@dataclass
class Case:
    case_dir: Path
    case_id: str
    examiner: str
    description: str = ""
    items: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    started_utc: str = field(default_factory=utc_now_iso)

    def __post_init__(self):
        self.case_dir = Path(self.case_dir).resolve()
        self.evidence_dir = self.case_dir / "evidence"
        self.work_dir = self.case_dir / "work"
        self.report_dir = self.case_dir / "report"
        for d in (self.evidence_dir, self.work_dir, self.report_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(self.case_dir / "audit_log.jsonl")
        self.audit.log("case_opened", case_id=self.case_id, examiner=self.examiner,
                       tool=TOOL_NAME, version=__version__, python=sys.version.split()[0],
                       host=platform.platform(), os_user=_safe_user())
        self._counter = 0
        self.source_roots: list[Path] = []
        self.source_hashes: dict = {}

    # ----- R1 -----
    def guard_source(self, source: Path):
        src = Path(source).resolve()
        if self.case_dir == src or src in self.case_dir.parents:
            raise SystemExit(f"Refusing to run: case directory {self.case_dir} is inside the evidence source {src}. "
                             "Writing there would alter the evidence.")
        self.source_roots.append(src)
        writable = os.access(src, os.W_OK)
        self.audit.log("source_registered", source=str(src), source_writable=writable)
        if writable:
            self.audit.log("warning", message="Source is writable by this account. Mount the image read-only or use a "
                                              "hardware/software write blocker. BFT never writes to it, but read-only "
                                              "mounting is the recommended control.")

    def _next_id(self, prefix="E") -> str:
        self._counter += 1
        return f"{prefix}{self._counter:05d}"

    # ----- R2 -----
    def acquire_file(self, src: Path, rel: str, origin="filesystem", notes="") -> EvidenceItem | None:
        src = Path(src)
        dst = self.evidence_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            st = src.stat()
            before = hash_file(src)
            shutil.copyfile(src, dst)
            after = hash_file(dst)
        except OSError as exc:
            self.error("acquire_failed", source=str(src), error=str(exc),
                       hint="File may be locked by a running browser; acquire from a disk image instead.")
            return None
        ok = before["sha256"] == after["sha256"]
        item = EvidenceItem(
            item_id=self._next_id(), source=str(src), pristine=str(dst), sha256=before["sha256"], md5=before["md5"],
            size=before["size"], copy_verified=ok, acquired_utc=utc_now_iso(), source_mtime=unix_to_iso(st.st_mtime),
            source_atime=unix_to_iso(st.st_atime), source_ctime=unix_to_iso(st.st_ctime), origin=origin, notes=notes)
        self.items.append(item)
        self.audit.log("acquired", item=item.item_id, source=str(src), sha256=item.sha256, copy_verified=ok)
        if not ok:
            self.error("copy_hash_mismatch", source=str(src))
        return item

    def acquire_bytes(self, data: bytes, rel: str, source: str, origin: str, notes="", times=None) -> EvidenceItem:
        dst = self.evidence_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        with open(dst, "wb") as fh:
            fh.write(data)
        before = hash_bytes(data)
        after = hash_file(dst)
        times = times or {}
        item = EvidenceItem(
            item_id=self._next_id(), source=source, pristine=str(dst), sha256=before["sha256"], md5=before["md5"],
            size=before["size"], copy_verified=before["sha256"] == after["sha256"], acquired_utc=utc_now_iso(),
            origin=origin, notes=notes, source_mtime=times.get("mtime", ""), source_atime=times.get("atime", ""),
            source_ctime=times.get("ctime", ""))
        self.items.append(item)
        self.audit.log("acquired", item=item.item_id, source=source, origin=origin, sha256=item.sha256)
        return item

    # ----- R3 -----
    def working_copy(self, item: EvidenceItem, companions=("-wal", "-journal", "-shm")) -> Path:
        """Scratch copy of a pristine item (and its SQLite companions) for parsing."""
        pristine = Path(item.pristine)
        rel = pristine.relative_to(self.evidence_dir)
        dst = self.work_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(pristine, dst)
        for suf in companions:
            comp = pristine.with_name(pristine.name + suf)
            if comp.exists():
                shutil.copyfile(comp, dst.with_name(dst.name + suf))
        self.audit.log("working_copy", item=item.item_id, path=str(dst))
        return dst

    def register_source_hash(self, path: Path, label: str):
        """Hash a large source (disk image / RAM dump) in place, read-only."""
        h = hash_file(path)
        self.source_hashes[str(path)] = {"label": label, **h, "hashed_utc": utc_now_iso()}
        self.audit.log("source_hashed", path=str(path), label=label, sha256=h["sha256"], md5=h["md5"], size=h["size"])
        return h

    # ----- R4 -----
    def verify_sources(self, rehash_large=True) -> dict:
        changed = 0
        checked = 0
        for item in self.items:
            if item.origin != "filesystem":
                # image-derived items: the image itself is re-verified below;
                # re-verify the pristine copy too.
                h = hash_file(item.pristine)["sha256"]
            else:
                try:
                    h = hash_file(item.source)["sha256"]
                except OSError as exc:
                    self.error("verify_failed", source=item.source, error=str(exc))
                    item.unchanged = None
                    continue
            item.final_sha256 = h
            item.unchanged = h == item.sha256
            checked += 1
            if not item.unchanged:
                changed += 1
                self.audit.log("INTEGRITY_ALERT", item=item.item_id, source=item.source, before=item.sha256, after=h)
        large = {}
        for path, info in self.source_hashes.items():
            if rehash_large:
                after = hash_file(path)["sha256"]
                info["final_sha256"] = after
                info["unchanged"] = after == info["sha256"]
                if not info["unchanged"]:
                    changed += 1
                    self.audit.log("INTEGRITY_ALERT", source=path, before=info["sha256"], after=after)
            large[path] = info
        result = {"items_checked": checked, "large_sources": len(large), "changed": changed,
                  "all_unchanged": changed == 0, "verified_utc": utc_now_iso()}
        self.audit.log("integrity_verification", **result)
        return result

    def error(self, kind: str, **details):
        self.errors.append({"kind": kind, **details})
        self.audit.log("error", kind=kind, **details)

    def custody_record(self, verification: dict) -> dict:
        return {
            "case_id": self.case_id,
            "examiner": self.examiner,
            "description": self.description,
            "tool": TOOL_NAME,
            "tool_version": __version__,
            "python": sys.version.split()[0],
            "analysis_host": platform.platform(),
            "started_utc": self.started_utc,
            "finished_utc": utc_now_iso(),
            "sources": [str(s) for s in self.source_roots],
            "large_sources": self.source_hashes,
            "evidence_items": [asdict(i) for i in self.items],
            "integrity_verification": verification,
            "errors": self.errors,
        }

    def write_manifest(self, verification: dict):
        record = self.custody_record(verification)
        path = self.case_dir / "chain_of_custody.json"
        path.write_text(json.dumps(record, indent=2, sort_keys=True, default=str), encoding="utf-8")
        lines = [f"{i.sha256}  {Path(i.pristine).relative_to(self.case_dir).as_posix()}" for i in self.items]
        (self.case_dir / "evidence_manifest.sha256").write_text("\n".join(sorted(lines)) + "\n", encoding="utf-8")
        self.audit.log("manifest_written", path=str(path), items=len(self.items))
        return record


def verify_case(case_dir: Path) -> dict:
    """Re-verify a finished case: manifest hashes and the audit-log hash chain."""
    case_dir = Path(case_dir)
    bad, ok = [], 0
    for line in (case_dir / "evidence_manifest.sha256").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        if hash_file(case_dir / rel)["sha256"] == digest:
            ok += 1
        else:
            bad.append(rel)
    chain_ok, entries = AuditLog.verify_chain(case_dir / "audit_log.jsonl")
    return {"manifest_ok": ok, "manifest_bad": bad, "audit_chain_intact": chain_ok, "audit_entries": entries}


def _safe_user():
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover
        return "unknown"
