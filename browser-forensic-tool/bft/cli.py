"""Command-line interface.

  bft analyze  --source <mounted image | folder | User Data | profile> --case-dir out
  bft analyze  --image disk.E01|disk.dd [--memory mem.raw] --case-dir out
  bft locations [--format md|csv]
  bft verify   --case-dir out
  bft validate --case-dir out --ground-truth gt.csv
  bft gui
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, TOOL_NAME


def cmd_analyze(a):
    from .analyzer import Analyzer
    from .report import write_report
    from .soundness import Case

    if not a.source and not a.image and not a.memory and not a.dns:
        sys.exit("Give at least one of --source, --image or --memory.")
    case_dir = Path(a.case_dir)
    if case_dir.exists() and any(case_dir.iterdir()):
        sys.exit(f"Case directory {case_dir} is not empty. Use a new directory for every examination so the "
                 "audit log and manifest describe exactly one run.")
    if a.verbose:
        os.environ["BFT_VERBOSE"] = "1"
    case = Case(case_dir, a.case_id, a.examiner, a.description or "")
    an = Analyzer(case, cache_limit_mb=a.max_cache_mb)
    an.f["image_mode"] = bool(a.image)
    print(f"{TOOL_NAME} v{__version__}  case={a.case_id}")

    if a.image:
        from .image import extract_browser_artefacts
        img = Path(a.image)
        case.guard_source(img)
        if not a.no_source_hash:
            print("[*] Hashing disk image (read-only)...")
            case.register_source_hash(img, "disk image")
        print("[*] Extracting browser artefacts, deleted entries and file slack from image...")
        roots, items, slack, deleted = extract_browser_artefacts(case, img)
        an.items_by_path.update(items)
        an.f["slack"] = slack
        an.f["deleted_files"] = deleted
        for r in roots:
            an.analyse_tree(r, r, a.browser)
    if a.source:
        src = Path(a.source)
        if not src.exists():
            sys.exit(f"Source not found: {src}")
        case.guard_source(src)
        base = src if not (src / "Preferences").exists() else src.parent
        print(f"[*] Discovering and acquiring browser artefacts under {src} ...")
        an.analyse_tree(src, base, a.browser)
    if not an.f["installations"] and not an.f["legacy_edge"] and (a.source or a.image):
        print("[!] No Chrome/Edge installation found under the source.")
    an.derive_user_actions()
    an.build_timeline()
    mem = None
    if a.memory:
        from .memory import analyse_memory
        print(f"[*] Analysing {len(a.memory)} memory source(s) (hashing, minidump/Volatility 3, URL carving)...")
        mem = analyse_memory(case, [Path(m) for m in a.memory], an.disk_url_index(), per_process=a.per_process)
    dns = None
    if a.dns:
        from .survival import parse_dns
        dns = []
        for d in a.dns:
            item = case.acquire_file(Path(d), "volatile/" + Path(d).name, origin="filesystem",
                                     notes="DNS client cache export")
            if item:
                dns += parse_dns(Path(item.pristine))
        an.f["dns_cache"] = dns
        case.audit.log("dns_cache", entries=len(dns))
    from .survival import build_survival, detect_antiforensics, survival_timeline
    print("[*] Correlating sources: what survived, anti-forensics indicators...")
    an.f["survival"] = build_survival(an.f, mem, dns)
    an.f["antiforensics"] = detect_antiforensics(an.f, mem, dns, an.f["survival"])
    an.f["survival_timeline"] = survival_timeline(an.f, an.f["survival"])
    case.audit.log("survival_analysis", sites=len(an.f["survival"]), indicators=len(an.f["antiforensics"]))
    print("[*] Re-verifying evidence integrity...")
    ver = case.verify_sources(rehash_large=not a.no_source_hash)
    custody = case.write_manifest(ver)
    rep = write_report(case, an.f, custody, mem)
    case.audit.log("report_written", path=str(rep))
    case.audit.close()
    print()
    for inst in an.f["installations"]:
        print(f"    found: {inst['label']}  profiles={[p['name'] for p in inst['profiles']]}")
    print(f"    visits={len(an.f['visits'])} urls={len(an.f['urls'])} downloads={len(an.f['downloads'])} "
          f"user_actions={len(an.f['user_actions'])} recovered={len(an.f['recovered_records'])} "
          f"carved={len(an.f['carved_deleted_urls'])} slack_files={len(an.f['slack'])} "
          f"deleted_files={len(an.f['deleted_files'])} legacy_edge={len(an.f['legacy_edge'])}"
          + (f" ram_urls={len(mem['urls'])}" if mem else ""))
    af = an.f["antiforensics"]
    print(f"    anti-forensics indicators: {sum(1 for x in af if x['severity'] == 'HIGH')} high, "
          f"{sum(1 for x in af if x['severity'] == 'MEDIUM')} medium; sites deleted-but-recovered: "
          f"{sum(1 for x in an.f['survival'] if x['rank'] == 1)}, private-mode only: "
          f"{sum(1 for x in an.f['survival'] if x['rank'] == 0)}")
    print(f"    integrity: {'PASS - evidence unchanged' if ver['all_unchanged'] else 'FAIL - see audit log'}")
    print(f"    report: {rep}")
    return 0 if ver["all_unchanged"] else 2


def cmd_locations(a):
    from .knowledge import comparison_rows
    rows = comparison_rows()
    if a.format == "csv":
        import csv
        w = csv.DictWriter(sys.stdout, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    elif a.format == "json":
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            print(f"- [{r['Category']}] {r['Artefact']}\n    Chrome: {r['Chrome location']}\n"
                  f"    Edge:   {r['Edge location']}\n    Format: {r['Format']}\n    Notes:  {r['Version differences']}")


def cmd_verify(a):
    from .soundness import verify_case
    res = verify_case(Path(a.case_dir))
    print(json.dumps(res, indent=2))
    return 0 if not res["manifest_bad"] and res["audit_chain_intact"] else 2


def cmd_validate(a):
    from .validate import validate
    res = validate(Path(a.case_dir), Path(a.ground_truth))
    print(json.dumps(res["summary"], indent=2))
    return 0


def cmd_compare(a):
    from .compare import compare
    res = compare(Path(a.case_dir), Path(a.other), a.name, a.browser)
    print(json.dumps(res["summary"], indent=2))
    return 0


def cmd_gui(_a):
    from .gui import main
    main()


def build_parser():
    p = argparse.ArgumentParser(prog="bft", description=f"{TOOL_NAME} v{__version__}: locate and analyse Chrome "
                                                         "and Edge evidence in a forensically sound way.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    an = sub.add_parser("analyze", help="acquire and analyse evidence")
    an.add_argument("--source", help="read-only mounted volume, Users folder, user home, User Data or profile dir")
    an.add_argument("--image", help="raw/dd or E01 disk image (enables deleted-file and file-slack recovery)")
    an.add_argument("--memory", nargs="+", action="extend", metavar="DUMP",
                    help="one or more memory sources: full RAM image (raw/.mem/.vmem), Task Manager or procdump "
                         ".DMP process dumps, pagefile.sys, hiberfil.sys (repeatable)")
    an.add_argument("--dns", nargs="+", action="extend", metavar="FILE",
                    help="DNS cache export: 'ipconfig /displaydns > dns.txt' or "
                         "'Get-DnsClientCache | Export-Csv dns.csv'")
    an.add_argument("--case-dir", required=True, help="new, empty output directory (outside the source)")
    an.add_argument("--case-id", default="CASE-001")
    an.add_argument("--examiner", default=os.environ.get("USERNAME") or os.environ.get("USER") or "examiner")
    an.add_argument("--description", default="")
    an.add_argument("--browser", choices=["chrome", "edge"], help="force browser label for a bare profile")
    an.add_argument("--per-process", action="store_true", help="dump each browser process with Volatility 3 "
                                                                "to attribute RAM URLs to Chrome or Edge")
    an.add_argument("--max-cache-mb", type=int, default=512)
    an.add_argument("--no-source-hash", action="store_true", help="skip hashing very large images (not recommended)")
    an.add_argument("-v", "--verbose", action="store_true")
    an.set_defaults(func=cmd_analyze)
    lo = sub.add_parser("locations", help="print the Chrome vs Edge evidence-location table")
    lo.add_argument("--format", choices=["text", "csv", "json"], default="text")
    lo.set_defaults(func=cmd_locations)
    ve = sub.add_parser("verify", help="re-verify a finished case (hashes + audit chain)")
    ve.add_argument("--case-dir", required=True)
    ve.set_defaults(func=cmd_verify)
    va = sub.add_parser("validate", help="score a case against a ground-truth CSV")
    va.add_argument("--case-dir", required=True)
    va.add_argument("--ground-truth", required=True)
    va.set_defaults(func=cmd_validate)
    co = sub.add_parser("compare", help="cross-validate against another tool's CSV export "
                                        "(Hindsight, BrowsingHistoryView, Autopsy)")
    co.add_argument("--case-dir", required=True)
    co.add_argument("--other", required=True, help="CSV with a URL column and optionally a visit-count column")
    co.add_argument("--name", default="other-tool")
    co.add_argument("--browser", help="only compare this browser family (chrome/edge)")
    co.set_defaults(func=cmd_compare)
    gu = sub.add_parser("gui", help="simple graphical front end")
    gu.set_defaults(func=cmd_gui)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
