import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from bft.cli import main
from bft.soundness import AuditLog, verify_case
from bft.knowledge import comparison_rows
from tests import synthetic


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            h.update(p.relative_to(root).as_posix().encode())
            h.update(p.read_bytes())
    return h.hexdigest()


@pytest.fixture(scope="module")
def evidence(tmp_path_factory):
    root = tmp_path_factory.mktemp("evidence")
    synthetic.build_tree(root / "volume")
    synthetic.build_memory_dump(root / "memory.raw")
    synthetic.write_ground_truth(root / "gt.csv")
    return root


@pytest.fixture(scope="module")
def case(evidence, tmp_path_factory):
    before = tree_hash(evidence / "volume")
    out = tmp_path_factory.mktemp("cases") / "c1"
    rc = main(["analyze", "--source", str(evidence / "volume"), "--memory", str(evidence / "memory.raw"),
               "--case-dir", str(out), "--case-id", "TEST", "--examiner", "pytest"])
    assert rc == 0
    assert tree_hash(evidence / "volume") == before, "source evidence was modified"
    return out, json.loads((out / "report" / "findings.json").read_text())


def test_discovers_all_four_installations(case):
    _, f = case
    labels = sorted((i["browser"], i["version"]) for i in f["installations"])
    assert labels == [("chrome", "131.0.6778.86"), ("chrome", "90.0.4430.212"),
                      ("edge", "131.0.2903.70"), ("edge", "90.0.818.66")]


def test_visit_counts_and_wal(case):
    _, f = case
    counts = {(u["browser"], u["version"], u["url"]): u["visit_count"] for u in f["urls"]}
    assert counts[("chrome", "90.0.4430.212", "https://mail.chrome90.example/inbox")] == 5
    assert counts[("edge", "131.0.2903.70", "https://mail.edge131.example/inbox")] == 6  # from WAL
    assert len(f["visits"]) == 4 * 12


def test_old_vs_new_layout_detected(case):
    _, f = case
    m = {(r["version"], r["artefact_id"]): r["found_path"] for r in f["artefact_matrix"] if r["found"]}
    assert m[("90.0.4430.212", "cookies")] == "Cookies"
    assert m[("131.0.6778.86", "cookies")] == "Network/Cookies"
    assert m[("90.0.4430.212", "sessions")] == "Current Session"
    assert m[("131.0.6778.86", "sessions")].startswith("Sessions/")
    assert ("131.0.2903.70", "edge_collections") in m
    assert not any(k[1] == "edge_collections" for k in m if k[0].startswith("131.0.6778"))


def test_cookie_encryption_scheme(case):
    _, f = case
    schemes = {c["version"]: c["value_stored"] for c in f["cookies"]}
    assert schemes["131.0.6778.86"].startswith("v20")
    assert schemes["90.0.4430.212"].startswith("v10")


def test_deleted_history_recovered_with_counts(case):
    _, f = case
    rec = [r for r in f["recovered_records"] if r["table"] == "urls" and r["status"] == "deleted"
           and r["version"] == "90.0.4430.212"]
    urls = {r["url"] for r in rec}
    assert len(urls) >= 80  # of 120 deleted
    assert all(r["visit_count"] == 7 for r in rec)
    older = [r for r in f["recovered_records"] if "older version" in r["status"]]
    assert any(r["url"] == "https://mail.edge131.example/inbox" and r["visit_count"] == 5 for r in older)


def test_user_actions(case):
    _, f = case
    kinds = {a["action"] for a in f["user_actions"]}
    assert "Typed URL in address bar" in kinds
    assert "Search term entered" in kinds
    assert any(k.startswith("Downloaded file") for k in kinds)
    assert "Cleared browsing data (indicator)" in kinds


def test_memory_only_urls(case):
    out, _ = case
    mem = json.loads((out / "report" / "memory_findings.json").read_text())
    by = {u["url"]: u for u in mem["urls"]}
    assert by["https://incognito-only.example/private?q=hidden+search"]["memory_only"]
    assert by["https://inprivate-edge.example/secret"]["memory_only"]  # UTF-16LE
    assert not by["https://mail.chrome131.example/inbox"]["memory_only"]


def test_integrity_and_audit_chain(case, tmp_path):
    out, _ = case
    custody = json.loads((out / "chain_of_custody.json").read_text())
    assert custody["integrity_verification"]["all_unchanged"]
    assert all(i["copy_verified"] for i in custody["evidence_items"])
    res = verify_case(out)
    assert res["audit_chain_intact"] and not res["manifest_bad"]
    # tamper with a copy of the audit log -> chain must break
    log = tmp_path / "audit.jsonl"
    lines = (out / "audit_log.jsonl").read_text().splitlines()
    lines[2] = lines[2].replace('"seq": 3', '"seq": 33')
    log.write_text("\n".join(lines) + "\n")
    assert AuditLog.verify_chain(log)[0] is False


def test_repeatability(evidence, case, tmp_path):
    out1, _ = case
    out2 = tmp_path / "c2"
    assert main(["analyze", "--source", str(evidence / "volume"), "--case-dir", str(out2)]) == 0
    for name in ("urls.csv", "visits.csv", "recovered_records.csv", "downloads.csv", "user_actions.csv"):
        a = (out1 / "report" / "csv" / name).read_bytes()
        b = (out2 / "report" / "csv" / name).read_bytes()
        assert a == b, name


def test_refuses_case_inside_source(evidence):
    with pytest.raises(SystemExit):
        main(["analyze", "--source", str(evidence / "volume"), "--case-dir", str(evidence / "volume" / "case")])
    shutil.rmtree(evidence / "volume" / "case", ignore_errors=True)


def test_validation(case, evidence):
    out, _ = case
    from bft.validate import validate
    res = validate(out, evidence / "gt.csv")["summary"]
    assert res["detection_rate"] == 1.0, res["missed"]
    assert res["visit_count_accuracy"] == 1.0


def test_locations_table_has_both_browsers():
    rows = comparison_rows()
    assert len(rows) >= 25
    assert any("Network\\Cookies" in r["Chrome location"] for r in rows)
    assert any("Collections" in r["Edge location"] and r["Chrome location"].startswith("n/a") for r in rows)


@pytest.mark.skipif(shutil.which("mkfs.fat") is None or shutil.which("mcopy") is None, reason="needs dosfstools+mtools")
def test_disk_image_slack_and_deleted(evidence, tmp_path):
    img = tmp_path / "disk.img"
    with open(img, "wb") as fh:
        fh.truncate(320 * 1024 * 1024)
    env = {**os.environ, "MTOOLS_SKIP_CHECK": "1"}
    subprocess.run(["mkfs.fat", "-F", "32", "-s", "8", str(img)], check=True, capture_output=True)
    subprocess.run(["mcopy", "-s", "-i", str(img), str(evidence / "volume" / "Users"), "::/"], check=True, env=env)
    sess = "::/Users/bob/AppData/Local/Google/Chrome/User Data/Default/Sessions/Session_1"
    old = tmp_path / "old"
    old.write_text("old https://old-cleared-session.example/hidden")
    subprocess.run(["mcopy", "-i", str(img), str(old), sess], check=True, env=env)
    subprocess.run(["mdel", "-i", str(img), sess], check=True, env=env)
    from tests.seed_slack import seed
    seed(str(img), "/Users/bob/AppData/Local/Google/Chrome/User Data/Default/Preferences",
         b" https://cleared-before-acquisition.example/evidence?id=42 ")
    img_hash = hashlib.sha256(img.read_bytes()).hexdigest()
    out = tmp_path / "case"
    assert main(["analyze", "--image", str(img), "--case-dir", str(out)]) == 0
    assert hashlib.sha256(img.read_bytes()).hexdigest() == img_hash
    f = json.loads((out / "report" / "findings.json").read_text())
    assert len(f["installations"]) == 4
    assert any("https://cleared-before-acquisition.example/evidence?id=42" in s["urls"] for s in f["slack"])
    assert any("https://old-cleared-session.example/hidden" in d["urls"] for d in f["deleted_files"])


@pytest.fixture(scope="module")
def case_full(evidence, tmp_path_factory):
    d = tmp_path_factory.mktemp("full")
    dmp = d / "msedge.exe_4242.DMP"
    synthetic.build_minidump(dmp)
    dmp2 = d / "msedge.exe_5000.DMP"
    synthetic.build_minidump(dmp2, pid=5000, ptype="gpu-process", urls=("https://second-dump.example/x",))
    dns = d / "dns.txt"
    synthetic.build_dns_cache(dns)
    out = d / "case"
    assert main(["analyze", "--source", str(evidence / "volume"), "--memory", str(evidence / "memory.raw"),
                 str(dmp), "--memory", str(dmp2), "--dns", str(dns), "--case-dir", str(out)]) == 0
    return out, json.loads((out / "report" / "findings.json").read_text())


def test_minidump_parsed_and_attributed(case_full):
    out, f = case_full
    mem = f["memory"]
    kinds = sorted(d["kind"] for d in mem["dumps"])
    assert kinds == ["minidump", "minidump", "raw"]
    procs = {p["pid"]: p for p in mem["processes"]}
    assert procs[4242]["name"] == "msedge.exe" and procs[4242]["process_type"] == "renderer"
    assert procs[5000]["process_type"] == "gpu-process"
    by = {u["url"]: u for u in mem["urls"]}
    assert by["https://inprivate-tab.example/hidden-page"]["process_browser"] == "edge"
    assert by["https://inprivate-tab.example/hidden-page"]["memory_only"]
    assert "pid 5000" in by["https://second-dump.example/x"]["found_in"]


def test_survival_verdicts(case_full):
    _, f = case_full
    s = {r["site"]: r for r in f["survival"]}
    assert s["inprivate-tab.example"]["rank"] == 0 and s["inprivate-tab.example"]["DNS cache"] == "Y"
    assert s["dns-only-site.example"]["rank"] == 0
    assert s["deleted-chrome90-050.example"]["rank"] == 1
    assert s["chrome90.example"]["rank"] in (3, 9)
    assert any(t["event"] == "seen in RAM/DNS only" for t in f["survival_timeline"])
    assert any("Deleted SQLite rows" in t["still_provable_from"] for t in f["survival_timeline"])


def test_antiforensics_indicators(case_full):
    _, f = case_full
    ind = {(a["indicator"], a["version"]) for a in f["antiforensics"]}
    assert ("Deleted visits (gaps in visits.id AUTOINCREMENT sequence)", "90.0.4430.212") in ind
    names = {a["indicator"] for a in f["antiforensics"]}
    assert "Clear-browsing-data timestamp" in names
    assert "Private-browsing indicators (RAM/DNS only)" in names
    assert "Privacy / cleaner / VPN extension present on disk" in names
    gap = [a for a in f["antiforensics"] if a["indicator"].startswith("Deleted visits")
           and a["version"] == "90.0.4430.212"][0]
    assert "840 visit IDs missing" in gap["detail"]


def test_compare_with_other_tool(case, tmp_path):
    out, f = case
    other = tmp_path / "bhv.csv"
    rows = [u for u in f["urls"] if u["browser"] == "chrome"][:6]
    with open(other, "w", newline="") as fh:
        fh.write("URL,Title,Visit Count\n")
        for u in rows:
            fh.write(f"{u['url']},{u['title']},{u['visit_count']}\n")
        fh.write("https://only-in-other.example/,x,1\n")
    from bft.compare import compare
    res = compare(out, other, "BrowsingHistoryView", "chrome")["summary"]
    assert res["in_both"] == 6 and res["visit_count_agreement"] == "6/6"
    assert res["only_BrowsingHistoryView"] == 1
