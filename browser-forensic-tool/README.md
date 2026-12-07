# BFT: Browser Forensic Tool (Chrome vs Edge)

BFT is a Python tool for SEC-435 Digital Forensics Foundations. It automatically **locates, acquires and analyses potential digital evidence left by Google Chrome and Microsoft Edge** on Windows. It covers:

| Requirement in the brief | How BFT covers it |
|---|---|
| Visit history and counts | `History` → `urls.visit_count`, `typed_count`, every row of `visits` with its transition type (typed, link, form, reload…), downloads, search terms |
| RAM | Hashes the memory dump, uses Volatility 3 (when installed) to list `chrome.exe`/`msedge.exe` and optionally dump each process, then carves URLs (ASCII + UTF-16) and flags URLs that appear **only in RAM** (Incognito/InPrivate, cleared history) |
| File slack | Reads raw/E01 disk images with The Sleuth Kit (pytsk3), extracts the slack of every browser file and carves it, and recovers deleted files in browser folders |
| A user action | Derives user actions: typed URLs, form submissions, searches, downloads (and opening them), bookmarks added, autofill input, saved logins and clear-browsing-data indicators |
| Old and new versions | Version detection (`Last Version`, `Local State`, `Preferences`), schema-tolerant parsers, and old and new layouts (for example `Cookies` vs `Network\Cookies`, `Current Session` vs `Sessions\`, `Cache` vs `Cache\Cache_Data`, v10 vs v20 cookie encryption). Legacy EdgeHTML Edge (ESE `WebCacheV01.dat`, `spartan.edb`) is included as a stretch module |
| Forensic soundness | Read-only access, SHA-256/MD5 hashing at acquisition and re-verification at the end, parsing on scratch copies only, a hash-chained audit log, a chain-of-custody record and repeatable output. See [docs/FORENSIC_SOUNDNESS.md](docs/FORENSIC_SOUNDNESS.md) |
| Table of evidence locations | `report/evidence_locations_chrome_vs_edge.csv/.md` (reference table) and `report/observed_locations_matrix.csv` (what was actually found per browser and version) |

## Headline feature: what survived the user's attempts to hide activity

BFT correlates every site across **15 evidence sources**: live history, deleted SQLite rows, carved records, downloads, cache, cookies, favicons, sessions, typed-input stores, web storage, bookmarks, file slack, deleted files, RAM / process dumps / pagefile, and the DNS cache. Each site then gets a verdict, such as:

- *"DELETED from history; recovered in deleted rows, cache, RAM"*
- *"RAM/DNS only: consistent with Incognito/InPrivate"*

An **anti-forensics detector** reports:

- Gaps in the `visits.id` AUTOINCREMENT sequence, with the time window each falls in.
- Clear-browsing-data timestamps.
- Recovered deleted rows.
- Privacy, cleaner and VPN extensions.
- Residue left behind without history.
- Private-mode indicators.

A **survival timeline** puts the user's activity in time order and shows, for each event, which sources still prove it. See [docs/TOOL_STACK.md](docs/TOOL_STACK.md) for how this compares with Hindsight, Autopsy and BrowsingHistoryView.

Deleted history is recovered from SQLite **free-list pages, freeblocks, WAL frames and the rollback journal**, together with each record's original `visit_count` and `last_visit_time`.

## Install

```bash
python -m pip install -r requirements.txt      # Python 3.9+
# optional: volatility3 (RAM attribution), libewf-python (E01), libesedb-python (Legacy Edge)
```

## Use

```bash
# 1. Mounted image (read-only) or a logical collection: volume root, Users, a user home, "User Data" or a profile
python -m bft analyze --source E:\ --case-dir D:\cases\C001 --case-id C001 --examiner "A. Student"

# 2. Disk image (adds deleted-file and file-slack recovery) plus a RAM dump
python -m bft analyze --image disk.E01 --memory mem.raw --case-dir cases/C002 --case-id C002 --per-process

# Windows 11 ARM / no RAM driver: Task Manager process dumps + DNS cache (several dumps allowed)
python -m bft analyze --source "$env:LOCALAPPDATA\Microsoft\Edge\User Data" --browser edge `
   --memory C:\dumps\msedge_1.DMP C:\dumps\msedge_2.DMP --dns C:\dumps\dns.txt --case-dir C:\bft\case_edge

# Cross-validate with another tool's CSV (Hindsight, BrowsingHistoryView, Autopsy)
python -m bft compare --case-dir cases/C002 --other bhv_export.csv --name BrowsingHistoryView --browser edge

# Reference table only
python -m bft locations --format csv > locations.csv

# Re-verify a finished case (evidence hashes + audit-log chain)
python -m bft verify --case-dir cases/C002

# Score a run against the ground truth of a test scenario
python -m bft validate --case-dir cases/C002 --ground-truth scenario_gt.csv

# Simple GUI for the demo video
python -m bft gui
```

Output (`--case-dir`, which must be new and outside the source):

```
audit_log.jsonl                 hash-chained log of every action (UTC)
chain_of_custody.json           examiner, tool version, sources, every item with hashes and MAC times
evidence_manifest.sha256        sha256sum-compatible manifest of the evidence store
evidence/                       pristine verified copies (never opened by parsers)
work/                           scratch copies that parsers open
report/report.html              full report (integrity, location tables, history, actions, recovery, slack, RAM, timeline, custody)
report/evidence_locations_chrome_vs_edge.{csv,md}
report/observed_locations_matrix.csv
report/csv/*.csv                one CSV per artefact type
report/findings.json            everything, machine-readable
```

## Try it without real evidence

```bash
python tests/synthetic.py demo            # builds Chrome 90/131 + Edge 90/131 profiles and a RAM dump
python -m bft analyze --source demo/volume --memory demo/memory.raw --case-dir demo_case
python -m pytest -q tests                 # 17 automated tests, including a FAT disk image with seeded slack
```

## Architecture

```
            +-----------+   +--------------+   +--------------+
 source --> | soundness | -> | discovery    | -> | parsers      | --+
 (dir/img)  | guard,    |   | browsers,    |   | History, ... |   |
            | hash, copy|   | profiles,    |   +--------------+   |
            +-----------+   | versions     |   | recovery     |   +--> correlation --> report
 image  --> image.py (TSK): export, deleted, slack                |    (actions,        (HTML/CSV/JSON,
 memory --> memory.py: hash, Volatility 3, URL carving -----------+     timeline)        custody)
                         knowledge.py: Chrome vs Edge evidence-location knowledge base
```

| Module | Role |
|---|---|
| `bft/soundness.py` | Case, read-only guard, hashing, evidence store, scratch copies, audit log, custody, final verification |
| `bft/knowledge.py` | Knowledge base of evidence locations, the source of the comparison table |
| `bft/discovery.py` | Finds installations, profiles and versions |
| `bft/parsers/chromium.py` | Schema-tolerant parsers for each artefact |
| `bft/recovery.py` | URL carving, SQLite free-list/WAL/journal parsing, `urls` record signature carving |
| `bft/image.py` | pytsk3 image access, deleted files, file slack |
| `bft/memory.py` | RAM analysis |
| `bft/legacy_edge.py` | Legacy EdgeHTML ESE databases (stretch) |
| `bft/analyzer.py` | Orchestration, user actions, timeline |
| `bft/report.py`, `bft/validate.py`, `bft/gui.py` | Outputs, ground-truth validation, demo GUI |

## Limitations

These are worth covering in the report's Discussion:

- Cookie and password **values are not decrypted**. The tool reports the scheme (DPAPI, v10, v20 app-bound) instead, because decryption needs the user's live DPAPI context. That puts it outside offline, sound acquisition.
- SNSS session files and the HTTP cache are mined for URLs rather than fully decoded.
- Volatility 3 needs Windows symbol tables. Without it, RAM URLs are carved without attribution to a process.
- The Legacy Edge module is written against the documented ESE schema but **has not been tested on a real `WebCacheV01.dat`**. Test it in the Windows 10 1809 VM.
- A logical copy cannot show file slack; use an image (`--image`).
- Page rebalancing and VACUUM overwrite deleted records, so recovery is best-effort and is reported as such.
