# BFT demo walkthrough (Windows 11, including ARM on UTM)

## 1. Setup (once)

1. Install Python 3.11+ from python.org and tick "Add to PATH". On **Windows ARM**, install the **x64** (AMD64) installer: `pytsk3` has no ARM64 wheel, and x64 Python runs under emulation.
2. Unzip the tool to `C:\bft\browser-forensic-tool`. Then run:

```powershell
cd C:\bft\browser-forensic-tool
python -m pip install -r requirements.txt     # if pytsk3 fails, everything but --image still works
```

## 2. Synthetic demo (known ground truth)

```powershell
python tests\synthetic.py C:\bft\demo
python -c "import sys; sys.path.insert(0,'.'); from tests import synthetic as s; from pathlib import Path as P; s.build_minidump(P(r'C:\bft\demo\msedge_inprivate.DMP')); s.build_dns_cache(P(r'C:\bft\demo\dns.txt')); s.write_ground_truth(P(r'C:\bft\demo\gt.csv'))"
python -m bft analyze --source C:\bft\demo\volume --memory C:\bft\demo\memory.raw C:\bft\demo\msedge_inprivate.DMP --dns C:\bft\demo\dns.txt --case-dir C:\bft\case_demo --case-id DEMO-001 --examiner "Group 1"
python -m bft validate --case-dir C:\bft\case_demo --ground-truth C:\bft\demo\gt.csv
python -m bft verify --case-dir C:\bft\case_demo
start C:\bft\case_demo\report\report.html
```

What you should see:

- 4 installations found and `integrity: PASS`.
- About 15 high-severity anti-forensics indicators.
- 5 private-mode-only sites.
- 38/38 detected and 20/20 visit counts correct.

## 3. Real scenario on your VM (the InPrivate story for the video)

1. In Edge, browse normally, then open an **InPrivate** window and visit a few sites. Leave the InPrivate window open.
2. Delete one normal site from History (Ctrl+H, then the "..." menu next to the entry, then Delete).
3. **Capture volatile data first:**
   - Open Task Manager → Details. Edge processes show as `msedge.exe`. Right-click each `msedge.exe` with high memory → **Create memory dump file**. Note where each one was saved; it is usually `%LOCALAPPDATA%\Temp\msedge.DMP`. Copy each one to `C:\dumps` and rename it, e.g. `msedge_1.DMP`.
   - In PowerShell, run `ipconfig /displaydns > C:\dumps\dns.txt`.
4. Close Edge, because it locks its database files. Then run:

```powershell
python -m bft analyze --source "$env:LOCALAPPDATA\Microsoft\Edge\User Data" --browser edge --memory (Get-ChildItem C:\dumps\*.DMP).FullName --dns C:\dumps\dns.txt --case-dir C:\bft\case_edge_1 --case-id EDGE-001 --examiner "Group 1"
start C:\bft\case_edge_1\report\report.html
```

5. In the report, section **0. What survived** should show:
   - Your InPrivate sites as *"RAM/DNS only"*.
   - The deleted site as *"DELETED from history; recovered…"*, if its row is still in a free page, or else as residue in cache, favicons or cookies.
   - A visits-ID gap with its time window.
6. Run the same for Chrome (`--source "$env:LOCALAPPDATA\Google\Chrome\User Data" --browser chrome`). Use a new case folder every time.

## 4. Cross-validation (for the methodology section)

Export the same profile with NirSoft BrowsingHistoryView to CSV, or save Hindsight's timeline as CSV. Then run:

```powershell
python -m bft compare --case-dir C:\bft\case_edge_1 --other C:\bft\bhv.csv --name BrowsingHistoryView --browser edge
```

This reports URLs found by both tools, visit-count agreement, and what each tool missed.

## 5. Report sections to show in the video

| Section | Show |
|---|---|
| 0 What survived | KPIs, anti-forensics table, survival matrix, survival timeline |
| 1 Integrity | PASS banner, hashes before and after |
| 2/3 Locations | Chrome vs Edge table, old vs new paths observed |
| 6 Deleted/recovered | Deleted URLs with their original visit counts |
| 8 RAM | Each .DMP with its PID and process type (renderer = a tab), and memory-only URLs |
| 12 Custody | Every item with hashes and `unchanged = true` |
