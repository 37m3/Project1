# Test methodology

## 1. Automated tests (synthetic, run anywhere)

`python -m pytest -q tests` builds four schema-faithful installations:

| User | Browser | Version | Layout features exercised |
|---|---|---|---|
| alice | Chrome | 90.0.4430.212 | `Cookies` in profile root, `Current Session/Tabs`, blockfile cache, v10 cookies |
| alice | Edge | 90.0.818.66 | Same old layout |
| bob | Chrome | 131.0.6778.86 | `Network\Cookies`, `Sessions\Session_*`, `Cache\Cache_Data` simple cache, **v20 app-bound** cookies |
| bob | Edge | 131.0.2903.70 | New layout plus **Collections**; History in **WAL mode** with an uncheckpointed visit |

Each History contains 5 known URLs with known visit counts, a download, a search, and **120 deleted URLs** (7 visits each). The tests also cover:

- A RAM dump with an Incognito URL (ASCII) and an InPrivate URL (UTF-16LE).
- A FAT32 disk image with a **deleted session file** and **residual data seeded in the file slack** of `Preferences`.

The tests assert:

- All four installations and their versions are discovered.
- Visit counts are exact, including the count that exists only in the WAL.
- Old and new paths are told apart.
- The cookie encryption scheme is identified.
- At least 80 of 120 deleted URLs are recovered with their visit count.
- User actions are derived.
- RAM-only URLs are flagged.
- Slack and deleted-file URLs are recovered.
- The source and image hashes are unchanged.
- The audit chain detects tampering.
- Two runs give identical output.

## 2. Lab test (real browsers, for the report and video)

1. **VMs:** Windows 10 1809 (Legacy Edge 44 is built in) and Windows 11. Take a clean snapshot of each.
2. **Browsers:** install one older and one current build of Chrome and Edge, for example Chrome/Edge ~v90 (pre-v96 cookie path, pre-v127 encryption) and the current stable versions. Old builds come from the vendors' enterprise/offline installers. Disable auto-update for the old builds.
3. **Scripted scenario:** run the same script per browser and record the ground truth in `scenario_gt.csv`:
   - Visit site A 3 times and type site B 2 times.
   - Search "forensic test <browser>".
   - Download a PDF and fill a form field.
   - Add a bookmark.
   - Open an Incognito/InPrivate window and visit site C.
   - Delete site A from history (or clear the last hour).
4. **Acquire:** capture RAM with WinPmem first, then image the disk with FTK Imager (E01). Record the hashes.
5. **Run:** `bft analyze --image disk.E01 --memory mem.raw --case-dir runN`, three times (repeatability).
6. **Score:** `bft validate --case-dir runN --ground-truth scenario_gt.csv`. Report the detection rate and visit-count accuracy per browser and version.
7. **Cross-validate:** run Hindsight and Autopsy (Recent Activity) on the same image, and compare visit counts and URLs in a table.
8. **Integrity:** `bft verify` on every run, and confirm the E01 hash still matches the acquisition hash.

## 3. Metrics to report

- Detection rate per evidence location (history, recovered, slack, RAM).
- Visit-count accuracy.
- Number of artefacts present per browser and version (from `observed_locations_matrix.csv`).
- Run time.
- Integrity PASS on every run.
- Byte-identical results across 3 runs.
