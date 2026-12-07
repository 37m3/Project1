# Tool stack: what BFT is built on and why

The brief says *"there are available modules that this project can leverage"*. BFT reuses proven forensic libraries for the heavy lifting. Its own code goes into the part no existing tool does: **cross-source correlation and anti-forensics detection**.

| Layer | Module we leverage | Why this one | Used for |
|---|---|---|---|
| Language | **Python 3** | The standard language for DFIR scripting. Hindsight, Volatility and plaso are all Python, so results are easy to compare | Whole tool |
| Disk images | **pytsk3** (The Sleuth Kit bindings) | Court-tested, the same engine as Autopsy. Reads NTFS/FAT/ext without mounting, so access is read-only by design. Exposes deleted entries and cluster runs | File export, deleted files, **file slack** |
| E01 images | **libewf-python (pyewf)** | Reference implementation of the EnCase/FTK E01 format | `--image disk.E01` |
| Databases | **sqlite3** (Python standard library) | Chromium stores most artefacts in SQLite. The `mode=ro` URI enforces read-only access | History, Cookies, Login Data, Web Data… |
| Deleted SQLite data | **BFT's own parser**, built on the published SQLite file format | Existing undeleters do not know Chromium's `urls` schema. BFT recovers rows **with visit_count and last_visit_time** | Free-list, freeblock, WAL and journal recovery |
| RAM (full image) | **Volatility 3** | The de-facto memory framework. `windows.pslist` and `windows.memmap` attribute memory to `chrome.exe`/`msedge.exe` | Process list, per-process dumps |
| RAM (process dumps) | **BFT's minidump reader**, built on Microsoft's MINIDUMP spec | Task Manager/procdump `.DMP` files are the only RAM source on Windows 11 ARM VMs, where WinPmem cannot load. Volatility does not handle them | Image name, PID, `--type=renderer`, URL carving |
| Legacy Edge | **libesedb-python (pyesedb)** | Reference ESE/JET parser by Joachim Metz | `WebCacheV01.dat`, `spartan.edb` |
| Hashing / logging | **hashlib**, **json** (standard library) | No dependencies to validate | SHA-256/MD5, hash-chained audit log |
| Report | **HTML + CSV** (standard library) | Opens anywhere and pastes into the Word report | Report, comparison table |
| Validation baselines (not dependencies) | **Hindsight**, **Autopsy** Recent Activity, **NirSoft BrowsingHistoryView** | Independent tools to cross-check against (NIST CFTT practice) | `bft compare` |
| Acquisition (outside the tool) | **FTK Imager** (E01), **WinPmem/DumpIt** (RAM), **Task Manager → Create dump file** (process RAM), **`ipconfig /displaydns`** (DNS cache) | Free and accepted in practice | Producing the inputs |

## What BFT adds that the leveraged tools don't

| Capability | Hindsight | Autopsy | BrowsingHistoryView | **BFT** |
|---|---|---|---|---|
| Live history and visit counts, Chrome + Edge | yes | yes | yes | yes |
| Deleted History rows **with visit counts** | no | partial (carving) | no | **yes** |
| Visit-ID gap analysis (proves deletion and dates the window) | no | no | no | **yes** |
| File slack of browser files | no | manual | no | **yes** |
| RAM / process dumps / pagefile correlated with disk | no | no | no | **yes** |
| DNS cache correlated with browser data | no | no | no | **yes** |
| Per-site "what survived" verdict across 15 sources | no | no | no | **yes** |
| Version-aware location map (old vs new paths) | partial | no | no | **yes** |
| Built-in soundness proof (hash before/after, hash-chained log, repeatability test) | no | partial | no | **yes** |
| Measured accuracy against ground truth | no | no | no | **yes** (`bft validate`, `bft compare`) |
