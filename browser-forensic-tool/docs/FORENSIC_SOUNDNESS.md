# Forensic soundness: definition and how BFT meets it

## Definition used in this project

We define a process as **forensically sound** when it meets McKemmish's (2008) four criteria:

1. **Meaning.** The evidence's meaning is not changed.
2. **Errors.** Errors are detected, recorded and explained.
3. **Transparency.** The process can be independently examined and repeated.
4. **Experience.** It is done by people who know the tools and the artefacts.

The criteria are applied through these standards:

- **ACPO Good Practice Guide** principles 1-4: no change to the original, a competent person, an audit trail, and responsibility.
- **ISO/IEC 27037:2012**: identification, collection, acquisition and preservation, with relevance, reliability and sufficiency.
- **ISO/IEC 27042:2015**: analysis and interpretation that is repeatable and reproducible.
- **NIST SP 800-86**: collection, examination, analysis and reporting.
- **NIST CFTT methodology** for tool testing (ground truth, measured results).

## Requirements and how the tool implements them

| # | Requirement | Standard | Implementation in BFT | Evidence that it holds |
|---|---|---|---|---|
| R1 | Never alter the original evidence | ACPO 1, ISO 27037 | Sources opened `rb` only. Images are read through TSK without mounting. The case directory is refused if it sits inside the source. A warning is logged if the source is writable. | Test `test_refuses_case_inside_source`; source tree hash before = after |
| R2 | Integrity of acquired data | ISO 27037 | SHA-256 + MD5 of every source file. The copy is placed in `evidence/` and re-hashed (`copy_verified`). Disk images and RAM dumps are hashed in place. | `chain_of_custody.json`, `evidence_manifest.sha256` |
| R3 | Analysis must not change the acquired copy | ISO 27042 | Parsers open a separate **scratch copy** in `work/` in SQLite read-only mode (`mode=ro`). Opening a DB can create `-shm` or checkpoint a WAL, so the pristine copy is never opened. | `bft verify` re-hashes `evidence/` |
| R4 | Prove no change | ACPO 1, NIST 800-86 | After analysis every source is re-hashed and compared. The report shows PASS/FAIL. Any mismatch raises `INTEGRITY_ALERT`. | Report section 1; test `test_integrity_and_audit_chain` |
| R5 | Audit trail | ACPO 3 | `audit_log.jsonl`: each action with UTC time, tool version, examiner and host. Every entry contains the SHA-256 of the previous one, so a deletion or edit breaks the chain. | `bft verify` checks the chain; the tamper test fails as expected |
| R6 | Repeatability / reproducibility | ISO 27042, Daubert | Deterministic, sorted output. Running twice gives byte-identical CSVs. | Test `test_repeatability` |
| R7 | Error handling | McKemmish 2 | Locked files, unreadable records and parser failures are logged and reported (`parse_errors`), never silently skipped | Report "Parse errors" table |
| R8 | Tool validation | NIST CFTT | Scripted scenario with known ground truth. `bft validate` reports detection rate and visit-count accuracy. Results are cross-checked against Hindsight and Autopsy. | `report/validation.csv` |
| R9 | Chain of custody | ISO 27037 | Custody record: case ID, examiner, sources, item IDs, hashes, MAC times, acquisition times, final verification | `chain_of_custody.json` |
| R10 | Privacy/proportionality | ISO 27037 | Passwords and cookie values are not decrypted; only metadata is reported | Logins table shows `password_stored` scheme only |

## Recommended acquisition procedure (for the lab and the demo)

1. Document the scene, then capture **RAM first** (order of volatility, RFC 3227) with WinPmem, DumpIt or Magnet RAM Capture to external media. Record its hash.
2. Shut down, then image the disk with FTK Imager to **E01** (or use a hardware write blocker on the removed disk). Record the image hash.
3. Run `bft analyze --image disk.E01 --memory mem.raw --case-dir <new dir>` on the analysis workstation.
4. Run `bft verify --case-dir <dir>` and keep the case directory as the deliverable.
