# Canonical Run Paths

## Purpose

This note explains the canonical public paths used for the Ubuntu official packages in this release.

## Current public paths

- Ubuntu benign official packages: `03_UBUNTU/BENIGN/official_runs`
- Ubuntu ransomware official packages: `05_UBUNTU/RANSOMWARE/official_runs`

The final package names and relative paths are listed in `manifests/PUBLICATION_100_OFFICIAL_RUN_INDEX.csv` and `DATASET_PACKAGE_INDEX.csv`.

## Immutable receipt paths

A limited number of original evidence receipts and audit records may retain a legacy internal directory value from the staging process. Those embedded values are part of the original, hash-bound evidence and have not been rewritten. They are path-history metadata only; they do not identify a second public dataset population or a separate release version.

For public navigation and package lookup, use the canonical relative paths in the final publication outcome index. Do not infer a second run set from an embedded historical path value.

## Run-result bookkeeping flag (Ubuntu benign)

The 30 Ubuntu benign `RUN_RESULT.json` receipts carry the fields
`"official_run": false` and `"official_campaign_slots_consumed": 0`. These are a
stale V3.11 campaign bookkeeping field and were not rewritten, because the
receipts are hash-bound immutable evidence.

They do NOT indicate that the runs are qualification, preflight, or unofficial:
every Ubuntu benign receipt also records `"qualification_only": false`,
`"endurance_preflight": false`, `"status": "PASS"`, a sequential
`"global_order"` from 1 to 30, a valid `run_root` under
`03_UBUNTU/BENIGN/official_runs`, and a passing `RUN_FULL_VERIFICATION.json`.
The publication index lists all 30 as `ACCEPTED_OFFICIAL_EVIDENCE`.

Reading the receipt, index, package manifest and verification report together,
the 30 Ubuntu benign runs are valid official campaign observations. The stale
bookkeeping flag is documented here so it is not mistaken for a slot/accounting
defect. No receipt was edited or falsified.
