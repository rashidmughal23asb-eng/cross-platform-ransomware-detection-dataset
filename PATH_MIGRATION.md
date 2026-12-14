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

## Ubuntu benign receipt flags and publication disposition

The 30 Ubuntu benign `RUN_RESULT.json` receipts retain the fields
`"official_run": false` and `"official_campaign_slots_consumed": 0`. These
source values are preserved as recorded; no receipt has been rewritten.

For these same 30 packages, the receipts record `"status": "PASS"`,
`"qualification_only": false`, `"endurance_preflight": false`, and
sequential `"global_order"` values from 1 to 30. Each package has a package
manifest and a passing `RUN_FULL_VERIFICATION.json`; the set covers the
S01–S15 × A/B scenario-repetition matrix. The publication outcome index lists
all 30 as `ACCEPTED_OFFICIAL_EVIDENCE`.

The receipt flags and the publication index are distinct records. This release
preserves both rather than changing immutable evidence. The 30 packages are
included in the accepted 100-run publication population as classified by the
outcome index; the original receipt fields remain visible and must not be
represented as one official campaign slot consumed per run.