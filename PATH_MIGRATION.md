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
