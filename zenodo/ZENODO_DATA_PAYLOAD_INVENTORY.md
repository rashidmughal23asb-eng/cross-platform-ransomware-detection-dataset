# Zenodo Data Payload Inventory

## Purpose

This document specifies the payload bundle layout and integrity requirements for the DOI-bearing dataset record. The GitHub repository release 1.1.0 is complete and contains the reproducibility code, manifests, documentation and repository integrity records. Large telemetry archives are managed outside ordinary Git history.

## Release design

Per `RELEASE_STRUCTURE.md` and `ZENODO_BUNDLE_PLAN.csv`, the multi-gigabyte telemetry/evidence dataset is organized into eight transport bundles. The GitHub repository contains documentation, lightweight manifests, reproducibility code and checksums; large telemetry archives are not stored in Git history.

## Zenodo transport bundle layout

| Bundle | Dataset root (relative to campaign root) | Content |
|---|---|---|
| 01_windows_benign_preflight.tar | `02_WINDOWS\BENIGN\qualification\endurance_v28` | Successful Windows benign preflight packages |
| 02_windows_benign_official.tar | `02_WINDOWS\BENIGN\official_runs` | 30 Windows benign official run packages |
| 03_ubuntu_benign_preflight.tar | `03_UBUNTU\BENIGN\qualification\endurance_v28` | Successful Ubuntu benign preflight packages |
| 04_ubuntu_benign_official.tar | `03_UBUNTU\BENIGN\official_runs` | 30 Ubuntu benign official run packages |
| 05_windows_ransomware_preflight.tar | `04_WINDOWS\RANSOMWARE\preflight_runs` | 10 Windows ransomware successful preflight packages |
| 06_windows_ransomware_official.tar | `04_WINDOWS\RANSOMWARE\official_runs` | 20 Windows ransomware official run packages |
| 07_ubuntu_ransomware_preflight.tar | `05_UBUNTU\RANSOMWARE\preflight_runs` | 10 Ubuntu ransomware successful preflight packages |
| 08_ubuntu_ransomware_official.tar | `05_UBUNTU\RANSOMWARE\official_runs` | 20 Ubuntu ransomware official run packages |

## Published dataset v1.1.0

Published on 15 December 2026 at https://doi.org/10.5281/zenodo.25222837. The published release consists of the eight TAR bundles above and two checksum manifests, `ARCHIVE_SHA256.csv` and `SOURCE_FILE_SHA256.csv`. These manifests accompany the dataset on Zenodo.

## Historical bundle creation procedure (planning provenance)

1. Package each dataset root into a TAR archive, preserving original internal relative paths and file bytes.
2. Verify every scientific source file against `DATASET_RELEASE_SHA256.csv` in `FINAL_DATASET_RELEASE_METADATA/`.
3. Hash each TAR archive with SHA-256.
4. Record the archive hashes in `ZENODO_BUNDLE_SHA256.csv`.
5. Upload the eight TAR files plus the metadata package to Zenodo.
6. Create the new version under the existing dataset concept DOI.
7. Add the version-specific DOI to `CITATION.cff`, README and publication metadata after Zenodo assigns it.
8. Publish only after reviewing the Zenodo draft and verifying the uploaded files.

## Constraints

- No raw ransomware executable is part of these bundles.
- Malware identity is represented using cryptographic hashes, family metadata, frozen invocation contracts and official execution receipts.
- The bundle table is the archive-layout specification; the archive files themselves are dataset payloads, not Git repository files.
- The existing dataset concept DOI is `https://doi.org/10.5281/zenodo.24288522`. The previously published v1.0.0 version DOI is `https://doi.org/10.5281/zenodo.24288523`. Version-specific identifiers are authoritative on their corresponding published Zenodo version records.
