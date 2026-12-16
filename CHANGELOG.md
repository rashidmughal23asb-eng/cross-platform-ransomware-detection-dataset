# Changelog

## Dataset publication synchronization — 16 December 2026

- Zenodo dataset v1.1.0 was published on 15 December 2026: https://doi.org/10.5281/zenodo.25222837.
- Updated version-specific citation, publication status and repository integrity metadata. The concept DOI and v1.0.0 DOI remain unchanged.
- No experimental data, indexes, or detector logic were changed.

## v1.1.0 — GitHub repository release (complete)

### Changes from the published v1.0.0 repository

- Updated the Ubuntu benign and ransomware official-run package references to the current 30 benign and 20 ransomware packages under the canonical `official_runs` directories.
- Rebuilt `manifests/PUBLICATION_100_OFFICIAL_RUN_INDEX.csv` from the current publication outcome records supplied with this release.
- Reconciled `DATASET_PACKAGE_INDEX.csv` with the 100-row official outcome index while retaining the 20 ransomware preflight entries.
- Regenerated the root GitHub SHA-256 inventory and corrected the script-package checksum entry for `src/sample_selection/README.md`.
- Added a standard-library repository verifier and GitHub Actions workflow to validate tracked-file coverage, SHA-256 digests, audit records and dataset-index counts.
- Clarified that `PENDING` labels retained in frozen pre-execution design manifests are historical provenance, not current campaign or GitHub release status.
- Updated the public README, data dictionary, methodology, provenance and Zenodo payload inventory to use consistent dataset-level terminology.
- Added a concise path-normalisation note for legacy receipt paths; the canonical public Ubuntu paths are `official_runs`.
- Preserved the existing GitHub repository URL, dataset concept DOI and previously published v1.0.0 DOI. The GitHub repository version identifies the reproducibility package independently from the Zenodo dataset version.

### Preserved

- Windows official run entries and the frozen production scripts.
- Frozen pre-execution design manifests and their historical status documentation.
- Existing licensing and source-authority structure.
- Preserved all 11 existing audit records under `audits/`; they remain present in the resulting repository and are covered by the root SHA-256 inventory. The overlay package does not duplicate inherited audit evidence.

This changelog records the completed GitHub reproducibility-package release. Large telemetry/evidence archives are not stored in ordinary Git history; the README retains the existing dataset concept DOI and previously published v1.0.0 DOI.
