# Changelog

## v1.1.0 — GitHub repository release (complete)

### Changes from the published v1.0.0 repository

- Updated the Ubuntu benign and ransomware official-run package references to the current 30 benign and 20 ransomware packages under the canonical `official_runs` directories.
- Rebuilt `manifests/PUBLICATION_100_OFFICIAL_RUN_INDEX.csv` from the current publication outcome records supplied with this release.
- Reconciled `DATASET_PACKAGE_INDEX.csv` with the 100-row official outcome index while retaining the 20 ransomware preflight entries.
- Regenerated the root GitHub SHA-256 inventory and corrected the script-package checksum entry for `src/sample_selection/README.md`.
- Updated the public README, data dictionary, methodology, provenance and Zenodo payload inventory to use consistent dataset-level terminology.
- Added a concise path-normalisation note for legacy receipt paths; the canonical public Ubuntu paths are `official_runs`.
- Preserved the existing GitHub repository URL, dataset concept DOI and previously published v1.0.0 DOI. The GitHub repository version identifies the reproducibility package independently from the Zenodo dataset version.

### Preserved

- Windows official run entries and the frozen production scripts.
- Frozen pre-execution design manifests and their historical status documentation.
- Existing licensing and source-authority structure.
- The previously published `audits/` directory. It is not duplicated in this update archive and must remain in the existing GitHub repository when the update is applied.

This changelog records the completed GitHub reproducibility-package release. Large telemetry/evidence archives are not stored in ordinary Git history; the README retains the existing dataset concept DOI and previously published v1.0.0 DOI.
