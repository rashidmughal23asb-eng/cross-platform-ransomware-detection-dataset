# Cross-Platform Ransomware Detection Campaign: A 100-Run Windows-Ubuntu Behavioural Telemetry Dataset

This repository provides the reproducibility code, documentation, manifests and publication metadata for a frozen 100-run cross-platform ransomware-detection experiment on Windows and Ubuntu.

## Release version

**1.1.0** — GitHub repository release (reproducibility package). This is the GitHub repository version, distinct from the dataset's Zenodo publication versions. Stable dataset concept DOI: https://doi.org/10.5281/zenodo.24288522; previously published dataset version v1.0.0: https://doi.org/10.5281/zenodo.24288523.

## Dataset composition

| Class | Windows | Ubuntu | Total |
|---|---:|---:|:---:|
| Benign | 30 | 30 | 60 |
| Ransomware | 20 | 20 | 40 |
| **Total** | **50** | **50** | **100** |

The publication set contains 100 accepted official run packages. Successful preflight evidence is retained separately and is not counted among the 100 official observations.

The authoritative 100-run outcome index is `manifests/PUBLICATION_100_OFFICIAL_RUN_INDEX.csv`. The package-level inventory is `DATASET_PACKAGE_INDEX.csv`.

## Research design

The experiment uses OS-native telemetry collectors mapped to common behavioural definitions:

- Windows: Sysmon and Procmon.
- Ubuntu: bpftrace and auditd.

The scientific observation target is approximately 60 seconds. Natural workload or sample exit before that boundary is retained as observed. Samples still active at the scientific boundary are terminated using the frozen bounded process-tree procedure. A longer watchdog exists only as an engineering fail-safe.

Post-workload telemetry capture is bounded separately from later evidence finalisation, hashing and packaging.

The common canary corpus contains 236 files. Canary modification is behavioural evidence, but it is not itself an experiment-validity gate.

## Repository contents

The GitHub repository contains:

- reproducibility and campaign scripts;
- frozen design and publication outcome manifests;
- run/package inventories and portability maps;
- data dictionary, methodology, environment, provenance and safety documentation;
- citation and licensing metadata;
- SHA-256 integrity manifests.

The large telemetry/evidence payload is assigned to the DOI-bearing dataset repository. The eight transport bundles for the separate Zenodo publication phase are documented in `zenodo/ZENODO_BUNDLE_PLAN.csv` and `zenodo/ZENODO_DATA_PAYLOAD_INVENTORY.md`; those archives are not part of this GitHub repository release 1.1.0.

See also:

- `docs/DATASET_README.md`
- `docs/DATA_DICTIONARY.md`
- `docs/METHODOLOGY.md`
- `docs/REPRODUCTION_GUIDE.md`
- `docs/ENVIRONMENT.md`
- `docs/PROVENANCE.md`
- `docs/ETHICS_AND_SAFETY.md`
- `RELEASE_STRUCTURE.md`
- `PATH_MIGRATION.md`

## Malware distribution

**The Zenodo dataset payload excludes raw ransomware executables; the GitHub repository likewise contains none.**

Cryptographic identities, family assignments and experimental metadata are retained so independently and lawfully obtained artifacts can be verified. The published telemetry dataset can be analysed without acquiring or executing ransomware.

## Reproducibility

The frozen scripts are retained for provenance. Some scripts preserve original laboratory-host paths. `PORTABILITY_MAP_ALL.csv` identifies values that another researcher may need to adapt; the historical scripts have not been silently rewritten.

## Integrity

The root `GITHUB_RELEASE_SHA256.csv` lists the repository files covered by the release checksum inventory. The nested script-specific manifests provide additional checks for their respective source packages. The root manifest excludes itself; the existing `audits/` directory from the previous public repository must be retained when applying this update.

## Author

Muhammad Rashid Mughal

Affiliation: Department of Computer Sciences & IT, Faculty of Information Technology, The University of Lahore, Sargodha Campus.

## Repository and persistent identifiers

- GitHub repository: https://github.com/rashidmughal23asb-eng/cross-platform-ransomware-detection-dataset
- Dataset concept DOI: https://doi.org/10.5281/zenodo.24288522
- Previous published dataset version (1.0.0): https://doi.org/10.5281/zenodo.24288523
- A version-specific DOI for dataset version 1.1.0 will be linked after that Zenodo version is published.

## Licensing

- Reproducibility/source code: **MIT License** — see `LICENSE` and `LICENSE-CODE`.
- Original research dataset and documentation: **CC BY 4.0** — see `LICENSE-DATA.md`.
- Third-party software, formats, services and other third-party materials remain subject to their own terms and licences.

## Public terminology and archive paths

The publication-facing term **preflight** is used for successful quality-control runs performed before the official campaign. Current Ubuntu official run packages are indexed under the canonical `official_runs` directories:

- `03_UBUNTU/BENIGN/official_runs`
- `05_UBUNTU/RANSOMWARE/official_runs`

Successful benign preflight evidence remains under the documented source paths:

- `02_WINDOWS/BENIGN/qualification/endurance_v28`
- `03_UBUNTU/BENIGN/qualification/endurance_v28`

Ransomware preflight packages retain their `preflight_runs` paths. These folder names describe the retained source layout; they do not change the 100-run official population.

## Zenodo dataset publication

The GitHub repository release 1.1.0 is complete. It contains the authoritative 100-run dataset indexes, reproducibility materials, documentation, and integrity manifests. Zenodo dataset publication is the next, separate publication phase. The stable dataset concept DOI remains https://doi.org/10.5281/zenodo.24288522; Zenodo will assign/record the version-specific DOI when that dataset version is published.
