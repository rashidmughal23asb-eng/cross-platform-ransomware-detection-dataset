# Provenance Statement

The publication dataset is the result of a frozen 100-run campaign.

The publication master intentionally excludes failed, rejected, superseded, debug and temporary experiment packages. This does not mean development failures are being represented as successes. The public dataset contains the accepted experimental population, while compact curation/decision records document how the final frozen methodology was reached.

## Scientific authorities retained

The publication retains:

- 100 accepted official run packages;
- accepted preflight evidence;
- frozen campaign manifests;
- sample SHA-256 identities;
- family/scenario/split assignments;
- invocation/target contracts;
- package manifests;
- evidence hashes;
- final sample-selection reproducibility scripts;
- curation/retention ledgers;
- publication release checksums.

## Sample-selection history

Intermediate selectors and defective/superseded engineering scripts are not presented as authoritative reproduction scripts. The final sample-selection release includes a retention ledger identifying which historical scripts were retained or excluded and why.

## Post-campaign verification

After campaign completion, read-only integrity/replay audits were performed. They did not execute ransomware or modify the official evidence. The Ubuntu ransomware evidence was specifically checked for event-level telemetry retention and deterministic 1–10 second causal-prefix reconstruction.

## Current Ubuntu publication packages

The Ubuntu portion of this release consists of 30 benign and 20 ransomware official packages. The current canonical package paths are:

- `03_UBUNTU/BENIGN/official_runs`
- `05_UBUNTU/RANSOMWARE/official_runs`

Only the packages listed in `manifests/PUBLICATION_100_OFFICIAL_RUN_INDEX.csv` form the Ubuntu portion of the 100-run publication population for this release. Earlier Ubuntu package sets are not included in this release. This statement does not make any claim about separately retained offline backups.

## Windows publication packages

Windows records comprise 30 benign runs (`02_WINDOWS/BENIGN/official_runs`) and 20 ransomware runs (`04_WINDOWS/RANSOMWARE/official_runs`).

## Publication authority

The final publication outcome index, package-level `RUN_RESULT.json` records, package manifests and release SHA-256 inventory should be read together. Frozen pre-execution design manifests are preserved as historical provenance and their status fields should be interpreted using `manifests/README_PUBLICATION_MANIFEST_STATUS.md`.
