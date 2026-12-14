# Frozen Methodology

## Experimental unit

An official run is an independent frozen campaign observation with a run identifier, OS/class assignment, workload/sample identity, telemetry, evidence package and recovery verification.

## Platform design

Windows and Ubuntu use native telemetry collectors rather than forcing one collector stack across both operating systems. The platform-specific telemetry is intended to be mapped into common behavioural definitions for downstream analysis.

## Observation timing

Frozen timing principles:

1. Scientific target: approximately 60 seconds.
2. Natural exit earlier than the target is accepted and recorded.
3. A sample still active at the scientific boundary is terminated using the frozen complete-tree teardown procedure.
4. The 90-second watchdog is an engineering emergency boundary, not an extension of the scientific observation window.
5. A bounded post-workload telemetry tail is retained.
6. Evidence finalisation, hashing, packing and transfer occur after capture and must not be interpreted as additional behavioural observation time.

## Isolation and recovery

Runs use isolated virtual machines and frozen snapshot baselines. Recovery is part of experiment validity. Accepted evidence must demonstrate the required baseline restoration and campaign isolation state.

## Antivirus policy

Windows ransomware observations retain the frozen Defender policy rather than globally disabling real-time protection. AV intervention is recorded explicitly and is not silently ignored.

## Canary policy

The common Corpus V2 contains 236 files.

Canary behaviour is non-gating:

- explicit sample targeting can produce substantial modification;
- generic traversal can produce partial modification;
- no canary interaction can also be legitimate.

Fairness requires equivalent exposure opportunity, not identical modification counts across ransomware families or operating systems.

## Leakage control

Train/validation/test allocation is frozen before final analysis. Ransomware repetitions remain within their family/split allocation to avoid family leakage. No family is selected or rejected because it produces a desired detector score.

## Evidence-first policy

The experiment is fail-closed. A run is accepted only when its required scientific and evidence-integrity gates pass. Failed, rejected, debug and temporary engineering attempts are excluded from the publication dataset rather than mixed with accepted observations.

## Publication population and labels

The publication population is 100 accepted official run packages: 30 benign and 20 ransomware runs on each operating system. The final publication outcome index identifies the package, platform, class grouping, relative path and publication disposition. Run-level class labels and sample/family identities are supported by the retained campaign manifests and package evidence.

The final outcome index is `manifests/PUBLICATION_100_OFFICIAL_RUN_INDEX.csv`. The package-level inventory is `DATASET_PACKAGE_INDEX.csv`. Frozen pre-execution design manifests are retained separately and are not substitutes for the final publication outcome index; see `manifests/README_PUBLICATION_MANIFEST_STATUS.md`.
