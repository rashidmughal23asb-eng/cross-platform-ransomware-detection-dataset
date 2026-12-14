# Data Dictionary

This dictionary describes the logical meaning of recurring evidence fields. Individual package manifests remain the authoritative source for exact file membership.

## Core identifiers

| Field | Meaning |
|---|---|
| `run_id` | Unique official or preflight run identifier. |
| `attempt_id` | Attempt identifier where applicable. |
| `os` / platform | Windows or Ubuntu. |
| `class` | Benign or ransomware. |
| `family` | Ransomware family identity where applicable. |
| `scenario` | Benign workload/scenario identity where applicable. |
| `split` | TRAIN, VALIDATION or TEST where applicable. |
| `repetition` | Frozen repetition identity, commonly A/B. |
| `sample_sha256` | Cryptographic identity of the ransomware sample. |
| `status` | Run/package outcome recorded by the relevant evidence authority. |

## Timing

| Field/concept | Meaning |
|---|---|
| sample/workload start | Recorded workload causal start. |
| scientific runtime | Observed workload duration. |
| observation boundary | Frozen scientific time boundary. |
| termination | Natural exit or bounded observation-window termination. |
| telemetry tail | Post-workload capture interval. |
| capture stop | Boundary after which experimental telemetry is closed. |
| finalisation time | Post-capture orchestration and evidence-processing time. |

## Telemetry integrity

| Field/concept | Meaning |
|---|---|
| event-loss count | Collector-reported event loss. |
| telemetry ready | Collector initialisation/authority proof. |
| capture archive | Compressed native telemetry evidence. |
| package manifest | Evidence-file identity and integrity authority. |

## Publication index fields

| Field | Meaning |
|---|---|
| `Section` | Platform/class grouping used by the publication index. |
| `Package` | Exact package directory identifier. |
| `RelativePath` | Package location relative to the campaign root. |
| `FileCount` | Number of files recorded for the package. |
| `Bytes` | Total package bytes recorded by the inventory. |
| `HasRunResult` | Whether a run-result record is present. |
| `HasPackageManifest` | Whether a package manifest is present. |
| `PublicationDisposition` | Publication-index disposition for the package. |

## Canary

| Field | Meaning |
|---|---|
| corpus size | 236 files. |
| modified | Existing corpus files whose content changed. |
| missing | Expected corpus files no longer present. |
| hash mismatch | Present file differs from its frozen reference hash. |
| canary impact | Behavioural observation; non-gating. |

## Antivirus

Windows ransomware packages can include:

- pre-run AV state;
- exclusions required by the frozen methodology;
- new detections/remediation delta;
- AV intervention classification.

Historical/cumulative Defender state must not be confused with intervention caused by the current run.

## Common evidence files

Typical files include:

- `RUN_RESULT.json`
- `PACKAGE_MANIFEST.csv`
- `RUN_FULL_VERIFICATION.json`
- `sample_prepare_receipt.json`
- `sample_execute_receipt.json`
- telemetry/capture receipts
- canary verification evidence
- compressed telemetry archives

Names can vary between campaign components. Use the package manifest and release SHA-256 inventory as the authority.
