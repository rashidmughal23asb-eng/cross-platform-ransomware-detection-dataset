#!/usr/bin/env python3
"""Verify the v1.1.0 dataset/reproducibility repository release."""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_REL = "GITHUB_RELEASE_SHA256.csv"
ERRORS: list[str] = []


def check(condition: bool, message: str) -> None:
    if condition:
        print(f"PASS: {message}")
    else:
        print(f"FAIL: {message}")
        ERRORS.append(message)


def read_csv(relative_path: str) -> tuple[list[str], list[dict[str, str]]]:
    path = ROOT / relative_path
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        return list(reader.fieldnames or []), list(reader)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tracked_repository_paths() -> set[str]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return {
        item.decode("utf-8")
        for item in result.stdout.split(b"\0")
        if item
    }


def verify_root_manifest() -> None:
    fields, rows = read_csv(MANIFEST_REL)
    check(fields == ["RelativePath", "Bytes", "SHA256"], "root manifest schema")

    paths = [row.get("RelativePath", "") for row in rows]
    check(len(paths) == len(set(paths)), "root manifest has no duplicate paths")
    check(MANIFEST_REL not in paths, "root manifest excludes itself")

    listed: set[str] = set()
    for row in rows:
        relative = row.get("RelativePath", "")
        pure = PurePosixPath(relative)
        safe = bool(relative) and not pure.is_absolute() and ".." not in pure.parts and "\\" not in relative
        check(safe, f"safe relative path: {relative or '<empty>'}")
        if not safe:
            continue
        listed.add(relative)
        target = ROOT.joinpath(*pure.parts)
        if not target.is_file():
            check(False, f"manifest file exists: {relative}")
            continue
        try:
            expected_size = int(row.get("Bytes", ""))
        except ValueError:
            check(False, f"manifest byte count is numeric: {relative}")
            continue
        actual_size = target.stat().st_size
        check(actual_size == expected_size, f"byte count: {relative}")
        expected_hash = row.get("SHA256", "").lower()
        actual_hash = sha256_file(target)
        check(len(expected_hash) == 64 and actual_hash == expected_hash, f"SHA-256: {relative}")

    try:
        tracked = tracked_repository_paths()
        tracked.discard(MANIFEST_REL)
        check(listed == tracked, "manifest covers every tracked repository file exactly")
        if listed != tracked:
            check(False, f"unlisted tracked files: {sorted(tracked - listed)}")
            check(False, f"missing manifest entries: {sorted(listed - tracked)}")
    except (OSError, subprocess.CalledProcessError) as exc:
        check(False, f"Git tracked-file inventory is available: {exc}")

    print(f"Manifest entries checked: {len(rows)}")


def verify_dataset_indexes() -> None:
    _, official = read_csv("manifests/PUBLICATION_100_OFFICIAL_RUN_INDEX.csv")
    expected_official = {
        "WINDOWS_BENIGN_OFFICIAL": 30,
        "UBUNTU_BENIGN_OFFICIAL": 30,
        "WINDOWS_RANSOMWARE_OFFICIAL": 20,
        "UBUNTU_RANSOMWARE_OFFICIAL": 20,
    }
    official_counts = Counter(row.get("Section", "") for row in official)
    check(len(official) == 100, "official run index contains 100 rows")
    check(dict(official_counts) == expected_official, "official run index has the 30/30/20/20 OS/class distribution")
    official_ids = [row.get("Package", "") for row in official]
    check(len(official_ids) == len(set(official_ids)), "official run package identifiers are unique")
    check(
        all(row.get("PublicationDisposition") == "ACCEPTED_OFFICIAL_EVIDENCE" for row in official),
        "all official index rows have the accepted-evidence disposition",
    )
    check(
        all(row.get("HasRunResult") == "True" and row.get("HasPackageManifest") == "True" for row in official),
        "all official index rows reference run results and package manifests",
    )

    _, packages = read_csv("DATASET_PACKAGE_INDEX.csv")
    expected_packages = {
        "WINDOWS_BENIGN_OFFICIAL": 30,
        "UBUNTU_BENIGN_OFFICIAL": 30,
        "WINDOWS_RANSOMWARE_OFFICIAL": 20,
        "UBUNTU_RANSOMWARE_OFFICIAL": 20,
        "WINDOWS_RANSOMWARE_PREFLIGHT": 10,
        "UBUNTU_RANSOMWARE_PREFLIGHT": 10,
    }
    package_counts = Counter(row.get("Section", "") for row in packages)
    package_ids = [row.get("Package", "") for row in packages]
    check(len(packages) == 120, "dataset package index contains 120 rows")
    check(dict(package_counts) == expected_packages, "package index has 100 official plus 20 preflight packages")
    check(len(package_ids) == len(set(package_ids)), "dataset package identifiers are unique")

    _, preflight = read_csv("manifests/PUBLICATION_20_RANSOMWARE_PREFLIGHT_INDEX.csv")
    preflight_counts = Counter(row.get("Section", "") for row in preflight)
    check(len(preflight) == 20, "ransomware preflight index contains 20 rows")
    check(
        dict(preflight_counts) == {
            "WINDOWS_RANSOMWARE_PREFLIGHT": 10,
            "UBUNTU_RANSOMWARE_PREFLIGHT": 10,
        },
        "ransomware preflight index has 10 Windows and 10 Ubuntu packages",
    )
    preflight_ids = [row.get("Package", "") for row in preflight]
    check(len(preflight_ids) == len(set(preflight_ids)), "preflight package identifiers are unique")
    check(
        set(official_ids).isdisjoint(preflight_ids)
        and set(official_ids).union(preflight_ids) == set(package_ids),
        "official and preflight indexes reconcile exactly with the package inventory",
    )


def verify_audit_inventory() -> None:
    expected = {
        "audits/environment/ENVIRONMENT_VERSION_EVIDENCE.csv",
        "audits/environment/ENVIRONMENT_VERSION_SUMMARY.csv",
        "audits/environment/SUMMARY.txt",
        "audits/source/AUTHORITY_ROOT_SUMMARY.csv",
        "audits/source/BINARY_PUBLICATION_REVIEW.csv",
        "audits/source/CURATION_REVIEW.csv",
        "audits/source/EXACT_DUPLICATES.csv",
        "audits/source/REPRODUCIBILITY_SOURCE_INVENTORY.csv",
        "audits/source/SECRET_REVIEW.csv",
        "audits/source/SECURITY_REVIEW_RESOLUTION.md",
        "audits/source/SUMMARY.txt",
    }
    actual = {
        path.relative_to(ROOT).as_posix()
        for path in (ROOT / "audits").rglob("*")
        if path.is_file()
    }
    check(actual == expected, "all 11 publication audit records are present")


def verify_release_metadata() -> None:
    version = (ROOT / "VERSION").read_text(encoding="utf-8-sig").strip()
    check(version == "1.1.0", "repository VERSION is 1.1.0")

    with (ROOT / "PUBLICATION_METADATA.json").open("r", encoding="utf-8-sig") as handle:
        metadata = json.load(handle)
    check(metadata.get("release_version") == "1.1.0", "publication metadata release version is 1.1.0")
    check(metadata.get("repository_release_status") == "complete", "GitHub repository release is marked complete")
    check(metadata.get("official_runs_total") == 100, "publication metadata records 100 official runs")
    check(metadata.get("dataset_concept_doi") == "10.5281/zenodo.24288522", "stable dataset concept DOI is preserved")
    check(metadata.get("previous_version_doi") == "10.5281/zenodo.24288523", "previous published dataset DOI is preserved")

    with (ROOT / "FINAL_PUBLICATION_READINESS.json").open("r", encoding="utf-8-sig") as handle:
        readiness = json.load(handle)
    check(readiness.get("github_repository_release_complete") is True, "final readiness records completed GitHub release")
    check(readiness.get("github_repository_integrity_verified") is True, "final readiness records verified repository integrity")
    check(readiness.get("dataset_concept_doi") == "10.5281/zenodo.24288522", "readiness metadata preserves the concept DOI")

    citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8-sig")
    check(metadata.get("version_specific_doi") == "10.5281/zenodo.25222837", "publication metadata records the v1.1.0 DOI")
    check(metadata.get("zenodo_dataset_status") == "published_version_1_1_0", "dataset publication status is current")
    check(readiness.get("zenodo_version_1_1_0_published") is True, "readiness records published dataset v1.1.0")
    check(readiness.get("zenodo_version_1_1_0_doi") == "10.5281/zenodo.25222837", "readiness records the v1.1.0 DOI")
    check('doi: "10.5281/zenodo.25222837"' in citation, "citation metadata uses the exact published version DOI")
    check('value: "10.5281/zenodo.24288522"' in citation, "citation preserves the stable concept DOI")
    check('value: "10.5281/zenodo.24288523"' in citation, "citation preserves the previous version DOI")


def main() -> int:
    verify_root_manifest()
    verify_dataset_indexes()
    verify_audit_inventory()
    verify_release_metadata()
    if ERRORS:
        print(f"\nFAILED: {len(ERRORS)} verification check(s).")
        return 1
    print("\nSUCCESS: GitHub v1.1.0 repository integrity and publication indexes verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
