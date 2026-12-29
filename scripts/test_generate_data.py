#!/usr/bin/env python3
"""Unit tests for scripts/generate_data.py."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_data as gd


class BuildDatasetsTest(unittest.TestCase):
    def test_packages_counts_defaults_aliases_and_open_cves(self) -> None:
        raw_packages = [
            {
                "name": "python",
                "version": "3.13.0",
                "kind": "binary",
                "default": True,
                "aliases": {"3.13": "3.13.0", "3.12": "3.12.7"},
                "description": "Python programming language",
                "license": "PSF-2.0",
                "homepage": "https://www.python.org/",
                "outputs": ["out", "dev"],
                "file_path": "pkgs/p/python/BUILD.bt",
                "patched_cves": ["CVE-2026-0001"],
            },
            {
                "name": "python",
                "version": "3.12.7",
                "kind": "binary",
                "default": False,
                "aliases": {"3.13": "3.13.0", "3.12": "3.12.7"},
                "description": "Python programming language",
                "license": "PSF-2.0",
                "homepage": "https://www.python.org/",
                "outputs": ["out", "dev"],
                "file_path": "pkgs/p/python/BUILD.bt",
            },
            {
                "name": "curl",
                "version": "8.10.0",
                "kind": "binary",
                "description": "Command line tool for transferring data",
                "license": "curl",
                "homepage": "https://curl.se/",
                "features": ["http3", "tls"],
                "outputs": ["out"],
                "file_path": "pkgs/c/curl/BUILD.bt",
            },
            {
                "name": "go-mod/golang.org/x/net",
                "version": "0.60.0",
                "kind": "source",
                "license": "BSD-3-Clause",
                "homepage": "https://pkg.go.dev/golang.org/x/net",
                "file_path": "sources/go-mod/golang.org/x/net.bt",
            },
        ]

        raw_report = {
            "checked_at": "2026-12-29T04:00:00Z",
            "packages_checked": 4,
            "cves_scanned": 328000,
            "matches": [
                {
                    "cve_id": "CVE-2026-0002",
                    "severity": "HIGH",
                    "score": 7.5,
                    "package": "python",
                    "version": "3.12.7",
                    "kind": "binary",
                    "affected_range": "< 3.12.8",
                    "summary": "Open issue in python 3.12",
                    "references": ["https://example.com/adv"],
                },
                {
                    "cve_id": "CVE-2026-0003",
                    "severity": "CRITICAL",
                    "score": 9.8,
                    "package": "go-mod/golang.org/x/net",
                    "version": "0.60.0",
                    "kind": "source",
                    "affected_range": "< 0.62.0",
                    "summary": "Open issue in x/net",
                },
            ],
            "ignored": [],
        }

        pkgs_doc, cves_doc = gd.build_datasets(
            raw_packages,
            raw_report,
            repo_url="https://github.com/bomtree/bomtree.git",
            ref="main",
            commit="abcdef123456",
            generated_at="2026-12-29T04:01:00Z",
        )

        self.assertEqual(pkgs_doc["repository"], "https://github.com/bomtree/bomtree")
        self.assertEqual(
            pkgs_doc["counts"],
            {
                "binary": 3,
                "binary_unique": 2,
                "source": 1,
                "source_unique": 1,
                "total": 4,
                "packages_with_open_cves": 2,
            },
        )

        by_key = {(p["name"], p["version"]): p for p in pkgs_doc["packages"]}
        self.assertTrue(by_key[("curl", "8.10.0")]["default"])
        self.assertEqual(by_key[("curl", "8.10.0")]["features"], ["http3", "tls"])
        self.assertEqual(by_key[("curl", "8.10.0")]["open_cve_count"], 0)
        self.assertEqual(by_key[("python", "3.13.0")]["aliases"], ["3.13"])
        self.assertEqual(by_key[("python", "3.13.0")]["patched_cve_count"], 1)
        self.assertEqual(by_key[("python", "3.13.0")]["open_cve_count"], 0)
        self.assertFalse(by_key[("python", "3.12.7")]["default"])
        self.assertEqual(by_key[("python", "3.12.7")]["aliases"], ["3.12"])
        self.assertEqual(by_key[("python", "3.12.7")]["open_cve_count"], 1)
        self.assertEqual(by_key[("go-mod/golang.org/x/net", "0.60.0")]["open_cve_count"], 1)

        # Sorting: CRITICAL before HIGH
        self.assertEqual([m["cve_id"] for m in cves_doc["matches"]], ["CVE-2026-0003", "CVE-2026-0002"])
        self.assertEqual(
            cves_doc["matches"][0]["recipe_path"],
            "sources/go-mod/golang.org/x/net.bt",
        )
        self.assertEqual(cves_doc["matches"][1]["recipe_path"], "pkgs/p/python/BUILD.bt")

    def test_filters_ignored_and_patched_and_recomputes_summary(self) -> None:
        raw_packages = [
            {
                "name": "assimp",
                "version": "6.0.6",
                "kind": "binary",
                "file_path": "pkgs/a/assimp/BUILD.bt",
                "patched_cves": ["CVE-2026-1111"],
                "ignored_cves": {"CVE-2026-2222": "Not affected: disabled feature"},
            }
        ]
        raw_report = {
            "checked_at": "2026-12-29T04:00:00Z",
            "packages_checked": 1,
            "cves_scanned": 50,
            "summary": {"critical": 3, "high": 1, "medium": 0, "low": 0, "unknown": 0, "total": 4},
            "matches": [
                # Should be filtered: listed in patched_cves (case-insensitive)
                {
                    "cve_id": "cve-2026-1111",
                    "severity": "CRITICAL",
                    "score": 9.8,
                    "package": "assimp",
                    "version": "6.0.6",
                    "kind": "binary",
                },
                # Should be filtered: listed in ignored_cves
                {
                    "cve_id": "CVE-2026-2222",
                    "severity": "CRITICAL",
                    "score": 9.1,
                    "package": "assimp",
                    "version": "6.0.6",
                    "kind": "binary",
                },
                # Should be filtered: has ignore_reason
                {
                    "cve_id": "CVE-2026-3333",
                    "severity": "HIGH",
                    "score": 7.2,
                    "package": "assimp",
                    "version": "6.0.6",
                    "kind": "binary",
                    "ignore_reason": "False positive",
                },
                # Should remain
                {
                    "cve_id": "CVE-2026-4444",
                    "severity": "MEDIUM",
                    "score": 5.3,
                    "package": "assimp",
                    "version": "6.0.6",
                    "kind": "binary",
                    "summary": "Active medium issue",
                },
                # Duplicate of CVE-2026-4444 should be deduped
                {
                    "cve_id": "CVE-2026-4444",
                    "severity": "MEDIUM",
                    "score": 5.3,
                    "package": "assimp",
                    "version": "6.0.6",
                    "kind": "binary",
                },
                # Unknown severity
                {
                    "cve_id": "CVE-2026-5555",
                    "severity": "",
                    "score": 0,
                    "package": "assimp",
                    "version": "6.0.6",
                    "kind": "binary",
                },
            ],
            "ignored": [
                {
                    "cve_id": "CVE-2026-9999",
                    "severity": "CRITICAL",
                    "score": 9.9,
                    "package": "assimp",
                    "version": "6.0.6",
                    "kind": "binary",
                    "ignore_reason": "Ignored upstream",
                }
            ],
        }

        pkgs_doc, cves_doc = gd.build_datasets(
            raw_packages,
            raw_report,
            repo_url="https://github.com/bomtree/bomtree",
            ref="main",
            commit="deadbeef",
        )

        self.assertEqual([m["cve_id"] for m in cves_doc["matches"]], ["CVE-2026-4444", "CVE-2026-5555"])
        self.assertEqual(
            cves_doc["summary"],
            {"critical": 0, "high": 0, "medium": 1, "low": 0, "unknown": 1, "total": 2},
        )
        self.assertEqual(pkgs_doc["packages"][0]["open_cve_count"], 2)
        self.assertEqual(pkgs_doc["packages"][0]["patched_cve_count"], 1)

    def test_null_matches_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pkgs_file = tmp_path / "raw-pkgs.json"
            report_file = tmp_path / "raw-cve.json"
            out_dir = tmp_path / "out"

            pkgs_file.write_text(
                json.dumps(
                    [
                        {
                            "name": "zlib",
                            "version": "1.3.1",
                            "kind": "binary",
                            "file_path": "pkgs/z/zlib/BUILD.bt",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            report_file.write_text(
                json.dumps(
                    {
                        "checked_at": "2026-12-29T04:00:00Z",
                        "packages_checked": 1,
                        "cves_scanned": 123,
                        "matches": None,
                        "ignored": None,
                    }
                ),
                encoding="utf-8",
            )

            rc = gd.main(
                [
                    "--packages-json",
                    str(pkgs_file),
                    "--cve-report",
                    str(report_file),
                    "--out-dir",
                    str(out_dir),
                    "--commit",
                    "1234567890abcdef",
                ]
            )
            self.assertEqual(rc, 0)

            pkgs_doc = json.loads((out_dir / "packages.json").read_text(encoding="utf-8"))
            cves_doc = json.loads((out_dir / "cves.json").read_text(encoding="utf-8"))
            self.assertEqual(pkgs_doc["counts"]["binary"], 1)
            self.assertEqual(pkgs_doc["counts"]["packages_with_open_cves"], 0)
            self.assertEqual(cves_doc["matches"], [])
            self.assertEqual(cves_doc["summary"]["total"], 0)
            self.assertEqual(cves_doc["commit"], "1234567890abcdef")


if __name__ == "__main__":
    unittest.main()
