#!/usr/bin/env python3
"""Generate site/data/packages.json and site/data/cves.json for bomtree.org."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        sys.stderr.write(f"error: command failed ({res.returncode}): {' '.join(cmd)}\n")
        if res.stdout:
            sys.stderr.write(res.stdout)
            if not res.stdout.endswith("\n"):
                sys.stderr.write("\n")
        if res.stderr:
            sys.stderr.write(res.stderr)
            if not res.stderr.endswith("\n"):
                sys.stderr.write("\n")
        raise RuntimeError(f"command failed ({res.returncode}): {' '.join(cmd)}")
    return res


def detect_commit(repo_dir: str) -> str:
    if not repo_dir:
        return ""
    try:
        res = subprocess.run(
            ["git", "-C", repo_dir, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except OSError:
        return ""
    return ""


def normalize_cve_id(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip().upper()


def normalize_severity(value: object) -> str:
    if not isinstance(value, str):
        return "UNKNOWN"
    sev = value.strip().upper()
    if sev in SEVERITY_RANK:
        return sev
    return "UNKNOWN"


def normalize_recipe_path(path: object) -> str:
    if not isinstance(path, str):
        return ""
    return path.replace("\\", "/").lstrip("/")


def build_datasets(
    raw_packages: list[dict],
    raw_report: dict,
    *,
    repo_url: str,
    ref: str,
    commit: str,
    generated_at: str | None = None,
) -> tuple[dict, dict]:
    """Transform raw bomtree package list and CVE report into compact site datasets."""
    clean_repo_url = repo_url.rstrip("/")
    if clean_repo_url.endswith(".git"):
        clean_repo_url = clean_repo_url[:-4]

    gen_ts = generated_at or utc_now_iso()
    checked_at = str(raw_report.get("checked_at") or gen_ts)

    # Index packages for recipe path lookup and defensive patched/ignored CVE filtering.
    version_counts: Counter[tuple[str, str]] = Counter()
    recipe_by_exact: dict[tuple[str, str, str], str] = {}
    recipe_by_name_ver: dict[tuple[str, str], str] = {}
    recipe_by_name_kind: dict[tuple[str, str], str] = {}
    recipe_by_name: dict[str, str] = {}
    suppressed_by_pkg_ver: dict[tuple[str, str], set[str]] = {}
    patched_count_by_exact: dict[tuple[str, str, str], int] = {}

    for p in raw_packages:
        name = str(p.get("name") or "").strip()
        version = str(p.get("version") or "").strip()
        kind = str(p.get("kind") or "binary").strip() or "binary"
        recipe_path = normalize_recipe_path(p.get("file_path") or p.get("recipe_path"))

        if name:
            version_counts[(name, kind)] += 1
        if recipe_path:
            recipe_by_exact.setdefault((name, version, kind), recipe_path)
            recipe_by_name_ver.setdefault((name, version), recipe_path)
            recipe_by_name_kind.setdefault((name, kind), recipe_path)
            recipe_by_name.setdefault(name, recipe_path)

        patched_raw = p.get("patched_cves") or []
        ignored_raw = p.get("ignored_cves") or {}

        suppressed = suppressed_by_pkg_ver.setdefault((name, version), set())
        patched_norm: set[str] = set()
        if isinstance(patched_raw, list):
            for cid in patched_raw:
                norm = normalize_cve_id(cid)
                if norm:
                    suppressed.add(norm)
                    patched_norm.add(norm)
        if isinstance(ignored_raw, dict):
            for cid, reason in ignored_raw.items():
                norm = normalize_cve_id(cid)
                if norm and isinstance(reason, str) and reason.strip():
                    suppressed.add(norm)
        patched_count_by_exact[(name, version, kind)] = len(patched_norm)

    # Filter ONLY active matches (never include report["ignored"]).
    raw_matches = raw_report.get("matches") or []
    seen_matches: set[tuple[str, str, str, str]] = set()
    active_matches: list[dict] = []

    for m in raw_matches:
        if not isinstance(m, dict):
            continue
        cve_id = normalize_cve_id(m.get("cve_id"))
        pkg_name = str(m.get("package") or "").strip()
        pkg_ver = str(m.get("version") or "").strip()
        pkg_kind = str(m.get("kind") or "").strip()
        if not cve_id or not pkg_name:
            continue

        # Defensively drop matches carrying an ignore reason or listed in patched/ignored metadata.
        ignore_reason = m.get("ignore_reason")
        if isinstance(ignore_reason, str) and ignore_reason.strip():
            continue
        if cve_id in suppressed_by_pkg_ver.get((pkg_name, pkg_ver), set()):
            continue

        dedup_key = (cve_id, pkg_name, pkg_ver, pkg_kind)
        if dedup_key in seen_matches:
            continue
        seen_matches.add(dedup_key)

        severity = normalize_severity(m.get("severity"))
        try:
            score = round(float(m.get("score") or 0.0), 1)
        except (TypeError, ValueError):
            score = 0.0

        recipe_path = (
            recipe_by_exact.get((pkg_name, pkg_ver, pkg_kind))
            or recipe_by_name_ver.get((pkg_name, pkg_ver))
            or recipe_by_name_kind.get((pkg_name, pkg_kind))
            or recipe_by_name.get(pkg_name)
            or ""
        )

        refs_raw = m.get("references") or []
        references = [
            str(r).strip()
            for r in refs_raw
            if isinstance(r, str) and str(r).strip()
        ] if isinstance(refs_raw, list) else []

        active_matches.append(
            {
                "cve_id": cve_id,
                "severity": severity,
                "score": score,
                "package": pkg_name,
                "version": pkg_ver,
                "kind": pkg_kind or "binary",
                "affected_range": str(m.get("affected_range") or "").strip(),
                "date_published": str(m.get("date_published") or "").strip(),
                "matched_by": str(m.get("matched_by") or "").strip(),
                "matched_vendor": str(m.get("matched_vendor") or "").strip(),
                "matched_product": str(m.get("matched_product") or "").strip(),
                "summary": str(m.get("summary") or "").strip(),
                "references": references,
                "recipe_path": recipe_path,
            }
        )

    active_matches.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(item["severity"], 0),
            -item["score"],
            item["package"],
            item["version"],
            item["cve_id"],
        )
    )

    # Recompute severity summary from the filtered active matches.
    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "unknown": 0,
        "total": len(active_matches),
    }
    open_cve_by_exact: Counter[tuple[str, str, str]] = Counter()
    open_cve_by_name_ver: Counter[tuple[str, str]] = Counter()

    for m in active_matches:
        sev_key = m["severity"].lower()
        if sev_key in summary:
            summary[sev_key] += 1
        else:
            summary["unknown"] += 1
        open_cve_by_exact[(m["package"], m["version"], m["kind"])] += 1
        open_cve_by_name_ver[(m["package"], m["version"])] += 1

    # Transform packages.
    packages: list[dict] = []
    binary_unique: set[str] = set()
    source_unique: set[str] = set()
    binary_count = 0
    source_count = 0
    packages_with_open_cves = 0

    for p in raw_packages:
        name = str(p.get("name") or "").strip()
        version = str(p.get("version") or "").strip()
        kind = str(p.get("kind") or "binary").strip() or "binary"
        if not name:
            continue

        alias_map = p.get("aliases") or {}
        aliases = (
            sorted(str(k) for k, v in alias_map.items() if v == version)
            if isinstance(alias_map, dict)
            else []
        )
        features_raw = p.get("features") or []
        features = (
            sorted(str(f) for f in features_raw if isinstance(f, str) and f.strip())
            if isinstance(features_raw, list)
            else []
        )
        outputs_raw = p.get("outputs") or []
        outputs = (
            [str(o) for o in outputs_raw if isinstance(o, str) and o.strip()]
            if isinstance(outputs_raw, list)
            else []
        )
        recipe_path = normalize_recipe_path(p.get("file_path") or p.get("recipe_path"))

        exact_count = open_cve_by_exact.get((name, version, kind), 0)
        if exact_count == 0 and (name, version, "") in open_cve_by_exact:
            exact_count = open_cve_by_exact[(name, version, "")]
        if exact_count == 0 and open_cve_by_name_ver.get((name, version), 0) > 0:
            # Only fall back if there isn't another entry matching the exact kind.
            matching_exact = sum(
                1
                for other in raw_packages
                if str(other.get("name") or "").strip() == name
                and str(other.get("version") or "").strip() == version
            )
            if matching_exact == 1:
                exact_count = open_cve_by_name_ver[(name, version)]

        is_default = bool(p.get("default")) or version_counts[(name, kind)] == 1

        if kind == "source":
            source_count += 1
            source_unique.add(name)
        else:
            binary_count += 1
            binary_unique.add(name)

        if exact_count > 0:
            packages_with_open_cves += 1

        packages.append(
            {
                "name": name,
                "version": version,
                "kind": kind,
                "default": is_default,
                "aliases": aliases,
                "description": str(p.get("description") or "").strip(),
                "license": str(p.get("license") or "").strip(),
                "homepage": str(p.get("homepage") or "").strip(),
                "features": features,
                "outputs": outputs,
                "recipe_path": recipe_path,
                "patched_cve_count": patched_count_by_exact.get((name, version, kind), 0),
                "open_cve_count": exact_count,
            }
        )

    packages.sort(key=lambda item: (item["name"].lower(), item["name"], item["version"], item["kind"]))

    packages_doc = {
        "generated_at": gen_ts,
        "repository": clean_repo_url,
        "ref": ref,
        "commit": commit,
        "counts": {
            "binary": binary_count,
            "binary_unique": len(binary_unique),
            "source": source_count,
            "source_unique": len(source_unique),
            "total": len(packages),
            "packages_with_open_cves": packages_with_open_cves,
        },
        "packages": packages,
    }

    cves_doc = {
        "checked_at": checked_at,
        "repository": clean_repo_url,
        "ref": ref,
        "commit": commit,
        "packages_checked": int(raw_report.get("packages_checked") or len(packages)),
        "cves_scanned": int(raw_report.get("cves_scanned") or 0),
        "summary": summary,
        "matches": active_matches,
    }

    return packages_doc, cves_doc


def load_raw_packages(args: argparse.Namespace) -> list[dict]:
    if args.packages_json:
        data = json.loads(Path(args.packages_json).read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"{args.packages_json}: expected a JSON list")
        return data

    if not args.bomtree or not args.repo_dir:
        raise ValueError("--bomtree and --repo-dir are required unless --packages-json is provided")

    bomtree_bin = os.path.abspath(args.bomtree)
    repo_dir = os.path.abspath(args.repo_dir)
    res = run(
        [
            bomtree_bin,
            "cve-check",
            "--list-packages",
            "--include-sources=true",
            "--json",
            "--repo-dir",
            repo_dir,
        ],
        env=os.environ.copy(),
    )
    data = json.loads(res.stdout)
    if not isinstance(data, list):
        raise ValueError("unexpected JSON output from bomtree cve-check --list-packages")
    return data


def load_raw_cve_report(args: argparse.Namespace, package_count: int) -> dict:
    if args.skip_cves:
        return {
            "checked_at": utc_now_iso(),
            "packages_checked": package_count,
            "cves_scanned": 0,
            "matches": [],
        }

    if args.cve_report:
        data = json.loads(Path(args.cve_report).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{args.cve_report}: expected a JSON object")
        return data

    if not args.bomtree or not args.repo_dir:
        raise ValueError("--bomtree and --repo-dir are required unless --cve-report or --skip-cves is provided")

    bomtree_bin = os.path.abspath(args.bomtree)
    repo_dir = os.path.abspath(args.repo_dir)
    with tempfile.TemporaryDirectory(prefix="bomtree-cve-") as tmpdir:
        report_path = os.path.join(tmpdir, "cve-report.json")
        run(
            [
                bomtree_bin,
                "cve-check",
                "--repo-dir",
                repo_dir,
                "--json-out",
                report_path,
            ],
            env=os.environ.copy(),
        )
        data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("unexpected JSON output from bomtree cve-check --json-out")
        return data


def write_compact_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
    path.write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bomtree", default="", help="path to bomtree CLI binary")
    parser.add_argument("--repo-dir", default="", help="path to bomtree/bomtree checkout")
    parser.add_argument("--out-dir", default="site/data", help="output directory for JSON files")
    parser.add_argument(
        "--repo-url",
        default="https://github.com/bomtree/bomtree",
        help="canonical package repository web URL",
    )
    parser.add_argument("--ref", default="main", help="git ref used for recipe links")
    parser.add_argument("--commit", default="", help="commit SHA (defaults to git rev-parse HEAD)")
    parser.add_argument(
        "--cve-report",
        default="",
        help="reuse an existing bomtree cve-check --json-out file instead of scanning",
    )
    parser.add_argument(
        "--packages-json",
        default="",
        help="reuse an existing bomtree cve-check --list-packages --json file",
    )
    parser.add_argument(
        "--skip-cves",
        action="store_true",
        help="skip running CVE check and write an empty cves.json",
    )
    args = parser.parse_args(argv)

    try:
        raw_packages = load_raw_packages(args)
        raw_report = load_raw_cve_report(args, len(raw_packages))
    except Exception as exc:  # pragma: no cover - surfaced clearly to CLI callers
        sys.stderr.write(f"error: {exc}\n")
        return 1

    commit = args.commit.strip()
    if not commit and args.repo_dir:
        commit = detect_commit(os.path.abspath(args.repo_dir))
    if not commit:
        raw_commit = str(raw_report.get("commit_sha") or "").strip()
        if raw_commit and raw_commit != "working-tree":
            commit = raw_commit

    packages_doc, cves_doc = build_datasets(
        raw_packages,
        raw_report,
        repo_url=args.repo_url,
        ref=args.ref,
        commit=commit,
    )

    out_dir = Path(args.out_dir)
    packages_path = out_dir / "packages.json"
    cves_path = out_dir / "cves.json"
    write_compact_json(packages_path, packages_doc)
    write_compact_json(cves_path, cves_doc)

    counts = packages_doc["counts"]
    summary = cves_doc["summary"]
    print(
        f"Wrote {packages_path} ({counts['binary']} binary / {counts['source']} source entries, "
        f"{counts['packages_with_open_cves']} with open CVEs)"
    )
    print(
        f"Wrote {cves_path} ({summary['total']} active CVEs: "
        f"C={summary['critical']} H={summary['high']} M={summary['medium']} "
        f"L={summary['low']} U={summary['unknown']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
