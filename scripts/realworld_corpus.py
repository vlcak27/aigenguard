#!/usr/bin/env python3
"""Static-scan a pinned set of real public AI-agent repositories.

Reproducible real-world validation for AigenGuard, kept separate from the
synthetic precision corpus. For each repository in
``benchmarks/realworld/repos.json`` this harness:

  1. fetches exactly the pinned commit (shallow, no history);
  2. runs AigenGuard's static scanner over the checkout -- never executing,
     importing, or networking into the scanned code (the normal trust boundary);
  3. aggregates findings by type and severity; and
  4. scores AigenGuard against the manually triaged labels in
     ``benchmarks/realworld/labels.json``.

Usage:

    python scripts/realworld_corpus.py                      # fetch, scan, score
    python scripts/realworld_corpus.py --json results.json  # also write results
    python scripts/realworld_corpus.py --dump-findings t.json  # triage worksheet
    python scripts/realworld_corpus.py --repos-dir .cache    # cache checkouts

Network is required to fetch the repositories. When a fetch fails (offline or a
rate limit) the repository is reported as ``unavailable`` and the run continues,
so this can run as a non-blocking CI job. Scanning itself is fully offline.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

MANIFEST = ROOT / "benchmarks" / "realworld" / "repos.json"
LABELS = ROOT / "benchmarks" / "realworld" / "labels.json"

# Finding types with a falsifiable per-finding claim that we triage for
# precision. Inventory signals (capabilities, MCP servers, providers) are
# reported as volume but are not scored as true/false here: "a subprocess call
# exists" is true by construction, not a precision claim.
TRIAGE_TYPE = "secret_leak"
VALID_VERDICTS = {"true_positive", "false_positive", "needs_context"}


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def fetch_commit(url: str, commit: str, dest: Path) -> bool:
    """Fetch exactly one pinned commit into ``dest``; no history, no execution."""
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    dest.mkdir(parents=True, exist_ok=True)

    def git(*args: str) -> int:
        return subprocess.run(
            ["git", "-C", str(dest), *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        ).returncode

    try:
        if git("init", "-q") != 0:
            return False
        git("remote", "remove", "origin")
        if git("remote", "add", "origin", url) != 0:
            return False
        if git("fetch", "--depth", "1", "--no-tags", "origin", commit) != 0:
            return False
        return git("checkout", "-q", "FETCH_HEAD") == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def scan_repo(path: Path) -> dict[str, object]:
    from aigenguard.scanner import scan_path

    return scan_path(path)


def _list(bom: dict[str, object], key: str) -> list[dict[str, Any]]:
    value = bom.get(key, [])
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def triage_findings(repo: str, bom: dict[str, object]) -> list[dict[str, Any]]:
    """Flatten the per-finding, falsifiable findings (secret leaks) for labeling."""
    findings = []
    for item in _list(bom, "secret_leak_findings"):
        findings.append(
            {
                "repo": repo,
                "type": TRIAGE_TYPE,
                "path": str(item.get("path", "")),
                "line": item.get("line"),
                "category": str(item.get("category", "")),
                "provider": str(item.get("provider", "")),
                "severity": str(item.get("severity", "")),
                "confidence": str(item.get("confidence", "")),
            }
        )
    return findings


def severity_counts(items: list[dict[str, Any]], key: str = "severity") -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        value = str(item.get(key, "none"))
        counts[value] = counts.get(value, 0) + 1
    return counts


def summarize_repo(repo: str, bom: dict[str, object]) -> dict[str, Any]:
    risk = bom.get("repository_risk")
    risk_severity = risk.get("severity") if isinstance(risk, dict) else None
    return {
        "repo": repo,
        "risk_severity": risk_severity,
        "counts": {
            key: len(_list(bom, key))
            for key in (
                "providers",
                "models",
                "frameworks",
                "mcp_servers",
                "prompts",
                "capabilities",
                "reachable_capabilities",
                "secret_references",
                "secret_leak_findings",
                "risks",
            )
        },
        "secret_leak_by_category": severity_counts(
            _list(bom, "secret_leak_findings"), key="category"
        ),
    }


def _finding_key(entry: dict[str, Any]) -> tuple[str, str, str, object]:
    return (str(entry["repo"]), str(entry["type"]), str(entry["path"]), entry.get("line"))


def score_against_labels(
    labels: list[dict[str, Any]], findings: list[dict[str, Any]], scanned_repos: set[str]
) -> dict[str, Any]:
    live = {_finding_key(f): f for f in findings}
    verdicts = {"true_positive": 0, "false_positive": 0, "needs_context": 0}
    stale: list[dict[str, Any]] = []

    for label in labels:
        if label["repo"] not in scanned_repos:
            continue  # repo not fetched this run; cannot confirm
        key = _finding_key(label)
        if key not in live:
            stale.append(label)
            continue
        verdict = label["verdict"]
        if verdict in verdicts:
            verdicts[verdict] += 1

    decided = verdicts["true_positive"] + verdicts["false_positive"]
    precision = verdicts["true_positive"] / decided if decided else None
    fp_rate = verdicts["false_positive"] / decided if decided else None
    return {
        "labeled": sum(verdicts.values()),
        "true_positive": verdicts["true_positive"],
        "false_positive": verdicts["false_positive"],
        "needs_context": verdicts["needs_context"],
        "precision": precision,
        "false_positive_rate": fp_rate,
        "stale_labels": stale,
    }


def read_source_line(repo_dir: Path, rel_path: str, line: object) -> str:
    try:
        number = int(line)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return ""
    try:
        with (repo_dir / rel_path).open(encoding="utf-8", errors="replace") as handle:
            for index, text in enumerate(handle, start=1):
                if index == number:
                    return text.rstrip("\n")[:200]
    except OSError:
        return ""
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", dest="json_path", type=Path, default=None)
    parser.add_argument("--dump-findings", dest="dump_path", type=Path, default=None)
    parser.add_argument("--repos-dir", dest="repos_dir", type=Path, default=None)
    args = parser.parse_args()

    manifest = load_json(MANIFEST)
    labels = load_json(LABELS) if LABELS.is_file() else []

    summaries: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    dump_rows: list[dict[str, Any]] = []
    unavailable: list[str] = []
    scanned: set[str] = set()

    base_tmp = tempfile.TemporaryDirectory(prefix="aigenguard-realworld-")
    try:
        for entry in manifest:
            name = entry["name"]
            if args.repos_dir is not None:
                dest = args.repos_dir / name.replace("/", "__")
                already = (dest / ".git").is_dir()
            else:
                dest = Path(base_tmp.name) / name.replace("/", "__")
                already = False
            print(f"-> {name} @ {entry['commit'][:12]}", flush=True)
            if not already and not fetch_commit(entry["url"], entry["commit"], dest):
                print("   unavailable (fetch failed); skipping", flush=True)
                unavailable.append(name)
                continue
            bom = scan_repo(dest)
            scanned.add(name)
            summaries.append(summarize_repo(name, bom))
            findings = triage_findings(name, bom)
            all_findings.extend(findings)
            if args.dump_path is not None:
                for finding in findings:
                    dump_rows.append(
                        {**finding, "source_line": read_source_line(dest, finding["path"], finding["line"])}
                    )
    finally:
        base_tmp.cleanup()

    score = score_against_labels(labels, all_findings, scanned)
    _print_report(summaries, all_findings, score, unavailable)

    results = {
        "scanned": sorted(scanned),
        "unavailable": unavailable,
        "repo_summaries": summaries,
        "triage_candidate_findings": len(all_findings),
        "label_score": {k: v for k, v in score.items() if k != "stale_labels"},
    }
    if args.json_path is not None:
        args.json_path.parent.mkdir(parents=True, exist_ok=True)
        args.json_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"\nWrote {args.json_path}")
    if args.dump_path is not None:
        args.dump_path.parent.mkdir(parents=True, exist_ok=True)
        args.dump_path.write_text(json.dumps(dump_rows, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Wrote {args.dump_path} ({len(dump_rows)} findings for triage)")

    if score["stale_labels"]:
        print("\nLABEL DRIFT: these committed labels no longer match a live finding:")
        for label in score["stale_labels"]:
            print(f"  - {label['repo']} {label['path']}:{label.get('line')}")
        return 1
    return 0


def _print_report(
    summaries: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    score: dict[str, Any],
    unavailable: list[str],
) -> None:
    print("\nReal-world static scan (pinned public AI-agent repositories)")
    print("=" * 62)
    for summary in summaries:
        counts = summary["counts"]
        print(
            f"{summary['repo']:<36} risk={str(summary['risk_severity']):<8} "
            f"leaks={counts['secret_leak_findings']:<3} caps={counts['capabilities']:<4} "
            f"mcp={counts['mcp_servers']:<3} prompts={counts['prompts']}"
        )
    if unavailable:
        print(f"\nUnavailable this run (not scored): {', '.join(unavailable)}")

    print("\nSecret-leak findings triaged against committed labels")
    print("-" * 62)

    def pct(value: object) -> str:
        return "n/a" if value is None else f"{float(value) * 100:.1f}%"

    print(f"  total secret-leak findings surfaced: {len(findings)}")
    print(f"  labeled (triaged) sample:            {score['labeled']}")
    print(f"  true positives:                      {score['true_positive']}")
    print(f"  false positives:                     {score['false_positive']}")
    print(f"  needs context:                       {score['needs_context']}")
    print(f"  precision on decided labels:         {pct(score['precision'])}")
    print(f"  false-positive rate:                 {pct(score['false_positive_rate'])}")


if __name__ == "__main__":
    raise SystemExit(main())
