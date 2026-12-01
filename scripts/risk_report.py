#!/usr/bin/env python3
"""Generate the public, aggregate "AI-agent config risk report".

Re-scans the pinned real public AI-agent repos (the same corpus as
``realworld_corpus.py``) and writes ``docs/risk-report.md`` — an aggregate,
reproducible snapshot of the *shape* of the AI-agent configuration surface.

Responsible by construction:
  * It reports only aggregate and neutral **inventory** signals (does a repo use
    MCP? a framework? how many prompt files?) that are already public.
  * It never prints secret values (AigenGuard redacts them) and does not publish
    per-repo vulnerability accusations or rankings. "No shaming."
  * Secret-leak counts are shown with the hand-triage result from
    ``benchmarks/realworld/labels.json`` (they are overwhelmingly false
    positives; no real leaks were found).
  * If a future run surfaced a *real* credential leak, the responsible action is
    to disclose it privately to the maintainer first — not to publish it here.

Usage:
    python scripts/risk_report.py              # fetch, scan, write docs/risk-report.md
    python scripts/risk_report.py --check      # fail if the committed report is stale
"""

from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path
import sys

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import realworld_corpus as rw  # noqa: E402

ROOT = rw.ROOT
OUT = ROOT / "docs" / "risk-report.md"

CAP_SHELL = {"shell", "shell_execution"}
CAP_CODE = {"code_execution"}


def gather() -> tuple[list[dict], list[str]]:
    manifest = rw.load_json(rw.MANIFEST)
    summaries: list[dict] = []
    unavailable: list[str] = []
    import tempfile

    with tempfile.TemporaryDirectory(prefix="aigenguard-riskreport-") as tmp_name:
        tmp = Path(tmp_name)
        for entry in manifest:
            name = entry["name"]
            dest = tmp / name.replace("/", "__")
            if not rw.fetch_commit(entry["url"], entry["commit"], dest):
                unavailable.append(name)
                continue
            bom = rw.scan_repo(dest)
            summary = rw.summarize_repo(name, bom)
            summary["commit"] = entry["commit"]
            summary["capabilities_detail"] = _capability_kinds(bom)
            summary["distinct"] = {
                "providers": _distinct(bom, "providers", "name"),
                "frameworks": _distinct(bom, "frameworks", "name"),
                "capabilities": _distinct(bom, "capabilities", "name"),
            }
            summaries.append(summary)
    return summaries, unavailable


def _distinct(bom: dict, key: str, field: str) -> int:
    return len({str(item.get(field)) for item in rw._list(bom, key) if item.get(field)})


def _capability_kinds(bom: dict) -> dict[str, bool]:
    names = {str(item.get("name")) for item in rw._list(bom, "capabilities")}
    return {
        "shell_or_code": bool(names & (CAP_SHELL | CAP_CODE)),
        "mcp": bool(rw._list(bom, "mcp_servers")),
    }


def render(summaries: list[dict], unavailable: list[str]) -> str:
    labels = rw.load_json(rw.LABELS) if rw.LABELS.is_file() else []
    true_leaks = sum(1 for lab in labels if lab.get("verdict") == "true_positive")
    today = dt.date.today().isoformat()

    n = len(summaries)
    uses_mcp = sum(1 for s in summaries if s["counts"]["mcp_servers"] > 0)
    uses_fw = sum(1 for s in summaries if s["counts"]["frameworks"] > 0)
    has_shell = sum(1 for s in summaries if s["capabilities_detail"]["shell_or_code"])
    total_leak_findings = sum(s["counts"]["secret_leak_findings"] for s in summaries)
    total_prompts = sum(s["counts"]["prompts"] for s in summaries)

    lines: list[str] = []
    lines.append("# AI-agent config risk report")
    lines.append("")
    lines.append(f"*Aggregate snapshot generated {today} by `scripts/risk_report.py`.*")
    lines.append("")
    lines.append(
        "A reproducible, aggregate look at the **shape** of the AI-agent "
        "configuration surface across a pinned set of popular public repositories. "
        "This is a methodology demonstration, **not** an accusation or a ranking: "
        "the signals below are neutral, public inventory facts, and AigenGuard is a "
        "static review tool whose findings are review signals, not proven "
        "vulnerabilities."
    )
    lines.append("")
    lines.append("## Responsible-disclosure stance")
    lines.append("")
    lines.append(
        "- Only aggregate and neutral inventory signals are published here; no "
        "per-repo vulnerability claims, no \"worst offender\" ranking."
    )
    lines.append("- Secret values are never printed (AigenGuard redacts them).")
    lines.append(
        "- If a run ever surfaced a **real** leaked credential, we would disclose "
        "it privately to the maintainer first and never publish it here."
    )
    lines.append(
        "- Everything is reproducible: `python scripts/realworld_corpus.py` and "
        "`python scripts/risk_report.py` against the pinned commits in "
        "[`benchmarks/realworld/repos.json`](../benchmarks/realworld/repos.json)."
    )
    lines.append("")
    lines.append("## At a glance")
    lines.append("")
    lines.append(f"- **Repositories scanned:** {n}")
    lines.append(f"- **Use at least one MCP server config:** {uses_mcp}/{n}")
    lines.append(f"- **Use a detected agent framework:** {uses_fw}/{n}")
    lines.append(f"- **Contain shell/code-execution capability evidence:** {has_shell}/{n}")
    lines.append(f"- **Prompt/instruction files in total:** {total_prompts}")
    lines.append(
        f"- **Secret-leak *findings* (heuristic):** {total_leak_findings} — of which "
        f"**{true_leaks} are confirmed real leaks**. The rest are false positives on "
        "real code (test fixtures, variable names, docstrings), hand-triaged in "
        "[`benchmarks/realworld/labels.json`](../benchmarks/realworld/labels.json). "
        "Treat the heuristic as a review signal, not a secret scanner."
    )
    if unavailable:
        lines.append(f"- *Unavailable this run (not counted):* {', '.join(unavailable)}")
    lines.append("")
    lines.append("## Per-repository inventory (neutral)")
    lines.append("")
    lines.append(
        "These are benign facts about what each project *uses* — not security "
        "problems. More MCP servers or capabilities is not \"worse\"; it is just a "
        "larger surface to review. Provider/framework/capability columns are "
        "**distinct** kinds detected (not per-file occurrences); prompts and MCP "
        "servers are file/server counts."
    )
    lines.append("")
    lines.append(
        "| Repository | Providers | Frameworks | Prompt files | MCP servers "
        "| Capability kinds |"
    )
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    for s in sorted(summaries, key=lambda x: x["repo"]):
        c = s["counts"]
        d = s["distinct"]
        lines.append(
            f"| `{s['repo']}` | {d['providers']} | {d['frameworks']} | {c['prompts']} "
            f"| {c['mcp_servers']} | {d['capabilities']} |"
        )
    lines.append("")
    lines.append("## What AigenGuard looks at")
    lines.append("")
    lines.append(
        "Prompts, MCP server permissions, risky reachable capabilities, and AI/API "
        "credential context — statically, without executing or importing the "
        "scanned code. See the [threat model](threat-model.md), the "
        "[novelty examples](novelty.md), and the "
        "[real-world methodology](../benchmarks/realworld/README.md)."
    )
    lines.append("")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed report is stale")
    args = parser.parse_args()

    summaries, unavailable = gather()
    if not summaries:
        print("No repositories could be fetched; leaving the report unchanged.", file=sys.stderr)
        return 0  # non-blocking: a network failure must not fail the scheduled job

    content = render(summaries, unavailable)
    # The generated-on date changes daily; compare the body without it.
    def _body(text: str) -> str:
        return "\n".join(line for line in text.splitlines() if not line.startswith("*Aggregate snapshot generated"))

    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.is_file() else ""
        if _body(current) != _body(content):
            print("docs/risk-report.md is stale; run `python scripts/risk_report.py`.", file=sys.stderr)
            return 1
        print("docs/risk-report.md is up to date.")
        return 0

    OUT.write_text(content, encoding="utf-8")
    print(f"Wrote {OUT.relative_to(ROOT)} ({len(summaries)} repos).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
