# AI-agent config risk report

*Aggregate snapshot generated 2026-11-30 by `scripts/risk_report.py`.*

A reproducible, aggregate look at the **shape** of the AI-agent configuration surface across a pinned set of popular public repositories. This is a methodology demonstration, **not** an accusation or a ranking: the signals below are neutral, public inventory facts, and AigenGuard is a static review tool whose findings are review signals, not proven vulnerabilities.

## Responsible-disclosure stance

- Only aggregate and neutral inventory signals are published here; no per-repo vulnerability claims, no "worst offender" ranking.
- Secret values are never printed (AigenGuard redacts them).
- If a run ever surfaced a **real** leaked credential, we would disclose it privately to the maintainer first and never publish it here.
- Everything is reproducible: `python scripts/realworld_corpus.py` and `python scripts/risk_report.py` against the pinned commits in [`benchmarks/realworld/repos.json`](../benchmarks/realworld/repos.json).

## At a glance

- **Repositories scanned:** 5
- **Use at least one MCP server config:** 1/5
- **Use a detected agent framework:** 5/5
- **Contain shell/code-execution capability evidence:** 5/5
- **Prompt/instruction files in total:** 11
- **Secret-leak *findings* (heuristic):** 5 — of which **0 are confirmed real leaks**. The rest are false positives on real code (test fixtures, variable names, docstrings), hand-triaged in [`benchmarks/realworld/labels.json`](../benchmarks/realworld/labels.json). Treat the heuristic as a review signal, not a secret scanner.

## Per-repository inventory (neutral)

These are benign facts about what each project *uses* — not security problems. More MCP servers or capabilities is not "worse"; it is just a larger surface to review. Provider/framework/capability columns are **distinct** kinds detected (not per-file occurrences); prompts and MCP servers are file/server counts.

| Repository | Providers | Frameworks | Prompt files | MCP servers | Capability kinds |
| --- | ---: | ---: | ---: | ---: | ---: |
| `crewAIInc/crewAI-examples` | 2 | 4 | 0 | 0 | 4 |
| `langchain-ai/langgraph` | 2 | 6 | 1 | 0 | 6 |
| `modelcontextprotocol/python-sdk` | 4 | 2 | 3 | 0 | 5 |
| `modelcontextprotocol/servers` | 3 | 1 | 2 | 1 | 6 |
| `openai/openai-agents-python` | 6 | 2 | 5 | 0 | 7 |

## What AigenGuard looks at

Prompts, MCP server permissions, risky reachable capabilities, and AI/API credential context — statically, without executing or importing the scanned code. See the [threat model](threat-model.md), the [novelty examples](novelty.md), and the [real-world methodology](../benchmarks/realworld/README.md).

