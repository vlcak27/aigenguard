# AigenGuard

Local-first, zero-dependency pre-commit guard that statically reviews AI-agent
repositories for risky prompts, MCP permissions, and leaked AI/API keys — before
they land in git.

<!-- TODO(maintainer): this is a real static capture. For an animated version,
     export the committed cast to a GIF and swap the image below:
       agg docs/assets/demo.cast docs/assets/demo.gif   # github.com/asciinema/agg
     (or upload docs/assets/demo.cast to asciinema.org and embed the player).
     Regenerate the capture + cast with: python scripts/generate_assets.py -->
![AigenGuard installing a repo-local guard, then blocking a risky commit and explaining why, with the secret value redacted](docs/assets/blocked-commit.svg)

![CI](https://github.com/vlcak27/aigenguard/actions/workflows/ci.yml/badge.svg)
[![Precision Corpus](https://github.com/vlcak27/aigenguard/actions/workflows/precision-corpus.yml/badge.svg)](https://github.com/vlcak27/aigenguard/actions/workflows/precision-corpus.yml)
![Coverage](https://img.shields.io/badge/coverage-91%25-brightgreen)
![PyPI](https://img.shields.io/pypi/v/aigenguard)
![Python](https://img.shields.io/pypi/pyversions/aigenguard)
![License](https://img.shields.io/badge/license-MIT-blue)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/vlcak27/aigenguard/badge)](https://securityscorecards.dev/viewer/?uri=github.com/vlcak27/aigenguard)

**Try it now** (no install): `uvx aigenguard scan . --pretty` — or add a one-line
[pre-commit hook or GitHub Action](#three-ways-to-adopt-each-30-seconds-no-lock-in).
Zero runtime dependencies, static-only (it never runs your code).

**Proof, not promises:** 0 false positives / 0 false negatives on an 18-fixture
synthetic corpus, and a measured **357 → 5** false-positive reduction on 5 real
public AI-agent repos after honest triage (details below).

## Why this exists

AI agents now ship with prompt files, tool permissions, and MCP server configs
that grant real capabilities — shell, filesystem, cloud, database — and they
reference AI/API keys that leak like any other secret. In 2025–2026 that surface
became a genuine supply-chain risk: a prompt tweak, a widened MCP permission, or
a committed key can hand an agent far more power than a reviewer notices in a
diff. AigenGuard makes those changes legible in the normal commit workflow,
before they land — and it reviews that code **statically, without ever running
it** (see the [threat model](docs/threat-model.md)).

**Two honest accuracy signals — measured, not claimed.**

> **Synthetic regression corpus (detector stability).** On a labelled,
> self-authored **18-fixture** corpus (10 benign, 8 risky), AigenGuard catches
> **8/8 risky fixtures** at the expected severity with **0 false-positive
> blocking findings**. This is a small, synthetic regression gate — not broad
> coverage, and not a real-world accuracy estimate. Reproduce:
> `python scripts/precision_corpus.py`.
> [Methodology →](docs/precision.md#corpus-results)

> **Real-world sampled run (false-positive reality).** Static-scanning **5
> pinned real public AI-agent repos** (MCP servers, CrewAI examples, LangGraph,
> OpenAI Agents SDK, MCP Python SDK) found **0 real credential leaks** — and
> exposed that the secret-leak heuristic was very noisy: **357** findings, a
> 62-finding hand-triaged sample **~100% false positives**. Tightening the
> detectors cut that to **5** (4 residual false positives in test
> fixtures/docstrings, 1 correctly flagged but *public* key). We report this
> openly: secret-leak findings are review signals, not a secret scanner.
> Reproduce: `python scripts/realworld_corpus.py`.
> [Methodology and triage →](benchmarks/realworld/README.md)

## 60-second quickstart

```bash
pip install aigenguard
git clone https://github.com/vlcak27/aigenguard
cd aigenguard

# Statically review a deliberately risky bundled example.
# Nothing in the example is executed, imported, or sent anywhere.
aigenguard guard examples/mcp-risky-agent \
  --policy examples/policies/strict-aigenguard.toml --mode advisory
```

You immediately get real review signals — high-risk MCP servers, risky
reachable capabilities, and a redacted AI-key leak — each with a `Why` and a
`Fix`. Point AigenGuard at your own repo with `aigenguard activate`, and the
same checks run on every `git commit` — that is exactly the capture at the top
of this README (a real `activate` → blocked `git commit` → findings preview,
regenerated with `python scripts/generate_assets.py`).

AigenGuard installs a repo-local pre-commit guard and produces deterministic
static review signals for code, prompts, MCP config, policy gaps, and AI/API
credential context. See [what it catches that Semgrep/Gitleaks/SAST do
not](docs/novelty.md), with worked examples, and how it relates to those tools
in the [comparison](docs/comparison.md).

This is the **1.0.0** release line. AigenGuard is
[published on PyPI](https://pypi.org/project/aigenguard/); `pip install aigenguard`
installs the latest release. New here? Follow the
[install → finding → fix walkthrough](docs/demo-workflow.md#configuration-review-in-five-minutes)
using the published package and a disposable demo. It is intended for developers
reviewing supported MCP configuration in Git; it does not verify runtime access.

## Three ways to adopt (each ~30 seconds, no lock-in)

AigenGuard never executes or imports your code in any of these.

**1. Run it with no install** — via [uv](https://docs.astral.sh/uv/) or
[pipx](https://pipx.pypa.io/):

```bash
uvx aigenguard scan . --pretty          # or: pipx run aigenguard scan . --pretty
```

**2. Pre-commit framework** — first create and commit a policy (one time), then
add the hook:

```bash
uvx aigenguard scan . --suggest-policy aigenguard.toml   # review, then:
git add aigenguard.toml
```

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/vlcak27/aigenguard
    rev: v1.0.0
    hooks:
      - id: aigenguard
```

Run `pre-commit install`. The hook scans the staged commit against
`aigenguard.toml`, blocks commits that violate it, and writes no files.

**3. GitHub Actions** — six lines in `.github/workflows/aigenguard.yml`:

```yaml
name: AigenGuard
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: vlcak27/aigenguard@v1.0.0
```

Add `with: { pr-comment: true }` (and `permissions: pull-requests: write`) to
post the review as a PR comment that updates in place. See the
[full Action options](docs/github-action.md) and the
[Marketplace publishing checklist](docs/marketplace-publish.md).

**Also available:** [Docker](docs/docker.md)
(`docker run --rm -v "$PWD:/repo:ro" ghcr.io/vlcak27/aigenguard scan /repo --pretty`)
and [Homebrew](docs/homebrew.md) (`brew install vlcak27/aigenguard/aigenguard`).

Running AigenGuard? Show the
[![Guarded by AigenGuard](https://img.shields.io/badge/guarded%20by-AigenGuard-3fb950)](docs/badge.md)
badge (honest use only — see [docs/badge.md](docs/badge.md)).

> **Versions.** `uvx aigenguard` runs the latest build published to
> [PyPI](https://pypi.org/project/aigenguard/) today. The pinned `v1.0.0` in the
> pre-commit and Action examples is the release that first ships the pre-commit
> hook; publishing it (tag + PyPI + Marketplace) is a maintainer step tracked in
> [docs/marketplace-publish.md](docs/marketplace-publish.md).

## Primary Workflow

```bash
pip install aigenguard
cd my-agent-repo
aigenguard activate
# Inspect the generated/reused policy before staging it.
git add aigenguard.toml
git commit
```

`aigenguard activate` creates or reuses `aigenguard.toml` and installs the local
pre-commit guard. If activation reuses `agentbom.toml`, stage that file instead.
After that, commits run the static guard locally.

## Example Blocked Change

```text
AigenGuard blocked this commit

CRITICAL Possible OpenAI API key value
.env:1
Why: likely credential value found in a committed file.
Fix: remove the key, rotate it, and keep secrets in environment variables or a secret manager.
Secret value redacted.
```

The local guard can allow, confirm, or block commits based on configured policy.
Static findings are review signals, not exploit proof.

## Local-First Trust Model

- Static scans run locally and work offline.
- Static scans do not execute scanned code or import scanned modules.
- Static scans do not execute MCP servers or contact networks.
- Secret values are redacted and must not be printed or stored.

## Review configuration changes

Review what an MCP or policy change newly permits:

```bash
aigenguard review --base HEAD --staged --fail-on high
```

The offline demo changing a configured filesystem root from `/workspace/project`
to `/` produces:

```text
AigenGuard review: complete; 1 change/review finding(s).
HIGH mcp.filesystem_scope [expanded] .mcp.json /mcpServers/files/args
```

JSON/Markdown reports explain safe before/after values, policy weakening, and
candidate violations of the original policy. This is configured access, not proof
of runtime reachability. Existing hooks are unchanged. See
[coverage, exit codes, offline demo, and the maintained PR workflow](docs/config-review.md).
Try the [offline demo and fix](docs/demo-workflow.md#configuration-review-in-five-minutes)
(designed for five minutes; not measured with users). For risk versus incomplete input and the
independent labelled corpus, see [review evaluation and pilot guide](docs/review-evaluation.md).

## AgentBOM Compatibility

AgentBOM is now AigenGuard. The `agentbom` CLI and `agentbom.toml` remain supported during migration. New projects should use `aigenguard` and `aigenguard.toml`.

Policy discovery uses this order:

1. An explicit `--policy` path.
2. `aigenguard.toml` when present.
3. `agentbom.toml` as a compatibility fallback.

Compatibility remains for existing automation:

- `agentbom` CLI alias
- `agentbom` Python import aliases
- `agentbom.toml` fallback
- `agentbom.*` report filenames
- `.agentbom/` runtime artifacts
- `AGENTBOM_SKIP_HOOK` hook bypass alias

## Recommended Workflow

`aigenguard activate` creates or reuses `aigenguard.toml` and installs a
repo-local pre-commit guard. Existing `agentbom.toml` files are reused as a
compatibility fallback. The default mode is `confirm`: passing commits print
`AigenGuard OK`, and the guard asks before committing when policy violations are
found. Activation only affects this local clone and does not overwrite an
existing policy unless `--force` is passed.

```bash
aigenguard status
aigenguard scan . --policy aigenguard.toml --html --open
```

Activation presets:

- `safe`: default, good for normal use.
- `audit`: observe without blocking.
- `strict`: stronger policy for sensitive repos.

`aigenguard activate --strict` remains available as an alias for
`aigenguard activate --preset strict`.

## Policy Review

Policy review is advisory by default:

```bash
aigenguard scan . --policy aigenguard.toml --pretty
```

Make policy violations fail a scan only when you opt in:

```bash
aigenguard scan . --policy aigenguard.toml --enforce-policy
```

The HTML report includes a Policy Workbench for generating and refining
`aigenguard.toml` from detected providers, models, frameworks, reachable
capabilities, MCP servers, secret references, and policy gaps.

See [policy docs](docs/policy.md) for policy format, rollout, local guard
modes, and bypass behavior.

## Local Guard

Install a repo-local pre-commit guard:

```bash
aigenguard activate
```

Modes:

- `advisory` allows commits and warns on policy violations.
- `confirm` asks before committing when violations exist.
- `enforce` blocks commits when violations exist.

The hook scans the **complete staged snapshot**, using the staged policy, so
partial staging and staged deletions match the commit. Stage the policy with
`git add aigenguard.toml` (or your selected policy path) before committing.
Manual `aigenguard scan .` still inspects the working directory.

The hook uses Git's effective hook path, normally `.git/hooks/pre-commit`.
Repository-contained `core.hooksPath` directories are supported; external paths
and symlink hook paths are rejected. Reinstall an existing hook with
`aigenguard install-hook` to enable staged behavior while preserving the installed
mode, policy, and executable. Upgrading the Python package alone does not update
existing hooks. Run `aigenguard status` before and after reinstalling; see the
[upgrade procedure](docs/policy.md#upgrading-an-existing-installation).
Disable it with:

```bash
aigenguard deactivate
```

Troubleshooting prompt or PATH issues: [troubleshooting](docs/troubleshooting.md).

## Optional runtime evidence

`aigenguard run` intentionally executes a configured or autodetected command.
This experimental, Python-focused RunBOM workflow is separate from static scan,
review and pre-commit. It is neither a sandbox nor runtime policy enforcement.
See [RunBOM](docs/runbom.md) for instrumentation and `.agentbom/` artifacts.

## What It Finds

| Area | Examples |
| --- | --- |
| Providers and models | OpenAI, Anthropic, Gemini, Ollama, OpenRouter, GPT/o-series, Claude, Gemini, Llama, Mistral, Qwen, Grok, Cohere, Perplexity |
| Frameworks | LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen/AG2, Semantic Kernel, Pydantic AI, OpenAI Agents SDK, Mastra, Vercel AI SDK, LiteLLM |
| Prompts | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `copilot-instructions.md`, `.cursorrules`, `.clinerules`, `.windsurfrules`, `prompts/*.md`, prompt YAML |
| MCP | `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, Cursor/Claude MCP config paths |
| Capabilities | shell, code execution, network, database, cloud, MCP tool invocation |
| Secret references | credential names such as `OPENAI_API_KEY`, never values |
| Secret leak findings | likely AI/API credential values, always redacted |
| Policy gaps | prompt files, MCP config, shell/cloud access without policy documentation |

Findings include source paths, confidence, reviewer-facing rationale, and
mitigation signals where static evidence is available.

## Reports

![AigenGuard HTML report for the bundled mcp-risky-agent example, showing repository risk, component counts, and findings](docs/assets/html-report.png)

Generate review artifacts:

```bash
aigenguard scan . --output-dir aigenguard-report --html --mermaid --sarif --pretty
```

Diff-aware scans compare the current report with a baseline JSON report:

```bash
aigenguard scan . --baseline agentbom-baseline.json --fail-on-new high --sarif --html --pretty
```

`--fail-on-new` accepts `low`, `medium`, `high`, or `critical`.

See the [report guide](docs/report-guide.md) for field definitions and reviewer
workflow.

Report filenames remain `agentbom.json`, `agentbom.md`, `agentbom.html`,
`agentbom.mmd`, `agentbom.sarif`, and `agentbom.cdx.json` for compatibility
with existing automation. RunBOM artifacts also remain under `.agentbom/`.

## GitHub Action

For MCP/policy deltas use the [maintained PR review workflow](examples/config-review/github-actions.yml).
For full working-tree inventory use the existing scan Action:

```yaml
name: AigenGuard

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run AigenGuard
        uses: vlcak27/aigenguard@v1.0.0
        with:
          path: .
          fail-on: none
          sarif-upload: false
          html: true
          output-dir: aigenguard-report

      - name: Upload AigenGuard reports
        uses: actions/upload-artifact@v4
        with:
          name: aigenguard-report
          path: aigenguard-report/
```

Enable SARIF upload only when you want GitHub code scanning alerts:

```yaml
permissions:
  contents: read
  security-events: write
```

More details: [GitHub Action docs](docs/github-action.md).

New workflows should use `vlcak27/aigenguard@...`. Existing workflows that use
`vlcak27/agentbom@...` need the old action repository and tag to remain
available; do not rely on repository redirects alone for action compatibility.

## Security Model

Static scan and local guard:

- `aigenguard scan` and the local guard are static-only
- does not execute scanned code
- does not import scanned modules
- does not execute MCP servers
- does not contact networks during scanning
- skips files larger than 1 MB
- skips binary-looking files
- does not follow symlink loops
- records secret references by name and likely credential leaks with redacted
  metadata only, never secret values
- works offline and emits deterministic output for the same input repository

RunBOM:

- optional
- intentionally executes the configured or autodetected command
- records best-effort Python runtime evidence
- prints a human-readable terminal summary
- writes JSON artifacts under `.agentbom/`
- never records secret values
- not a sandbox
- no policy enforcement yet

## Limitations

- Findings are review signals, not exploit verification.
- Reachability is inferred from nearby static evidence, not runtime traces.
- False positives and missed detections are possible.
- AigenGuard is AI-agent focused. Use SAST for language-specific vulnerability
  patterns and SBOM tools for package inventory.
- AI/API credential leak checks are focused review signals and are not a
  replacement for full secret scanners such as Gitleaks or TruffleHog.
- Dependency parsing is deterministic and limited, not a full lockfile solver.
- AigenGuard is not an SBOM, SPDX, or CycloneDX replacement.

## Development

```bash
pip install -e ".[dev]"
make check
```

`make check` is the single green-path command. It runs, matching CI:

- `ruff` lint (pinned, explicit `E4`/`E7`/`E9`/`F` rule set)
- `mypy` static type checking (most modules strict; a small engine backlog is
  documented in `pyproject.toml` and `CONTRIBUTING.md`)
- the test suite under `coverage`, which fails below the floor in
  `pyproject.toml` (currently ~91% statement coverage)
- the static [precision corpus](docs/precision.md#corpus-results)

Run any stage on its own with `make lint`, `make typecheck`, `make test`,
`make coverage`, or `make precision`.

Useful docs:

- [CHANGELOG.md](CHANGELOG.md)
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [SECURITY.md](SECURITY.md)
- [ARCHITECTURE.md](ARCHITECTURE.md)
- [Precision (synthetic corpus)](docs/precision.md)
- [Real-world validation](benchmarks/realworld/README.md)
- [Novelty: vs Semgrep/Gitleaks/SAST](docs/novelty.md)
- [Threat model](docs/threat-model.md)
- [Adversarial robustness (fuzzing)](docs/robustness.md)
- [Detection coverage & evasion matrix](docs/evasion.md)
- [Supply-chain security (of AigenGuard itself)](docs/supply-chain.md)
- [Comparison](docs/comparison.md)
- [Agent risk taxonomy](docs/agent-risk-taxonomy.md)
- [Troubleshooting](docs/troubleshooting.md)
- [RunBOM](docs/runbom.md)
- [AI-agent config risk report](docs/risk-report.md) (regenerated monthly)
- Install: [Docker](docs/docker.md) · [Homebrew](docs/homebrew.md) · [badge](docs/badge.md)
- Maintainer: [Marketplace](docs/marketplace-publish.md) · [repo setup](docs/repo-setup.md) · [SEO](docs/seo.md) · [outreach kit](outreach/README.md)

## Community

AigenGuard is young and actively looking for real-world feedback — especially
false positives and missed detections.

- **Found a false positive or a miss?** That's the most valuable thing you can
  report. Open an issue; we add real cases to the
  [real-world corpus](benchmarks/realworld/README.md).
- **Want to contribute?** Start with a
  [good first issue](docs/good-first-issues.md) and the
  [contributing guide](CONTRIBUTING.md) (dev loop, how to add a fixture or a
  real-repo label).
- **Questions or ideas?** Use GitHub Discussions (maintainers: enable it under
  Settings → Features; see [repo setup](docs/repo-setup.md)).
