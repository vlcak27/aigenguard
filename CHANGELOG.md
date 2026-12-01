# Changelog

All notable changes to AigenGuard, previously AgentBOM, are documented here.

## Unreleased

### Detection coverage and evasion

- Added `docs/evasion.md`: an honest matrix of what each detector catches
  reliably, what it catches weakly, and how it can be evaded (obfuscation,
  encoding, indirection), with a clear statement that AigenGuard is a review
  signal, not an enforcement boundary.
- Closed a cheap, no-false-positive evasion: recognize the well-known
  agent-instruction files `GEMINI.md`, `copilot-instructions.md`, `.cursorrules`,
  `.clinerules`, and `.windsurfrules` as prompt files (previously only
  `AGENTS.md`/`CLAUDE.md`), with a regression test.

### Adversarial robustness

- Added a fuzz/property suite (`tests/test_fuzz.py`, Hypothesis dev-dep) that
  asserts the scanner never crashes, hangs, executes/imports scanned code, or
  leaks a secret value on hostile input, and that the 1 MB / binary /
  symlink-loop limits hold. It runs as part of the normal test suite in CI.
- Fixed three denial-of-service vectors the suite found in untrusted input:
  a quadratic slowdown in secret-leak detection on lines with many
  credential-shaped tokens (now linear, plus a 200-finding-per-file cap); a
  `RecursionError` crash on deeply nested MCP JSON; and a `RecursionError` crash
  on deeply nested TOML policies (now a controlled `PolicyError`). Documented in
  `docs/robustness.md`.

### Supply-chain security (of AigenGuard itself)

- Pinned every GitHub Action (`uses:`) in every workflow and in `action.yml` to a
  full commit SHA with a `# vX` comment; added a policy and a grep check in
  `docs/supply-chain.md`.
- Added `.github/dependabot.yml` (github-actions, pip dev deps, docker) to keep
  the pins current.
- Added an OpenSSF Scorecard workflow (+ README badge) and a CodeQL workflow
  (`security-and-quality`) for the Python code.
- Release workflow now attests SLSA build provenance for the wheel/sdist
  (`actions/attest-build-provenance`, verifiable with `gh attestation verify`)
  and publishes a CycloneDX **self-SBOM** (`aigenguard-sbom.cdx.json`,
  dogfooding its own `--cyclonedx` output) as a release artifact.
- Documented all of the above with verification commands in
  `docs/supply-chain.md`; added an acknowledgement expectation to SECURITY.md.

### Adoption and discoverability

- Added a `Dockerfile` (zero-dep package + git, non-root) and a `docker.yml`
  workflow that publishes `ghcr.io/vlcak27/aigenguard` on release, plus
  `docs/docker.md`. Added `src/aigenguard/__main__.py` so `python -m aigenguard`
  works and the container entrypoint is robust.
- Added a Homebrew formula (`homebrew/aigenguard.rb`, zero resource stanzas since
  there are no runtime deps) and `docs/homebrew.md` tap checklist.
- Added `.pre-commit-hooks.yaml` so pre-commit-framework users can adopt
  AigenGuard in one `.pre-commit-config.yaml` entry. The hook runs
  `aigenguard guard --staged --mode enforce` against a committed
  `aigenguard.toml`, blocks violating commits, writes no files, and never
  executes or imports scanned code.
- Documented zero-install usage with `uvx aigenguard ...` / `pipx run
  aigenguard ...` and a six-line GitHub Actions snippet, in a new README "Three
  ways to adopt" section.
- Sharpened the Action `description` and added `docs/marketplace-publish.md`, a
  maintainer checklist for the PyPI release and the GitHub Actions Marketplace
  listing (including deleting the stale `v1`/`v1.0.1` tags that point at an old
  0.1.1 commit).
- Put the real blocked-commit capture at the very top of the README, added a
  coverage badge, and generated a reproducible asciinema cast
  (`docs/assets/demo.cast`, via `scripts/generate_assets.py`) with a documented
  one-command GIF export for the maintainer.
- Added a committed 1280x640 social-preview image (`docs/assets/og-image.png`,
  via `scripts/generate_og_image.py`) and `docs/repo-setup.md` (GitHub About
  text, Topics, and where to upload the social image).
- Added an honest, reproducible launch write-up built on the real 5-repo
  false-positive finding (`outreach/launch-post.md`), a `outreach/posting-checklist.md` (where
  and how a human shares it), and `docs/good-first-issues.md` (8 scoped
  contributor tasks with acceptance criteria), cross-linked from CONTRIBUTING.
- Broadened PyPI keywords and classifiers for discoverability (MCP, LLM/AI
  security, DevSecOps, SAST, supply-chain, pre-commit) without changing the
  project description.
- Added `outreach/list-submissions.md`: ready-to-send entries for real curated
  lists (awesome-mcp-security, awesome-llm-security, awesome-ai-security,
  awesome-devsecops, the pre-commit.com registry), each with the target repo,
  exact entry text, and a "verify before submitting" note. A human opens the PRs.
- Added a static, zero-dependency GitHub Pages landing page (`docs/index.html`
  + `docs/.nojekyll`) with the pitch, real demo, both honest accuracy figures,
  install options, and a comparison table, tuned (honestly) for queries like
  "MCP security scanner" and "AI agent pre-commit security". `docs/seo.md`
  records the target keywords, their placement, and how to enable Pages.
- Consolidated the outreach kit under `outreach/` (moved the launch write-up and
  posting checklist there) and added platform-specific, truthful, human-posted
  variants: Show HN, r/netsec (findings-framed), lobste.rs, a dev.to/Medium
  article wrapper with canonical URL, three LinkedIn/X posts, and meetup/
  conference CFP abstracts — all with an integrity preamble (disclose authorship,
  real numbers only, no fake engagement).

### Recurring risk-report engine and community

- Added `scripts/risk_report.py` and a monthly `risk-report.yml` workflow that
  re-scan the pinned public corpus and publish `docs/risk-report.md` — an
  aggregate, reproducible snapshot of the AI-agent config surface. Responsible by
  construction: aggregate/neutral public inventory only (distinct provider/
  framework/capability kinds, not per-file occurrences), no per-repo shaming, no
  secret values, and a documented stance to disclose any real leak privately
  first. The current snapshot finds 0 real credential leaks.
- Opened the README with a 10-second hook (a "try it now" line and a proof line)
  and added a Community section (report false positives, good first issues,
  Discussions). Documented enabling Discussions in `docs/repo-setup.md`.

### In-PR results and badge

- Added an opt-in `pr-comment` input to the GitHub Action: on `pull_request`
  events it posts (and updates in place, by marker) the generated Markdown report
  as a PR comment, using the workflow's own `GITHUB_TOKEN`. The scan stays
  static-only — only the already-generated report is posted; no new runtime
  dependency, and the fail-on step remains last. Documented in
  `docs/github-action.md`.
- Added a "Guarded by AigenGuard" badge (`docs/assets/guarded-by-aigenguard.svg`
  + shields snippet) and `docs/badge.md`, with an explicit honesty rule: only
  display it on repos that actually run AigenGuard.

### Real-world validation and detector precision

- Added a reproducible real-world validation corpus
  (`scripts/realworld_corpus.py`, `benchmarks/realworld/`) that static-scans a
  pinned set of real public AI-agent repositories (MCP servers, CrewAI examples,
  LangGraph, OpenAI Agents SDK, MCP Python SDK) — never executing or importing
  their code — and scores secret-leak findings against auditable hand-triaged
  labels. A non-blocking CI job re-runs it.
- The first real-world run exposed a severe false-positive problem: the
  secret-leak heuristics produced 357 findings across the five repositories, and
  a hand-triaged sample was almost entirely false positives (variable names like
  `token`/`secret`, dotted attribute access, env-var names, test fixtures, docs
  prose, and `your-api-key` placeholders) with no true credential leaks.
- Tightened `_looks_like_secret_value` so a generic match must look like an
  opaque credential: reject code-expression characters, SCREAMING_SNAKE
  environment-variable names, and single-case tokens with no digit (dictionary
  words, dotted code, placeholders). Provider-shaped keys and digit/mixed-case
  secrets are unchanged.
- Tightened the Cohere fallback (which has no distinctive key prefix) to require
  the ~40-character token to be assigned to a cohere-named field, instead of
  firing on any line that merely mentions "cohere".
- Suppressed `SyntaxWarning` from the static `ast.parse` of scanned Python so
  third-party code cannot spam the reviewer's terminal. Parsing remains static;
  scanned code is still never executed or imported.
- Together these cut the five-repo secret-leak findings from 357 to 5 (a 98.6%
  reduction) with no change to the synthetic precision corpus (still 18/18) or
  any existing test. The 5 survivors are triaged in `benchmarks/realworld/`: 4
  residual false positives (test fixtures and a docstring) and 1 correctly
  detected but *public* key; none are true credential leaks. Reported honestly —
  secret-leak findings remain review signals, not a secret-scanner replacement.

## v1.0.0

First production/stable release. 1.0 focuses on making AigenGuard's value
legible and its engineering maturity visible. It does not change the
static-only trust boundary, add runtime dependencies, or expand detectors.

### Identity and versioning

- Promoted to `Development Status :: 5 - Production/Stable` with a single
  canonical `1.0.0` version across packaging, CLI `--version`, SARIF
  `semanticVersion`, the GitHub Action examples, and documentation.
- Adopted one crisp product identity, used verbatim in the README and the
  package description: a local-first, zero-dependency pre-commit guard that
  statically reviews AI-agent repositories for risky prompts, MCP permissions,
  and leaked AI/API keys.
- Marked the original `SPEC.md` as the historical origin spec and removed stale
  `v0.1`/`0.9.0` version drift from forward-facing docs. Historical release and
  pilot records (`docs/release-0.9.0.md`, `docs/review-pilot.md`, prior
  changelog entries) are left intact.

### Proof of precision

- `scripts/precision_corpus.py` now computes and prints a reproducible precision
  summary (sample count, benign/risky split, false positives/negatives, and a
  by-severity breakdown of caught risky fixtures), with `--json` to emit the same
  metrics as a machine-readable artifact.
- Surfaced an honest headline near the top of the README: on the labelled
  18-fixture corpus (10 benign, 8 risky), AigenGuard catches 8/8 risky fixtures
  at the expected severity with 0 false-positive blocking findings — fixture-level
  precision and recall of 100%, with explicit small-corpus caveats and a
  methodology link.
- Locked those exact counts with `tests/test_static_precision_corpus.py` and
  surfaced the headline plus a JSON artifact in the Precision Corpus CI job, so
  the number is gated, not claimed.

### First-impression assets

- Replaced the hand-drawn placeholder SVGs with real evidence generated from the
  bundled `examples/mcp-risky-agent` example: a captured terminal transcript of
  `aigenguard activate`, a blocked `git commit`, and the advisory preview that
  explains it (Why/Fix with the secret value redacted), plus a screenshot of the
  generated HTML report.
- Added `scripts/generate_assets.py` to regenerate both assets reproducibly from
  the example and a synthetic, always-redacted key canary.
- Added a copy-paste-runnable "60-second quickstart" near the top of the README
  that reviews a bundled risky example and returns real findings with no setup.

### Engineering maturity

- Added `mypy` static type checking (dev-dep, pinned `2.3.1`, configured in
  `pyproject.toml`) wired into `make check` and CI. Most of the package is
  checked strictly (`check_untyped_defs`); a small, explicitly listed backlog of
  core engine modules that still thread dynamic `dict[str, object]` shapes is
  parsed but not yet gated. Annotated several modules to shrink that backlog
  without changing behavior; no blanket ignores.
- Added `coverage` reporting (dev-dep) to `make check` and CI with a real,
  gated floor in `[tool.coverage.report]` (statement coverage is ~91%).
- Made `make check` the single green-path command (lint, type check, tests with
  the coverage gate, and the precision corpus) and documented it in the README
  and CONTRIBUTING.
- Left the ruff rule set deliberately unchanged (explicit `E4`/`E7`/`E9`/`F`),
  per the project's lint-stability rule.

### Positioning

- Rewrote `docs/comparison.md` around a short "when to use which" table
  (AigenGuard vs SAST, secret scanners, MCP scanners, SBOM tools, runtime
  sandboxes) and linked it from the README.
- Led `docs/threat-model.md` with AigenGuard's own security posture — it reviews
  untrusted, even attacker-controlled, trees without executing them — since that
  is the core design point.
- Added a short "Why this exists" framing near the top of the README tying the
  tool to real 2025-2026 AI-agent supply-chain risk: prompts, MCP permissions,
  and leaked AI/API keys.

### Compatibility

- No change to the static trust boundary, the zero-runtime-dependency policy, or
  AgentBOM backward compatibility: the `agentbom` CLI alias, `agentbom.toml`
  fallback, `agentbom.*` report filenames, `.agentbom/` artifacts, the
  `src/agentbom/` import shim, and the `AGENTBOM_SKIP_HOOK` bypass alias all
  remain supported.

## v0.9.0

### Configuration review release

- Complete the existing PR review workflow with executable integration tests,
  separate Git preparation, grouped warning presentation and baseline onboarding.
  JSON retains complete evidence and identities; exits remain 0/1/2.
- Treat Action inputs as data and reject invalid enums/booleans. This fixes shell
  injection when an untrusted party can influence an input, and quoted-path errors.
- Reject unknown keys in static policy sections without echoing unknown names or
  values; `[runbom]` remains separate. Correct misspellings such as `deny_models`
  to `deny`. Static severity and threshold semantics are unchanged.
- Reuse the bounded raw-object reader in staged guard. See measured before/after
  results in `docs/release-0.9.0.md`.
- Upgrade existing hooks with `aigenguard install-hook`; package upgrades alone
  do not update hooks. All AgentBOM aliases and artifact names remain supported.
- No new runtime dependencies, detectors, services or runtime enforcement.


### Fixed

- Redact recognizable credentials in review environment names and all public
  scan display fields using the shared static-guard logic; preserve separate
  environment/server comparison identities so masked values do not hide changes.
- Distinguish baseline-policy occurrences by source and evidence, retain known
  secret-finding lines, and show concrete evaluator explanations/remediation.
  Review schema is now 1.1; consumers must rebaseline the corrected event IDs.
- Stream bounded raw Git blobs per snapshot after measured per-blob process
  overhead; preserve read-only snapshots, no filters/fetch, and size checks.

### Evaluation

- Add offline labelled review corpus, pinned provenance for three official
  structures, export/schema invariants, reproducible timing, and required CI.

- Added explicit offline `review --base ... --staged/--head ...` for MCP and TOML
  policy changes using immutable Git objects and the actual index. Existing
  hook behavior and modes are unchanged.
- MCP diffs now detect configuration changes under a stable server name, including
  the documented filesystem server's directory expansion, pin-to-floating package
  selection, endpoints, environment names, and opaque arguments requiring review.
- Review exposes effective policy weakening and independently evaluates candidate
  findings against the base policy. Missing/invalid/unsupported inputs are
  incomplete, not a clean result. JSON/Markdown review schema is versioned.
- Added a real-Git offline demo and a maintained CI workflow for 0.9.0;
  opaque arguments, environment values and URL credentials/query values are
  omitted from the new review output. No runtime execution or dependencies added.

## 0.8.5 development changes (included in 0.9.0; not separately published)

### Upgrade and Release Reliability

- Status distinguishes legacy, current, damaged, inactive, and foreign hooks.
  Legacy working-tree hooks warn with `aigenguard install-hook`; status never
  changes the hook or index. Current managed blocks have an explicit format version.
- Reinstalling a recognized hook preserves its mode, policy, and executable
  unless explicitly overridden. Repeated installs do not duplicate blocks or
  foreign shell content. Ambiguous/damaged settings require explicit review;
  incomplete or duplicate blocks are refused rather than silently discarded.
- Release validation checks the triggering commit with Ruff, the complete suite,
  precision corpus, wheel/sdist metadata and contents, and an isolated installed
  wheel smoke test of both CLI aliases, scans, and real Git commits. Tag/package
  versions must agree. The publishing job receives only verified artifacts and
  alone has PyPI trusted-publishing permissions; artifacts are not rebuilt there.
- Upgrading the Python package does not update existing hook scripts. Follow
  [the upgrade procedure](docs/policy.md#upgrading-an-existing-installation),
  including staging the intended policy before the first guarded commit.

### Security and Correctness

- Installed pre-commit hooks scan the complete staged Git tree and staged policy,
  including partial staging and deletions, without checkout filters or execution.
  Symlinks and submodules are not followed; missing, symlinked, or oversized staged
  policies fail closed. Manual directory scans retain working-tree behavior.
- RunBOM omits process arguments and lifecycle commands before the first JSONL
  write. Only recognized executable basenames are retained for risk classification.
  Commands resolve through PATH explicitly, including active Windows virtual environments.
- Policy rule files no longer count as model/provider/framework usage evidence;
  secret-value checks remain enabled. Static policy review accepts the separate
  `[runbom]` configuration written by activation.
- Hook installation, status, and removal use Git's effective hooks path. Custom
  paths inside the repository are supported; external or symlink paths are rejected.
  Combining shell hooks preserves foreign content and runs the guard before it.
- Added real Git commit and RunBOM instrumentation regressions. Pinned Ruff and
  its original rule set for reproducible lint; refreshed contributor instructions.

## v0.8.4

### Terminal Output

- Compact product-style CLI scan output.
- Blocked policy-enforced scan output is now limited to two concise lines:
  - `AigenGuard blocked this policy-enforced scan. 1 policy violation needs review.`
  - `Detailed report: open <output-dir>/agentbom.html`
- Pre-commit blocked output is now limited to two concise lines:
  - `AigenGuard blocked this commit. 1 policy violation needs review.`
  - `Detailed report: run with --html to create agentbom.html`
- Successful scan output now reports:
  - `AigenGuard scan completed. No blocking findings found.`
- Advisory scan output now reports:
  - `AigenGuard scan completed with review findings. No blocking enforcement enabled.`
- ANSI color is used for TTY terminal output.
- `NO_COLOR` is supported.
- `--no-color` is supported for `scan` and `guard`.

### Reports and Compatibility

- JSON, Markdown, HTML, and SARIF outputs do not include ANSI escape codes.
- Report filenames remain `agentbom.*`.
- AgentBOM compatibility is preserved.

## v0.8.3

### Documentation

- Documented static precision expectations and false-positive fixture coverage.
- Documented the confidence model and added regression coverage for confidence
  signals.
- Clarified the MCP boundary between inventory and reachable exposure signals.
- Kept wording explicit that AigenGuard does not prove runtime MCP
  reachability, policy safety, exploitability, hosted web reports, full secret
  scanner coverage, or full vulnerability scanning.

### Review Quality

- Added cross-output secret redaction regression coverage for JSON, Markdown,
  HTML, SARIF, CLI, and GitHub summary output.
- Fixed MCP URL credential redaction so credentials embedded in MCP server URLs
  are redacted in reports.
- Added `policy_status` review context for selected findings.
- Added optional SARIF `policy_status` properties when the status is
  unambiguous.
- Improved blocked enforcement output with:
  - `AigenGuard blocked this commit.`
  - a short Top reasons summary
  - a local HTML report pointer to `agentbom.html` when generated

### Compatibility

- AgentBOM compatibility is preserved.
- Report filenames remain `agentbom.*`.

## v0.8.2

### Documentation

- AigenGuard identity polish across the package README and project docs.
- README simplified around the primary workflow: install, activate, commit.
- Public 0.9 credibility roadmap added for positioning, trust, and evaluation work.
- New threat model, comparison, and agent-risk taxonomy docs.
- Docs and examples now prefer `aigenguard-report` as the report output
  directory while preserving existing report filenames.
- Local hook docs and behavior now use AigenGuard managed hook markers while
  preserving old AgentBOM hook marker compatibility.

### Compatibility

- The `agentbom` CLI alias remains available.
- The `agentbom` Python import compatibility path remains available.
- `agentbom.toml` remains supported as a compatibility fallback.
- `agentbom.*` report filenames remain unchanged.
- `.agentbom/` runtime artifacts remain unchanged.
- `AGENTBOM_SKIP_HOOK` remains accepted as a hook bypass alias.

## v0.8.1

### Migration

- AgentBOM is now AigenGuard.
- The `agentbom` CLI and `agentbom.toml` remain supported during migration.
- New projects should use `aigenguard` and `aigenguard.toml`.
- Policy discovery prefers an explicit `--policy` path, then
  `aigenguard.toml`, then the `agentbom.toml` compatibility fallback.
- The PyPI package and Python module are now `aigenguard`.
- The `agentbom` Python package remains as a compatibility import path.
- Report filenames and `.agentbom/` RunBOM artifact paths remain unchanged for
  compatibility with existing automation.

## v0.8.0

### Added

- Guard-first activation presets: `agentbom activate --preset audit`,
  `--preset safe`, and `--preset strict`.
- `safe` is now the default activation preset for newly created
  `agentbom.toml` files.
- Preset policy templates include explicit secret leak policy configuration
  and deterministic, offline AI/API credential leak detection.
- Reports now include `secret_leak_findings` with provider/category, severity,
  confidence, path, line, redacted evidence, and suggested action.

### Improved

- `agentbom activate` now prints the selected preset, guard mode, protected
  policy categories, and next commands for the local pre-commit workflow.
- `agentbom activate --strict` remains compatible as an alias for
  `agentbom activate --preset strict`.
- Local guard terminal output is clearer and uses colored status indicators
  when the terminal supports them.
- README and demo materials have been polished for the v0.8.0 workflow.

### Security Model

- Scanner and guard behavior remain offline-first and deterministic.
- AgentBOM never prints or stores matched secret values; leak findings are
  redacted in JSON, Markdown, HTML, SARIF, CLI output, and GitHub summaries.
- AI/API credential leak checks are not a replacement for full secret scanners
  such as Gitleaks or TruffleHog.
- No runtime dependency changes.

## v0.7.0

### Added

- GitHub Actions job summaries when `GITHUB_STEP_SUMMARY` is available.
- Expanded static model detection for modern OpenAI, Anthropic, Google Gemini,
  DeepSeek, Meta Llama, Mistral, Qwen, xAI Grok, Cohere Command R, and
  Perplexity Sonar identifiers.
- OpenRouter and LiteLLM-prefixed model support, preserving source evidence
  while normalizing the model name for reports and graphs.
- Expanded AI-agent framework detection for AutoGen/AG2, Claude Agent SDK,
  DSPy, Google ADK, Haystack, Instructor, LangServe, LiteLLM, Mastra, OpenAI
  Agents SDK, Pydantic AI, Semantic Kernel, and Vercel AI SDK.
- Deterministic dependency extraction from JavaScript, Rust, and Go manifests,
  including `package.json`, JavaScript lockfiles, `Cargo.toml`, and `go.mod`.

### Improved

- Clearer reachability rationale and mitigation signals for reviewer-facing
  JSON, Markdown, HTML, Mermaid, and SARIF output.
- Clearer Changes since baseline reporting for introduced, resolved, and
  unchanged findings.
- README and report-guide wording aligned around AgentBOM as a static security
  scanner for AI-agent repositories.

### Compatibility

- Output schema documentation now includes reachability mitigations and graph
  node types for prompts and reachable capability nodes.
- No runtime dependency changes.
- Scanner behavior remains offline and deterministic.

## v0.6.0

### Added

- MCP Security Analysis for AI agent attack-surface review.
- Safe JSON-only MCP config parsing for common files such as `mcp.json`,
  `.mcp.json`, `claude_desktop_config.json`, and nested Cursor/Claude paths.
- MCP server metadata extraction for server name, command, args, package or
  binary, transport, source file, confidence, risk categories, and rationale.
- MCP env handling that records variable names only, never values.
- MCP risk categories for filesystem access, shell/process execution,
  browser/network access, database access, cloud access, secrets/env access, and
  unknown/custom servers.
- MCP reachability integration for agent framework or prompt context connected
  to parsed MCP server configuration.
- MCP report coverage across JSON, Markdown, HTML, Mermaid, and SARIF.
- MCP policy support for denied server names and denied risk categories.
- MCP demo repositories for controlled and risky MCP configurations.
- Dedicated MCP Security Analysis documentation guide.

### Security Model

- MCP analysis remains offline and deterministic.
- AgentBOM does not execute MCP servers or scanned code.
- AgentBOM does not contact networks during scanning.
- Secret values and MCP env values are not stored or printed.

### Improved

- Reduced MCP false positives during the pre-release audit, including tighter
  shell/process classification and parsed-server-only MCP reachability.

## v0.5.2

### Improved

- Expanded static model detection coverage for modern OpenAI, Anthropic,
  Google, DeepSeek, local/open, and coding-oriented model identifiers.
- Added support for provider-prefixed and OpenRouter-style model strings such as
  `openrouter/openai/gpt-5.5`, `anthropic/claude-opus-4.7`, and
  `google/gemini-2.5-pro`.
- Updated README and report-guide examples to reflect current static model
  detection coverage.

### Compatibility

- No output schema changes.
- No runtime dependency changes.
- No scanner network behavior changes; scanning remains deterministic and
  offline.

Why this matters: Agent repositories increasingly mix cloud, local, and
router-based model identifiers. This release expands static detection for those
strings.

## v0.5.0

### Added

- HTML reports for offline human review.
- Mermaid capability graph export.
- SARIF export for GitHub code scanning.
- CycloneDX JSON export.
- Repository risk scoring with rationale.
- Reachable capability confidence scoring.
- GitHub Action for CI scanning.

### Improved

- README onboarding, demo workflow, screenshots, and architecture diagrams.
- Report explanations for reviewers.
- Demo repositories for support and research agents.
- Issue templates, release notes templates, and contribution docs.

### Security Model

- Scanner remains offline-first and deterministic.
- Scanner does not execute or import scanned code.
- Secret findings record names only, never values.

## v0.1.0

### Added

- Initial CLI scanner.
- JSON and Markdown reports.
- Provider, model, framework, prompt, MCP, capability, policy, and secret-name
  detection.
- Basic repository risk signals.
