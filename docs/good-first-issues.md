# Good first issues

Ready-to-pick tasks for new contributors. Each is scoped, has clear acceptance
criteria, and keeps the project's rules: **zero runtime dependencies**, the
**static-only trust boundary** (never execute or import scanned code), AgentBOM
backward-compat, and all gates green (`make check`). See
[CONTRIBUTING.md](../CONTRIBUTING.md) for the dev loop, how to add a fixture, and
how to add a real-repo label.

Maintainer: these are written to be opened as GitHub issues with the
`good first issue` label. Pin 2–3 so the repo reads as active.

---

### 1. Cut secret-leak false positives in test-fixture paths

**Type:** detector precision · **Difficulty:** medium

The real-world corpus still flags synthetic values in `tests/`/`fixtures/` paths
(see issue about residual false positives). Down-rank or gate generic
secret-leak findings whose path looks like a test fixture, weighing the risk of
missing a real leak committed in a test.

**Acceptance criteria**
- A benign fixture under `tests/fixtures/precision/good/` proving a test-path
  value is not flagged, plus a bad fixture proving a provider-shaped key in a
  test file is *still* flagged.
- `python scripts/realworld_corpus.py` shows fewer findings; update
  `benchmarks/realworld/labels.json` and `results.json`.
- No change to the synthetic corpus pass rate.

### 2. Treat natural-language prose as a non-value

**Type:** detector precision · **Difficulty:** easy

`token_endpoint_auth_method: Confidential-client auth method ...` is flagged
because the matched "value" is an English phrase. Reject generic secret-leak
matches whose value is multiple space-separated dictionary words.

**Acceptance criteria**
- A fixture with a docstring/prose value that must not be flagged.
- Provider-shaped and real opaque values still flagged. `make check` green.

### 3. Add a real repository to the real-world corpus

**Type:** corpus · **Difficulty:** easy

Pin one more popular, genuinely AI-agent repo in `benchmarks/realworld/repos.json`
(keep it small enough to scan quickly), run the harness with `--dump-findings`,
read each flagged line, and record triaged labels.

**Acceptance criteria**
- New entry with a pinned commit and a one-line rationale.
- Any secret-leak findings triaged in `labels.json` with sanitized notes.
- `python scripts/realworld_corpus.py` exits 0 (no label drift).

### 4. Add a framework/provider/model detector

**Type:** detector · **Difficulty:** easy–medium

Add a narrowly scoped pattern for a framework, provider, or model identifier not
yet recognized (see `docs/report-guide.md` for current coverage). Standard-lib
parsing / simple pattern matching only.

**Acceptance criteria**
- A positive fixture and a nearby non-match.
- Source path + confidence asserted in a test. No new runtime deps.

### 5. Support an additional MCP config location

**Type:** detector · **Difficulty:** medium

Recognize one more real MCP client config path/format (JSON only, parsed as
data — never executed). Document the boundary between inventory and reachable
exposure.

**Acceptance criteria**
- A fixture MCP config is parsed; server metadata (name, command, risk
  categories) is extracted; env values are recorded by name only.
- Tests cover a valid and an invalid/empty config. `make check` green.

### 6. Improve SARIF rule help text

**Type:** docs/output · **Difficulty:** easy

Several SARIF rules could carry clearer `help`/`fullDescription` text for GitHub
code scanning. Improve wording without changing rule IDs or schema.

**Acceptance criteria**
- SARIF output still validates; no rule ID changes; report tests updated.

### 7. Add a troubleshooting entry for a real setup snag

**Type:** docs · **Difficulty:** easy

Hit a confusing error setting up the hook, `uvx`, or the Action? Add a
`docs/troubleshooting.md` entry with the symptom and the fix.

**Acceptance criteria**
- New entry with a reproducible symptom and a concrete fix.
- `tests/test_docs.py` stays green.

### 8. Tighten typing on one backlog module

**Type:** maintenance · **Difficulty:** medium

Remove one module from the `[[tool.mypy.overrides]]` backlog in `pyproject.toml`
by annotating it, with no behavior change.

**Acceptance criteria**
- `mypy` passes with the module removed from the backlog list.
- No blanket `# type: ignore`; all tests green.
