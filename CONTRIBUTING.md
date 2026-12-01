# Contributing to AigenGuard

AigenGuard is intentionally small, deterministic, and offline-first. Contributions
should preserve that shape.

AgentBOM has been renamed to AigenGuard. Keep the `agentbom` CLI alias and
`agentbom.toml` config fallback working while new code and docs use
`aigenguard` and `aigenguard.toml`.

## Development Setup

```bash
pip install -e ".[dev]"
```

Run the local checks:

```bash
ruff check .
mypy
coverage run -m pytest && coverage report
python scripts/precision_corpus.py
python -m build
```

Or run them all at once with the single green-path command:

```bash
make check
```

`make check` runs lint, type checking, the test suite with the coverage gate,
and the static precision corpus — the same gates CI enforces.

Git must be on PATH for hook integration tests. Install the built wheel in a
fresh virtual environment and smoke-test `aigenguard` and `agentbom`. Ruff is
pinned in the development extra; its explicit `E4`, `E7`, `E9`, `F` selection
preserves the project's original lint checks across default-rule changes.

### Type checking

`mypy` is configured in `pyproject.toml` and runs in CI. Most of the package is
type-checked strictly (`check_untyped_defs`). A small set of core engine modules
that still thread dynamic `dict[str, object]` shapes (listed under the
`[[tool.mypy.overrides]]` backlog) are parsed but not yet gated. Improve typing
by annotating one of those modules and deleting it from that list; do not add
modules to it, and do not add blanket `# type: ignore` comments to pass.

### Coverage

CI reports test coverage and fails below the floor in `[tool.coverage.report]`.
Raise the floor as coverage improves; never lower it to make a change pass.

## Design Rules

- Do not execute scanned code.
- Do not import scanned modules.
- Do not add runtime dependencies unless the tradeoff is clear and documented.
- Do not read files larger than 1 MB.
- Do not scan binary files.
- Do not follow symlink loops.
- Do not store or print secret values.
- Keep output deterministic for the same input repository.

## Good First Contributions

See [docs/good-first-issues.md](docs/good-first-issues.md) for scoped tasks with
acceptance criteria. In short:

- add a detector test with a minimal fixture
- improve report wording for non-security reviewers
- improve docs or demo workflows
- add a narrowly scoped framework, provider, or model pattern
- add a real repository + triaged labels to the real-world corpus
- improve SARIF rule help text

## Growing the corpora

AigenGuard has two accuracy corpora, reported separately and never conflated:

- **Synthetic precision corpus** (`tests/fixtures/precision/`, run by
  `scripts/precision_corpus.py`) — small, self-authored fixtures that keep
  detector behaviour stable. To add a case: add the fixture directory, add an
  entry to `tests/fixtures/precision/cases.json`, and update the expected counts
  in `tests/test_static_precision_corpus.py` and the numbers quoted in
  `docs/precision.md` and the README. It is a regression gate, not a real-world
  estimate — never describe it as one.
- **Real-world corpus** (`benchmarks/realworld/`, run by
  `scripts/realworld_corpus.py`) — static scans of pinned real public
  repositories. To add a repository: pin a commit in `repos.json`, run the
  harness with `--dump-findings`, **read each flagged source line yourself**, and
  record your verdict (`true_positive` / `false_positive` / `needs_context`) with
  a short **sanitized** note in `labels.json`. Never copy a real secret value
  into a label; for a true positive, describe its shape. Do not label a finding
  you have not read. Regenerate `results.json` with `--json`.

When either corpus changes, update every accuracy number it feeds (README and
docs), and keep each number tagged with its sample size and whether it is
synthetic or real-world.

## Detector Changes

Detector changes should include tests that cover:

- a positive finding
- a nearby non-match when practical
- source path and confidence expectations
- no secret value leakage when relevant

Prefer simple pattern matching or standard-library parsing. If a detector needs
deeper parsing, keep the behavior explainable and deterministic.

## Report and Schema Changes

If JSON output changes, update:

- `docs/output-schema.json`
- report tests
- README or report guide if the behavior is user-visible

Markdown, HTML, Mermaid, SARIF, and CycloneDX output should remain readable
without network access.
