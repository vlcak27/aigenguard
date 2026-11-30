# Real-world validation corpus

This corpus measures how AigenGuard's **static** scanner behaves on real, public
AI-agent repositories — separately from, and more honestly than, the synthetic
[precision corpus](../../docs/precision.md#corpus-results). The synthetic corpus
shows the detectors stay stable on cases we wrote; this corpus shows what happens
on code we did not write.

## What it does

[`scripts/realworld_corpus.py`](../../scripts/realworld_corpus.py), for each
repository pinned in [`repos.json`](repos.json):

1. fetches exactly the pinned commit (shallow, no history);
2. runs the static scanner over the checkout — **never** executing, importing,
   or networking into the scanned code (the same trust boundary as every
   AigenGuard scan); and
3. aggregates findings by type and severity.

It then scores AigenGuard's `secret_leak` findings against the hand-written
labels in [`labels.json`](labels.json).

## Why only secret-leak findings are scored for precision

Most AigenGuard output is **inventory** ("this file imports LangChain", "this
MCP server grants filesystem access", "this code calls `subprocess`"). Those are
true by construction — they are review signals, not falsifiable claims — so a
true/false "precision" number does not apply to them. We report their volume as
context only.

A **secret-leak finding is a falsifiable claim**: "this looks like a leaked
credential value." That is exactly the kind of finding that would block a commit
and annoy a developer if wrong, so it is the honest place to measure a
real-world false-positive rate.

## How to reproduce

From the repository root (requires network to fetch the repositories; scanning
is offline):

```bash
python scripts/realworld_corpus.py
```

Useful flags:

- `--json results.json` — write the per-repo summary and label score.
- `--dump-findings triage.json` — write every secret-leak finding **with its
  source line** to a local worksheet for triage. Do not commit this file; it can
  contain raw matched text.
- `--repos-dir .cache/realworld` — cache checkouts between runs.

The committed [`results.json`](results.json) is a snapshot of one such run at the
pinned commits. Re-running regenerates it; because the commits are pinned, the
numbers are stable until a detector changes.

## Triage labels

[`labels.json`](labels.json) is the auditable, hand-written triage. Each entry
identifies one surfaced finding and records a verdict:

```json
{
  "repo": "modelcontextprotocol/servers",
  "type": "secret_leak",
  "path": "src/memory/index.ts",
  "line": 766,
  "category": "generic token",
  "verdict": "false_positive",
  "note": "Variable named `token`; a runtime-generated session id, not a credential value."
}
```

- `verdict` is one of `true_positive`, `false_positive`, or `needs_context`.
- `note` is a short, **sanitized** rationale. Never copy a real secret value into
  a label; for a true positive, describe the shape instead.

The harness exits non-zero if a committed label no longer matches a live finding
(label drift), so the triage stays honest as detectors change.

## Adding a repository or a label

See [CONTRIBUTING.md](../../CONTRIBUTING.md#growing-the-corpora). In short: pin a
commit in `repos.json`, run the harness with `--dump-findings`, read each flagged
source line yourself, and record your verdict with a sanitized note. Do not label
a finding you have not read.
