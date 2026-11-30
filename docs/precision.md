# Static Precision

AigenGuard uses a static precision regression corpus to keep detector behavior
measurable as the project changes.

The corpus includes:

- good cases that should avoid high or critical blocking findings
- bad cases that should produce a specific risky static signal
- false-positive-focused cases for harmless text, placeholders, and references
- policy-documented cases where policy context should affect review output

The corpus is not comprehensive vulnerability coverage. It is not exploit proof,
and passing it does not prove that a repository is safe. It is a focused
regression suite for whether current static signals stay explainable and stable.

AigenGuard's static scan does not execute scanned code. It does not execute MCP servers.
It does not make network calls during scanning. Findings come from parsed files,
configuration, and text patterns in the local repository.

MCP inventory and reachable exposure are separate static signals. MCP inventory
means AigenGuard found local MCP JSON configuration or a parsed server
definition. Reachable exposure means the scan also found static agent,
framework, or prompt evidence suggesting an agent may be able to use that
configured MCP capability. Neither signal proves runtime reachability,
exploitability, safety, or unsafe behavior.

Precision work should guide detector changes before broadening detection. New
detectors and broader patterns should first explain which corpus case they
improve, which false-positive risk they introduce, and what regression fixture
will hold that boundary.

## Corpus results

The corpus is small and deliberately curated. It is a regression gate, not a
population accuracy estimate or broad vulnerability coverage.

Reproduce the current numbers from the repository root with a single command:

```sh
python scripts/precision_corpus.py
```

Add `--json results.json` to also write a machine-readable summary.

As of the 1.0.0 release line the corpus contains **18 labelled fixtures**
(10 benign, 8 risky). On this corpus AigenGuard:

- flags **8/8 risky fixtures** at or above their labelled minimum severity
  (2 critical, 5 high, 1 medium) — **0 false negatives**;
- raises **0 false-positive blocking findings** on the 10 benign fixtures.

That is fixture-level precision and recall of 100% on this small (18-fixture),
synthetic regression corpus — a stability gate, not a real-world accuracy
estimate. For real-world false-positive behaviour see the
[real-world corpus](../benchmarks/realworld/README.md).
A benign fixture counts as a false positive when it produces any commit-blocking
finding (policy violation, policy-gap finding, or redacted secret leak) at high
or critical severity; a risky fixture counts as caught when its expected static
signal appears at or above its labelled minimum severity.

These exact counts are enforced by `tests/test_static_precision_corpus.py`, so
the headline cannot silently drift, and the Precision Corpus CI job fails the
build on any regression.

The honest caveat: 18 curated fixtures show the detectors stay explainable and
stable, not that AigenGuard catches every risky pattern or never misfires on
real-world repositories. Treat the number as a regression signal, not a coverage
guarantee.

## Confidence

Confidence means the strength of static evidence, not exploitability.
It is an AI-agent pre-commit review signal about how directly AigenGuard can
tie a finding to local code, structured configuration, credential shape, or
review text. It does not prove that a capability is reachable at runtime,
exploitable, safe, or unsafe.

- high confidence = strong static evidence such as parsed executable code
  evidence, exact tool/API call evidence, a provider-shaped credential value,
  or structured config with a direct risky capability.
- medium confidence = structured config evidence that is indirect, a generic
  secret-like assignment, MCP metadata from parsed config, or risk that needs
  reviewer confirmation.
- low confidence = text-only evidence, docs/prompt wording, an inferred
  cross-file relationship, or a weak or ambiguous static signal.

Severity and confidence are different. Severity describes why the finding may
matter for agent capability, policy context, or security review. Confidence
describes how strong the static evidence is. A high-confidence finding can
still be acceptable if documented by policy, and policy can document risk
without proving safety. A low-confidence finding can still be useful review
context for a reviewer deciding what should be allowed before commit.

Policy status is separate review context. `undocumented` means the current scan
already had missing-policy evidence for the finding. `documented by repository
policy` means policy evidence exists, not that the capability is safe.
`policy warning` and `policy violation` mirror current policy review results
without changing enforcement. Keeping this context explicit prepares future
Agent Power Delta / Capability Diff work, where capability changes need to be
reviewed alongside the policy evidence that existed at scan time.

These rules keep AigenGuard local-first and AI-agent focused.
