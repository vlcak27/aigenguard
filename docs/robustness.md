# Adversarial robustness

AigenGuard scans **untrusted** source trees, so hostile input must never make it
crash, hang, execute or import the scanned code, or leak a secret value. These
invariants are enforced by a fuzz/property suite in
[`tests/test_fuzz.py`](../tests/test_fuzz.py) (Hypothesis + pinned regressions),
run as part of the normal test suite in CI.

## Invariants asserted

For arbitrary, malformed, hostile, deeply nested, and oversized inputs:

- **No crash.** Scanning detectors (`detect_in_file`, `detect_secret_leak_values`,
  `analyze_mcp_config`) never raise. Validating parsers (`parse_policy_yaml`,
  `normalize_toml_policy`, `load_toml_policy`) raise only a controlled
  `PolicyError` — never a `RecursionError`, `TypeError`, etc.
- **No hang.** Pathological inputs complete in bounded time (explicit wall-clock
  assertions on the known-bad cases).
- **No execution/import.** A scanned file whose top-level code would create a
  canary file is scanned without the canary ever appearing.
- **No secret leakage.** A provider-shaped canary credential never appears in any
  serialized finding, through the detector and the full file pipeline.
- **Resource limits hold.** Files over 1 MB and binary (NUL-containing) files are
  skipped; symlink loops do not hang.

## Findings fixed (discovered by this suite)

Fuzzing found three real denial-of-service vectors in inputs the scanner would
accept from an untrusted repo. All are fixed:

| Vector | Before | Fix |
| --- | --- | --- |
| **Secret-leak O(n²)** — one line with many credential-shaped tokens | ~45 s on 78 KB (quadratic); a ~1 MB file could hang the scan for minutes | Redaction evidence is computed once per `(line, provider)` instead of per match, and findings per file are capped at `MAX_SECRET_LEAK_FINDINGS` (200). Now linear: 78 KB in ~0.05 s. |
| **MCP JSON `RecursionError`** — deeply nested `mcp.json` (`[[[[…]]]]`) | `json.loads` raised `RecursionError`, crashing the scan | Catch `RecursionError` around the decode and the server-extraction; treat as `invalid_json`. |
| **TOML policy `RecursionError`** — deeply nested `aigenguard.toml` | `tomllib.loads` raised `RecursionError` | Catch `RecursionError` in `load_toml_policy`; fail closed with a controlled `PolicyError`. |

The 200-finding cap is far more than any genuine repository needs (real files
have a handful); a file with hundreds of credential-shaped tokens is adversarial.

## Run it

```bash
pytest tests/test_fuzz.py              # bounded property run (same as CI)
pytest tests/test_fuzz.py -p no:randomly --hypothesis-seed=0   # reproducible
```

To fuzz harder locally, raise the example budget:

```bash
HYPOTHESIS_PROFILE= pytest tests/test_fuzz.py  # or edit the FUZZ settings
```
