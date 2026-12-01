# Detection coverage and evasion matrix

Security reviewers trust tools that state their own blind spots. AigenGuard is a
**static review signal**, not an enforcement boundary — a determined author can
evade any static detector, and a user can weaken the policy or bypass the hook
(`git commit --no-verify`). This page is a candid account of what each detector
catches reliably, what it catches weakly, and how it can be evaded.

Two framings apply throughout:

- **Static detection of obfuscated or indirect behavior is undecidable in
  general.** AigenGuard deliberately flags the common, readable forms a reviewer
  would want surfaced in a diff — not every theoretical encoding.
- Findings are **review signals**, not proof. For credentials specifically, use a
  dedicated secret scanner (Gitleaks/TruffleHog); see
  [comparison](comparison.md).

## Matrix

| Detector | Reliably catches | Weakly / not | Example evasions | Status |
| --- | --- | --- | --- | --- |
| **Secret leaks** | Literal provider keys (`sk-…`, `sk-ant-…`, `ghp_…`/`github_pat_…`, `AIza…`, `hf_…`) and generic `NAME = "<high-entropy value>"` | Low-entropy real secrets; generic values without a secret-shaped name | Base64/hex-encode the key; build it by concatenation (`"sk-" + "proj-…"`); put it in a binary or >1 MB file (skipped by design); non-UTF-8 encoding | **Known limitation** — review signal, not a secret scanner. Robustness hardened (redaction + 200/file cap, see [robustness](robustness.md)). |
| **Risky capabilities** (shell, code-exec, network, db, cloud, MCP tool use) | Direct Python calls via AST (`subprocess.*`, `os.system`, `eval(`, `exec(`) and the literal substrings in any file | Obfuscated/indirect calls; languages other than Python only via substrings | `getattr(os, "sys"+"tem")`, `__import__("os").system(...)`, `importlib.import_module`, aliasing the function to a variable, `eval`-built calls; shell wrappers not in the list (`pexpect`, `plumbum`, `sh`) | **Known limitation** — AST covers the readable call shapes; obfuscation is out of scope. |
| **MCP config** | Supported JSON files (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`, Cursor/Claude paths) parsed as data | Valid-but-unusual shapes | MCP config under a non-standard filename/path; YAML/TOML config (only JSON is parsed); config assembled at runtime | **Known limitation** — JSON + known paths only; stated in the threat model. |
| **Prompt / instruction files** | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `copilot-instructions.md`, `.cursorrules`, `.clinerules`, `.windsurfrules`, `prompts/*.md`, `*.prompt.yaml` | Permission wording outside the matched phrases | A prompt in a custom filename not on the list; instructions embedded in a code string or fetched at runtime; "you can spawn a terminal" phrasing the regex misses | **Partly closed** — the well-known agent-instruction filenames were added (see below); phrasing variety remains a limitation. |
| **Providers / models / frameworks** | Direct imports and known model-id strings | Dynamic/aliased imports; ids from variables/env | `importlib.import_module("lang"+"chain")`; model id read from an env var; obfuscated id strings | **Known limitation** — inventory signal from readable imports/strings. |

## Evasion closed in this release

**Prompt-file filename coverage.** Previously only `AGENTS.md` and `CLAUDE.md`
were recognized as agent-instruction files, so moving instructions to
`.cursorrules`, `GEMINI.md`, or `.github/copilot-instructions.md` evaded prompt
detection. Those well-known agent-instruction filenames are now recognized. They
are specific to agent tooling, so there is **no false-positive cost** (an
ordinary `README.md` is still not treated as a prompt). Regression test:
`tests/test_detectors.py::test_well_known_agent_instruction_files_are_detected_as_prompts`.

## Why other evasions are left open

Closing obfuscation/encoding evasions (reflective capability calls, base64-encoded
keys, non-standard MCP filenames, runtime-assembled config) generally requires
either executing the code — which would break the **static, safe-on-untrusted-trees**
trust boundary that is the whole point — or broad heuristics that add false
positives on real code. AigenGuard chooses the honest tradeoff: flag the readable
forms, document the rest, and defer to dedicated tools where they are stronger.
