# Comparison

AigenGuard is a local-first pre-commit policy guard for AI-agent repositories.
It is scoped to **complement** adjacent security tools, not replace them. It
overlaps each at the edges but owns none of their jobs, and it emits SARIF and
CycloneDX for interoperability rather than as a replacement.

## When to use which

| Tool class | Built for | Reach for it when |
| --- | --- | --- |
| **AigenGuard** | AI-agent repository review before commit: prompts, agent frameworks, MCP permissions, risky reachable capabilities, policy gaps, and AI/API credential context | You want a deterministic, offline guard that makes risky agent changes visible in the normal `git commit` flow |
| SAST (Semgrep, CodeQL, Bandit) | Language-specific vulnerability patterns: injection, unsafe deserialization, taint flow, framework misuse | You need broad code-vulnerability coverage in application code |
| Secret scanners (Gitleaks, TruffleHog) | Broad credential discovery across many providers, formats, and full git history | You need complete secret-scanning coverage, including history |
| MCP scanners | Inventorying or auditing MCP servers, packages, or deployed MCP surfaces | You need deep, MCP-specific tooling beyond repository config review |
| SBOM tools (CycloneDX, SPDX, Syft) | Complete dependency inventory and license/package provenance | You need a real software bill of materials |
| Runtime sandboxes | Containing or observing behavior while code actually runs | You need runtime isolation or dynamic analysis |

## What that means in practice

- **vs SAST** — SAST hunts language-level vulnerabilities. AigenGuard reviews
  agent-repository signals (prompts, frameworks, MCP config, risky capabilities,
  policy gaps, credential context). Use both; they look at different things.
- **vs secret scanners** — AigenGuard flags likely AI/API credential leaks and
  credential context *when they affect agent review*, always with values
  redacted. It is not a replacement for Gitleaks or TruffleHog.
- **vs MCP scanners** — AigenGuard parses supported MCP config as data,
  classifies visible risk categories, and relates MCP exposure to nearby agent
  and prompt context. It does not execute or probe deployed MCP servers.
- **vs SBOM tools** — AigenGuard's dependency parsing is deterministic and
  limited. It is not an SBOM, SPDX, or CycloneDX replacement, though it can
  export CycloneDX.
- **vs runtime sandboxes** — AigenGuard's static scan and pre-commit guard never
  execute scanned code, import modules, start MCP servers, or touch the network.
  The optional [RunBOM](runbom.md) workflow is best-effort instrumentation that
  *does* execute a configured command — not a sandbox and not policy enforcement.

See the [threat model](threat-model.md) for AigenGuard's own security posture
and [precision](precision.md#corpus-results) for how its false-positive rate is
measured.
