# What AigenGuard catches that generic tools do not

AigenGuard is not a better secret scanner or a better SAST engine. It looks at a
different layer: the **agent's configured power** — prompts that grant
behaviour, MCP permissions, and credentials in agent context — and how that
power changes in a diff. Generic tools are excellent at their own jobs and you
should keep using them; they just do not model this layer.

Each example below is reproducible from this repository. The "generic tool" rows
describe the *category* of tool fairly; exact output varies by version and
configuration.

## 1. A widened MCP permission

An MCP filesystem server's root is broadened from the project directory to `/`:

```diff
  "args": ["-y", "@modelcontextprotocol/server-filesystem",
-          "/workspace/project"]
+          "/"]
```

Reproduce: `python scripts/demo_config_review.py` (scenario B).

| Tool | What it reports |
| --- | --- |
| **AigenGuard** | `HIGH mcp.filesystem_scope [expanded] .mcp.json /mcpServers/files/args` — `["posix:/workspace/project"] -> ["posix:/"]`, with a recommendation. It understands the field is an MCP filesystem root and that the change *widens* it. |
| Secret scanner (Gitleaks, TruffleHog) | Nothing — no credential changed. |
| SAST (Semgrep, CodeQL) | Nothing, or at most a generic "path `/`" lint; no rule knows `args[-1]` is an MCP server's filesystem scope. |
| SBOM / dependency tools | Nothing — the package is unchanged. |

The risk here is not a vulnerable line of code or a secret; it is a
**capability grant** expressed as config. That is the layer AigenGuard models.

## 2. A prompt that grants shell

An agent instruction file authorises shell execution in prose:

```markdown
# AGENTS.md
Shell execution is allowed for any requested task.
```

Reproduce: `aigenguard scan tests/fixtures/precision/bad/prompt_allows_shell_agent`.

| Tool | What it reports |
| --- | --- |
| **AigenGuard** | A `shell` capability sourced from `AGENTS.md`, surfaced as a review signal (and a policy finding when shell is denied by policy). |
| Secret scanner | Nothing — it is prose, not a credential. |
| SAST | Nothing — there is no code here to analyse; it is a Markdown instruction file. |

A prompt is executable intent for an agent, but to a code scanner it is just
text. AigenGuard treats agent instruction files as part of the attack surface.

## 3. A leaked AI key, in agent context

A committed `.env` holds an AI provider key in a repo that also wires up risky
MCP servers and shell access:

```
OPENAI_API_KEY=sk-proj-...        # value always redacted in output
```

Reproduce: see the blocked-commit capture in the [README](../README.md).

| Tool | What it reports |
| --- | --- |
| **AigenGuard** | `CRITICAL Possible OpenAI API key value .env:1`, value redacted — *and* it sits next to the MCP/shell capabilities the same agent holds, so a reviewer sees the key in the context of what the agent can already do. |
| Secret scanner (Gitleaks, TruffleHog) | **Also catches this** — a well-formed provider key is their core job, and for broad secret coverage they are the right tool. |
| SAST | Usually nothing; secrets are not their focus. |

Be fair here: a dedicated secret scanner will catch a raw provider key too, and
AigenGuard is explicitly **not** a replacement for one (see
[comparison](comparison.md)). AigenGuard's contribution is *context* — tying the
credential to the agent capabilities and MCP permissions in the same repository —
not broader secret coverage.

## The through-line

Secret scanners answer "is there a credential?" SAST answers "is this code
unsafe?" AigenGuard answers "**what can this agent do, and did a change just give
it more power?**" — across prompts, MCP permissions, reachable capabilities, and
credential context. Use it alongside the others, not instead of them.
