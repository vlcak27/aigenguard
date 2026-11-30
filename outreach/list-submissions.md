# Curated-list submissions (human submits)

Ready-to-send entries for well-known curated lists. **A human opens each PR** —
these are other maintainers' repos; follow each repo's CONTRIBUTING, don't spam
all at once, and only submit where AigenGuard genuinely fits the list's scope.

Integrity: every entry below is factual and matches what the tool does. Do not
embellish. If a reviewer says it's not a fit, accept it.

> **Verify before submitting (all entries):** open the target repo, confirm it is
> still maintained, find the exact section, and match its entry format (some
> sort alphabetically, some require a trailing period, some a specific column).
> Star counts and section names below are from a snapshot and may have changed.

Standard awesome-list entry (adapt wording per list's style):

```markdown
- [AigenGuard](https://github.com/vlcak27/aigenguard) - Local-first, zero-dependency pre-commit guard that statically reviews AI-agent repos for risky prompts, MCP permissions, and leaked AI/API keys. Never executes the scanned code.
```

---

## 1. Puliczek/awesome-mcp-security  (best fit)

- **Repo:** https://github.com/Puliczek/awesome-mcp-security
- **Section:** security tools (alongside mcp-scan, MCP-Shield).
- **Why it fits:** AigenGuard statically parses MCP config and flags risky
  permissions/exposure before commit.
- **Entry:**
  ```markdown
  - [AigenGuard](https://github.com/vlcak27/aigenguard) - Pre-commit/CI guard that statically reviews MCP server configs (plus prompts, capabilities, and AI/API keys) for risky permissions; never runs the scanned code. Validated on 5 real public AI-agent repos.
  ```
- **PR title:** `Add AigenGuard (static MCP-config pre-commit guard) to tools`

## 2. corca-ai/awesome-llm-security

- **Repo:** https://github.com/corca-ai/awesome-llm-security
- **Section:** Tools.
- **Entry:**
  ```markdown
  - [AigenGuard](https://github.com/vlcak27/aigenguard) - Static, zero-dependency pre-commit guard for AI-agent repos: flags risky prompts, MCP permissions, and leaked AI/API keys, with a reproducible real-world false-positive study.
  ```
- **PR title:** `Add AigenGuard to Tools`

## 3. ottosulin/awesome-ai-security

- **Repo:** https://github.com/ottosulin/awesome-ai-security
- **Section:** tools / defensive (verify the exact heading).
- **Entry:** use the standard entry above.
- **PR title:** `Add AigenGuard (AI-agent repo pre-commit guard)`

## 4. devsecops/awesome-devsecops

- **Repo:** https://github.com/devsecops/awesome-devsecops
- **Section:** a SAST / "shift-left" / pre-commit tools area (verify; this list is
  broad and may be less actively merged — check recent PRs first).
- **Entry:**
  ```markdown
  - [AigenGuard](https://github.com/vlcak27/aigenguard) - Pre-commit/CI guard that statically reviews AI-agent repositories (prompts, MCP config, risky capabilities, credential context).
  ```
- **PR title:** `Add AigenGuard to the list`

## 5. pre-commit.com registry  (the canonical pre-commit hook list)

The hooks page at https://pre-commit.com/hooks.html is generated from
`all-repos.yaml` in the `pre-commit/pre-commit.com` repo. AigenGuard already
ships a valid `.pre-commit-hooks.yaml`, so:

- **Repo:** https://github.com/pre-commit/pre-commit.com
- **File:** `all-repos.yaml`
- **Diff (add one line, keep the file's ordering):**
  ```diff
  +- repo: https://github.com/vlcak27/aigenguard
  ```
- **PR title:** `Add vlcak27/aigenguard`
- **Prereqs:** a tagged release must exist (the registry builds against a rev);
  see [marketplace-publish.md](../docs/marketplace-publish.md). The build
  validates the manifest and rejects debug-only hooks — ours is clean.

## 6. Other lists to consider (verify fit and activity first)

- **AIM-Intelligence/awesome-mcp-security** — a separate MCP-security list with a
  tools section.
- **getagentseal/awesome-mcp-security** — MCP-focused; check whether it accepts
  static config-review tools.
- An `awesome-pre-commit` style list, if a maintained one exists — the
  pre-commit.com registry above is the canonical path.

Do **not** invent lists or mass-submit. Pick the 2–3 best fits first
(awesome-mcp-security, awesome-llm-security), land those well, then expand.
