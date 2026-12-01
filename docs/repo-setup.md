# Repository setup checklist (maintainer)

One-time GitHub settings that make AigenGuard discoverable. These need a human
with repo admin; they take ~3 minutes.

## 1. "About" (repo sidebar → the gear icon)

Description (grokkable in 5 seconds, keyword-rich):

> Local-first, zero-dependency pre-commit guard that statically reviews AI-agent
> repositories for risky prompts, MCP permissions, and leaked AI/API keys.

Website: leave blank, or point at the PyPI page
`https://pypi.org/project/aigenguard/`.

Check **"Use your GitHub Pages website"**: no. Check **Releases** and
**Packages** so the sidebar shows them once published.

## 2. Topics (same "About" dialog)

Add these (GitHub allows up to 20; all lowercase, hyphenated):

```
ai-security  llm-security  ai-agents  mcp  model-context-protocol
pre-commit  appsec  devsecops  sast  static-analysis
secrets-detection  supply-chain-security  security-tools  python
```

These are the terms people search GitHub Topics and the web for. They are
accurate — don't add topics the tool doesn't actually address.

## 3. Social preview image (Settings → General → Social preview)

Upload **`docs/assets/og-image.png`** (1280×640). It renders when the repo is
shared on X/Twitter, Slack, LinkedIn, Discord, etc. Regenerate it with:

```bash
python scripts/generate_og_image.py
```

## 4. Repository metadata that's already in the repo

- `LICENSE` (MIT) — shows the license badge.
- `action.yml` with `branding` — required for the Actions Marketplace
  (see [marketplace-publish.md](marketplace-publish.md)).
- Issue templates and `CONTRIBUTING.md` — lower the bar for contributors
  (see [good-first-issues.md](good-first-issues.md)).

## 5. Enable Discussions

Settings → General → Features → check **Discussions**. It gives newcomers a
low-stakes place to ask questions and report false positives, and the README's
Community section links to it.

## 6. Optional but high-signal

- Pin 2–3 issues from [good-first-issues.md](good-first-issues.md) so the repo
  looks active and welcoming.
- Add a short pinned "Start here" discussion or issue linking the
  [quickstart](../README.md#60-second-quickstart) and the
  [real-world write-up](../outreach/launch-post.md).
