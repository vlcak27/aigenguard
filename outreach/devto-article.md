# dev.to / Medium article

Publish the long-form post ([launch-post.md](launch-post.md)) here as your
**canonical** home, then link it from Hacker News / Reddit / lobste.rs / social.
On dev.to set `canonical_url` to wherever you consider the source of truth (your
blog or the dev.to URL itself); on Medium use "import"/canonical to avoid SEO
duplication.

## dev.to front matter

```yaml
---
title: "A synthetic corpus said 100%. Real repos said ~0%. What I changed."
published: false   # flip to true when ready
description: "I ran my static AI-agent security scanner on 5 popular real repos. Here's what the false-positive rate taught me, and the two heuristics I fixed to go from 357 findings to 5."
tags: security, ai, python, opensource
canonical_url: "https://github.com/vlcak27/aigenguard/blob/main/outreach/launch-post.md"
cover_image: "https://vlcak27.github.io/aigenguard/assets/og-image.png"
---
```

## Body

Use the full text of [launch-post.md](launch-post.md) as the article body (it is
written for exactly this). Keep the code blocks and the reproduce-it section —
they are what make the post credible.

## Suggested tags (pick 4)

`security`, `ai`, `python`, `opensource`, `devsecops`, `mcp`

## Cover image

`docs/assets/og-image.png` (regenerate with `python scripts/generate_og_image.py`).

## Etiquette

- Disclose that you built the tool (the post already does).
- Don't paste the same text into 6 places the same hour. Publish the article
  first, then link it.
- Reply to comments; add real reader-found false positives to the corpus.
