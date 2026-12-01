# SEO notes (maintainer)

The landing page is [`docs/index.html`](index.html) (static, zero dependencies).
It is written to rank for how people actually search for this category — while
staying accurate. Don't add a keyword the tool doesn't earn.

## Enable GitHub Pages

Settings → Pages → **Deploy from a branch** → branch `main` (or your default),
folder **`/docs`**. A `docs/.nojekyll` file is committed so GitHub serves the
files as-is. The site publishes at `https://vlcak27.github.io/aigenguard/`.

Then add that URL as the repo **Website** (see [repo-setup.md](repo-setup.md)).

## Target queries and where they appear

| Query | Where it's placed |
| --- | --- |
| `MCP security scanner` | `<title>`, H1 tagline, footer |
| `AI agent security` / `AI agent pre-commit security` | `<title>`, meta description, tagline |
| `scan MCP config for risky permissions` | meta keywords, "block a risky commit" copy |
| `model context protocol security` | meta keywords, footer |
| `LLM security` | meta keywords, comparison copy |
| `AI supply chain security` | meta keywords, "Why this exists" (README) |

Each appears in natural prose, not keyword-stuffed. The `<meta name="description">`
is the snippet search engines show — keep it one honest sentence.

## Social / link unfurls

`og:image`, `og:title`, `og:description`, and `twitter:card` point at the
committed [og-image.png](assets/og-image.png) via the Pages URL. Regenerate the
image with `python scripts/generate_og_image.py`.

## Reinforcing signals (not on this page)

- GitHub **Topics** and **About** text — [repo-setup.md](repo-setup.md).
- PyPI keywords/classifiers — already set in `pyproject.toml`.
- Inbound links from curated lists — [outreach/list-submissions.md](../outreach/list-submissions.md).
- A genuine technical post that earns links — [outreach/](../outreach/).

Keep every claim reproducible. Ranking built on an overclaim is worse than no
ranking for a security tool.
