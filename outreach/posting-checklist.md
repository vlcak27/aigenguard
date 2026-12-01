# Launch checklist (maintainer)

The write-up in [writeup.md](launch-post.md) is the thing to share. **A human posts
it** — these communities are allergic to automated/astroturfed promotion, and
honesty is the whole point. Post from your own account, in your own words.

## Before you post

- [ ] Publish the `v1.0.0` release + PyPI + Marketplace
      ([marketplace-publish.md](../docs/marketplace-publish.md)) so links and install
      commands work.
- [ ] Do the [repo setup](../docs/repo-setup.md): About text, Topics, social image.
- [ ] Re-run `python scripts/realworld_corpus.py` and confirm the numbers in the
      write-up still match (pinned commits, so they should).
- [ ] Skim the write-up for anything that reads as overclaiming. There should be
      none — if a sentence sounds like marketing, cut it.

## Where to post (best fit first)

| Venue | Why it fits | Notes |
| --- | --- | --- |
| **lobste.rs** | Technical, security tag, values honesty | Needs an invite; tag `security`, `ai`. Small but high-quality. |
| **r/netsec** | Security practitioners | Read the rules; they remove low-effort/self-promo. The FP write-up is a *findings* post, which fits. |
| **Hacker News** (Show HN) | Broad dev reach | Title: `Show HN: ...`. Post early-morning US time; reply to every comment. |
| **r/MachineLearning** or r/LocalLLaMA | AI-agent builders | Frame around the AI-agent attack surface, not "my tool". |
| **Mastodon / X (infosec)** | Quick reach | Lead with the 357→5 finding + the social card. |

Don't cross-post everything at once; space it out and tailor the framing.

## Suggested titles (lead with the finding, not the tool)

- "I ran my AI-agent security scanner on 5 popular real repos — here's what the
  false-positive rate taught me"
- "A synthetic precision corpus said 100%. Real repos said ~0%. What I changed."
- "Show HN: AigenGuard – static pre-commit guard for AI-agent repos (prompts, MCP
  permissions, leaked keys)"

Avoid titles that promise more than the tool delivers (no "stop all AI
supply-chain attacks").

## Responding to feedback

- Thank people who find false positives or missed detections — that's the point,
  and the real-world corpus exists to absorb it. Offer to add their case.
- If someone says "Gitleaks already does secrets" — agree, and point to
  [comparison.md](../docs/comparison.md) and [novelty.md](../docs/novelty.md): AigenGuard is the
  agent-config layer, not a secret scanner.
- Convert concrete suggestions into issues (see
  [good-first-issues.md](../docs/good-first-issues.md)); link them back in the thread.
- Never argue or inflate. The credible move is to say "fair, that's on the
  roadmap / here's the tradeoff."

## After launch

- [ ] Triage new issues within a day or two while attention is high.
- [ ] Add any real-world false positive/negative people report to
      `benchmarks/realworld/` with a triaged label.
- [ ] Update the write-up's numbers if a later detector change moves them.
