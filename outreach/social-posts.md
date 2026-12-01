# Short social posts (LinkedIn / X / Mastodon)

Three different angles. Post from your own account, link the **write-up** (not
the bare repo), and space them out. Keep the honesty — no inflated numbers.

---

## 1. The finding (the strongest hook)

> I ran my AI-agent security scanner on 5 popular real repos to check its
> false-positive rate.
>
> My 18-fixture test corpus said 100%. The real repos said ~0% — 357 "leaked
> key" findings, almost all false positives, zero real leaks.
>
> Synthetic tests measure stability, not real-world precision. I fixed two
> heuristics and got it to 5. Write-up + reproducible harness:
> [link]
>
> #AppSec #AISecurity #MCP #DevSecOps

## 2. The category (why it exists)

> AI agents ship real power as config: prompts that authorize actions, MCP
> servers that grant filesystem/shell/cloud access, API keys in agent context. A
> diff can quietly widen that authority.
>
> AigenGuard is a local-first, zero-dependency pre-commit guard that reviews that
> layer — statically, so reviewing an untrusted repo never means running it.
> [link]
>
> #LLMSecurity #ModelContextProtocol #AppSec

## 3. The honest-tool angle

> A security tool lives or dies on credibility, so I published the embarrassing
> part: my scanner's secret-leak detector was ~100% false positives on real code.
> Fixed it (357→5), kept the triage labels in-repo, and it's still not a secret
> scanner — it's a review signal for the AI-agent config layer. [link]
>
> #OpenSource #Security #AI

---

**Note:** replace `[link]` with the published write-up URL. Don't tag people who
haven't engaged, and don't DM strangers asking for stars.
