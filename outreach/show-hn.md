# Hacker News — Show HN

Post as a "Show HN". Submit the GitHub URL (or the landing page), put the body
in the text/first comment. Post 7–10am US Eastern on a weekday; then stay and
reply to comments for a few hours. Don't ask for upvotes.

## Title (≤ 80 chars; pick one)

- `Show HN: AigenGuard – static pre-commit guard for AI-agent repos (MCP, keys)`
- `Show HN: I scanned 5 popular AI-agent repos; the FP rate taught me a lesson`

## URL

`https://github.com/vlcak27/aigenguard`

## First comment (author context)

I built AigenGuard: a local-first, zero-dependency pre-commit guard for
**AI-agent** repositories. It statically reviews the things that give an agent
its power — prompt files, MCP server permissions, risky reachable capabilities,
and AI/API credentials — and never executes or imports the code it scans.

The part I think is worth discussing: I had an 18-fixture precision corpus that
scored 100%, felt confident, then ran the scanner on 5 popular real repos
(MCP servers, CrewAI examples, LangGraph, OpenAI Agents SDK, MCP Python SDK). The
secret-leak detector produced **357 findings** — a hand-triaged sample was
~100% false positives, zero real leaks. The synthetic corpus measured detector
*stability*, not real-world *precision*. I tightened the heuristics and got it
to **5** findings (98.6% fewer); 4 of those are still false positives in test
fixtures/docstrings, which I report openly. Write-up and the reproducible harness
are in the repo.

It's explicitly **not** a secret scanner — for that use Gitleaks/TruffleHog. Its
edge is the agent-config layer generic tools don't model (a widened MCP
filesystem permission, a prompt that grants shell, a key next to the
capabilities an agent already has).

Install three ways in <30s (pre-commit, `uvx`, GitHub Action). I'd genuinely
like to hear where it's noisy or wrong. Zero runtime deps, MIT.
