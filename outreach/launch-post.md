# I ran my AI-agent security scanner on 5 popular real repos — here's what the false-positive rate taught me

*A draft launch write-up. Honest and technical; the maintainer posts it (see
[launch-checklist.md](posting-checklist.md)). Every number here is reproducible
from this repository.*

---

I build [AigenGuard](https://github.com/vlcak27/aigenguard), a local-first,
zero-dependency pre-commit guard for **AI-agent** repositories. It reviews the
stuff that gives an agent its power — prompt files, MCP server permissions,
risky reachable capabilities, and AI/API credentials — **statically**, without
ever executing or importing the code it scans. Think "SAST, but for the agent's
configured authority instead of language-level bugs."

I had a precision corpus: 18 hand-written fixtures, 10 benign and 8 risky, and
the detectors scored a clean 100% on it (0 false positives, 0 false negatives).
That felt good. It was also almost meaningless as a real-world signal, and here
is how I found out.

## The experiment

I wrote a small harness that checks out **5 popular real public AI-agent repos**
at pinned commits and runs the static scanner over them — no execution, no
network into their code:

- `modelcontextprotocol/servers`
- `crewAIInc/crewAI-examples`
- `langchain-ai/langgraph`
- `openai/openai-agents-python`
- `modelcontextprotocol/python-sdk`

Then I read the findings by hand.

## The humbling result

The secret-leak detector produced **357 findings** across the five repos. I
triaged a 62-finding sample line by line. **Essentially all of them were false
positives, and none were real credential leaks.** For example:

```python
token = _CALL.set(stack)                 # a contextvars token
const token = JSON.stringify({...})      # a serialized blob
secret = path.join(outside, "secret.txt")# a file path in a test
INCLUDE_SECRETS_VAR = "GET_ENV_INCLUDE_SECRETS"  # an env-var *name*
crew = CrewAI(api_key='your-crewai-api-key')     # a placeholder
```

The detector was keying on the *words* `token`/`secret`/`key` near an
assignment, not on anything that actually looked like a credential. A second
matcher was flagging any ~40-character alphanumeric run on a line that merely
mentioned "cohere" (Cohere keys have no distinctive prefix), which lit up
recorded test-fixture payloads.

The lesson landed hard: **my synthetic corpus measured detector *stability*, not
real-world *precision*.** Self-authored fixtures can't tell you how noisy you are
on code you didn't write. You have to run on real repos.

## The fix

No new detectors — I tightened the two failing heuristics so a match has to look
like an opaque credential:

- Reject code-expression characters (`()[]{}`…), `SCREAMING_SNAKE` env-var names,
  dotted attribute access, and single-case tokens with no digit (dictionary
  words and placeholders like `your-api-key`).
- Require the Cohere token to be assigned to a cohere-named field instead of
  firing on any line that contains "cohere".

Provider-shaped keys (`sk-...`, `ghp_...`, `AIza...`) and real high-entropy
values are unchanged. The synthetic corpus stayed at 18/18 and every existing
test stayed green.

**Result: 357 → 5 findings, a 98.6% reduction.** Of the 5 survivors, 4 are still
false positives (3 synthetic test-fixture values, 1 docstring) and 1 is a
correctly detected but *public* Supabase `anon` key. Still zero true leaks —
because these are well-maintained repos that don't commit real keys.

## What I'm *not* claiming

The honest read: on real code the generic secret-leak heuristic is a
**review signal, prone to false positives — not a secret scanner.** For real
credential coverage, use Gitleaks or TruffleHog. AigenGuard's edge is elsewhere:
the agent-specific layer that generic tools don't model — a widened MCP
filesystem permission, a prompt that grants shell, a key sitting next to the
capabilities the agent already has. (Worked examples:
[docs/novelty.md](../docs/novelty.md).)

## Reproduce everything

The harness, the pinned repo list, and my hand-written triage labels are in the
repo (`benchmarks/realworld/`). One command re-runs it:

```bash
python scripts/realworld_corpus.py
```

I kept the labels in-repo so the claim is auditable and the next person can
check my homework — or disagree with a verdict.

## Why this category matters

AI agents increasingly ship real capabilities as config: prompts that authorize
actions, MCP servers that grant filesystem/shell/cloud access, and provider keys
in agent context. A diff can quietly widen that authority in ways a human
reviewer skims past. That's the gap AigenGuard tries to make visible in the
normal commit flow — statically, so reviewing an untrusted tree never means
running it.

If that's useful to you, it installs three ways (pre-commit, `uvx`/`pipx`,
GitHub Action) and I'd genuinely like to hear where it's noisy or wrong:
**https://github.com/vlcak27/aigenguard**
