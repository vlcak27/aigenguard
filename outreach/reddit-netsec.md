# r/netsec

r/netsec removes low-effort self-promo. A **findings/research** post fits; a
"check out my tool" post does not. Lead with the study, not the product. Read the
subreddit rules first, flair appropriately, disclose you're the author, and
engage technically in the comments.

## Title

- `Static-analysis false positives on AI-agent repos: 357→5 after fixing two heuristics (with reproducible harness)`

## Body

I maintain a static pre-commit scanner for AI-agent repositories and ran it
against 5 popular public repos (MCP servers, CrewAI examples, LangGraph, OpenAI
Agents SDK, MCP Python SDK) to measure its real-world false-positive rate. Sharing
the methodology and results because the FP patterns are interesting and the whole
thing is reproducible.

**Setup.** The scanner is static-only (no execution/import of scanned code). I
pinned each repo to a commit, scanned it, and hand-triaged the secret-leak
findings line by line. Labels are committed in-repo so anyone can check them.

**Result.** 357 secret-leak findings; a 62-finding sample was ~100% false
positives and **zero** real credential leaks. The detector was matching the
*words* `token`/`secret`/`key` near assignments:

- `token = ctx.set(...)` (a contextvars token)
- `secret = path.join(outside, "secret.txt")` (a file path in a test)
- `INCLUDE_SECRETS_VAR = "GET_ENV_INCLUDE_SECRETS"` (an env-var name)
- a second matcher flagged any ~40-char alphanumeric run on a line mentioning
  "cohere" (no distinctive key prefix) — lit up recorded test fixtures.

**Fix.** No new detectors — tightened the value heuristic (reject code
expressions, SCREAMING_SNAKE names, single-case no-digit tokens) and required the
Cohere match to be an assignment to a cohere-named field. Provider-shaped keys
(`sk-…`, `ghp_…`) unchanged. **357 → 5** findings (4 residual FPs in test
fixtures/docstrings, 1 correctly-flagged *public* key).

**Takeaway.** A synthetic precision corpus (mine scored 100% on 18 fixtures)
measures stability, not real-world precision. You have to run on code you didn't
write. Generic secret-leak heuristics are review signals, not a secret scanner.

Harness, pinned repos, and triage labels are in the repo (I'll link in a comment
per subreddit norms). Happy to discuss the heuristics or disagree on any verdict.
