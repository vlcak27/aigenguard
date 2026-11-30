# lobste.rs

lobste.rs is invite-only and quality-sensitive. Submit the **write-up** URL (not
the bare repo), tag `security` and `ai`, and check the "I am the author" box.
Add a short authored-by note. Engage in comments.

## Tags

`security`, `ai` (add `practices` if the FP-methodology angle leads)

## URL

The published write-up (dev.to / your blog / the repo's `outreach/launch-post.md`
rendered), e.g. your canonical post URL.

## "Authored by" note

I built this static pre-commit scanner for AI-agent repos and wrote up what
happened when I measured its false-positive rate on 5 real repositories: a
synthetic corpus said 100%, real repos said ~0%, and fixing two heuristics took
it from 357 findings to 5. The harness and triage labels are committed so the
result is reproducible. It's a review-signal tool for the agent-config layer
(prompts, MCP permissions, keys-in-context), explicitly not a secret-scanner
replacement. Interested in pushback on the detection heuristics.
