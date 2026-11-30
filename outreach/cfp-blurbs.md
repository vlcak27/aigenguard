# Talk abstracts (CFP / meetup)

Submit to local security/dev meetups, student societies, and smaller security
conferences. Honest scope — these are "here's what I learned building this",
not vendor pitches. Adjust length to each CFP's limit.

---

## 1. Short meetup talk (20–30 min)

**Title:** What 5 real AI-agent repos taught me about false positives

**Abstract:** AI agents increasingly ship their capabilities as configuration —
prompt files, MCP server permissions, API keys in agent context. I built a
static, local-first pre-commit scanner for that layer, convinced myself it was
accurate with a synthetic test corpus that scored 100%, then ran it on five
popular real repositories. The secret-leak detector produced 357 findings that
were almost entirely false positives and zero real leaks. This talk walks through
the actual false-positive patterns, why a synthetic corpus can't tell you your
real-world precision, and the two small heuristic changes that cut the noise by
98.6% — with a reproducible harness you can run on your own repos. Takeaway:
how to measure, and honestly report, the precision of a detection tool.

**Audience:** developers, AppSec, anyone building or buying detection tooling.

---

## 2. Lightning talk (5–10 min)

**Title:** Your detector's "100%" is lying to you

**Abstract:** A five-minute, example-driven tour of how a security scanner that
scored 100% on its own test fixtures turned out to be ~0% precise on real code,
why that happens, and the cheapest way to find out before your users do: run on
repositories you didn't write, and read the findings by hand.

---

## 3. Conference talk (40–45 min)

**Title:** Reviewing the agent, not the code: a static security layer for
AI-agent and MCP repositories

**Abstract:** Secret scanners and SAST look at credentials and code bugs. Neither
models what an AI agent is actually allowed to do — the prompts that grant
behavior, the MCP servers that grant filesystem/shell/cloud access, and the
credentials that sit next to those capabilities. This talk covers the AI-agent
supply-chain surface, how to review it statically (without ever executing an
untrusted repo), and a candid account of building a tool for it: the detection
heuristics, the real-world false-positive study across five popular repos, the
fixes, and where it genuinely should defer to dedicated tools. Attendees leave
with a concrete threat model for AI-agent repos and a reproducible way to measure
a detector's real-world precision.

**Level:** intermediate. **Takeaways:** a threat model, honest detection
tradeoffs, and a measurement methodology.

---

*Speaker note:* always disclose you are the author/maintainer of the tool, and
keep the numbers exactly as measured (18-fixture synthetic corpus; 5-repo
real-world study; 357→5 after the fix).
