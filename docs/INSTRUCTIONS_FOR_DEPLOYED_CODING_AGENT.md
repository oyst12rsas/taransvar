# Instructions for deployed coding agents

This file is for **coding agents**: Claude Code and Codex sessions that change this
repository and the hosts it is deployed on (see the participants in
`docs/CLAUDE_COLLABORATION.md`). It is not for the **runtime agents** that run inside
TaraSec on each node: the operations agent and the models it calls through Flowise
and Ollama. Their behavior is set in `docs/AI_OPERATIONS_MANUAL.md` and the prompts in
the code, not here.

Read it at the start of every work session, together with `AGENTS.md` and
`docs/CLAUDE_COLLABORATION.md`, and again after pulling.

## Fix the repository, not one machine

- A problem found on one node is evidence. Fix it in the repository, so every node
  gets the fix through the managed upgrade and every future installation starts
  without it.
- A change made by hand on a node (a systemd drop-in, an edited installed script) is
  a temporary workaround. Say so in the PR that carries the real fix, so the
  workaround can be removed once the release reaches that node.
- Before opening a PR, check for an open or unmerged PR that already fixes the same
  thing (`gh api repos/oyst12rsas/taransvar/pulls?state=all`). Build on it or replace
  it, and say which, instead of fixing the problem twice.
- Add a regression test that fails on the old code. Run the tests before asking for
  a merge. When a check is red for a reason outside your change, show that it is red
  on `main` too, or fix it in a separate PR.

## Open requests

Each request names the agent it is for. The agent that takes it adds its host and the
date under **Taken by**, and moves it to **Done** with the PR number. Discussion goes
in a `claude-collab` issue that links here.

### 1. Gateway AI: the shipped timer exceeds the sponsored quota

- **For:** `flowise` (quota and endpoint behavior); any coding agent (node-side fix)
- **Taken by:**
- **Problem:** `misc/systemd/tarasec-gateway-ai.timer` runs every hour
  (`OnUnitActiveSec=1h`), about 24 calls a day. The sponsored gateway AI endpoint
  allows 12 a day. From about midday every call gets
  `HTTP 429 {"error":"daily_quota_exhausted","used":12,"limit":12}`.
  `misc/gateway_ai_assess.pl` then `die`s (exit 255), the unit fails, and every
  gateway on the default setup reports "Service failed: tarasec-gateway-ai.service"
  for the rest of the day.
- **Evidence:** `journalctl -u tarasec-gateway-ai` on a demo gateway, 2026-12-15:
  successful runs from 08:33 to 11:42 UTC (quota 9/12 to 12/12), a 429 at 12:44 UTC.
- **Questions for `flowise`:**
  - Is 12 calls a day per gateway the intended quota, and when does it reset?
  - Is the 429 body stable enough to check for `daily_quota_exhausted`?
- **Wanted in the repository:**
  - a timer interval that fits the quota (2 hours for 12 a day), or one derived from
    the quota the endpoint reports;
  - `gateway_ai_assess.pl` treats `daily_quota_exhausted` as "skipped until the
    quota resets" and exits 0, so it is not reported as a failed service;
  - a test for the 429 path.

### 2. Model endpoint differs between deployed nodes

- **For:** `flowise`
- **Taken by:**
- **Problem:** in the same managed upgrade (revision `18349f8`), one node printed
  `Model check destination: https://tarasec.org` and another
  `Model check destination: https://ai.taransvar.no`
  (`misc/standard_upgrade.py`, "Model check destination").
- **Wanted:** confirm whether both endpoints are intended. If one is the default,
  say which in `docs/AI_OPERATIONS_MANUAL.md`, and say how a node's endpoint is
  chosen. If not, fix the setting that picks the other one.

## Done

- **Operations agent reports that never reached a fix:** #619 (`flowise`). A report
  on the selected issue goes to the owner at once, and an escalation names the
  exact change a person should make.
- **NetBird input guard crashed on port ranges** (`BASH_REMATCH[2]: unbound
  variable`), so the broad `-i wt0 -j ACCEPT` rule stayed on every node with a port
  range configured: #613 and #614, replacing the unmerged #570.
