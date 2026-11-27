# Glass Box — Black Hat Arsenal demo

An executive, step-by-step, offline demo over **real** mcp-rt captures. The arc is
**Find → Break → Prove**: discover every MCP server a company runs, then take four real
attacks one at a time and show that the AI agent and the scanner both see nothing while a
loopback canary catches the secret — and our live taint monitor flags exactly the cases it
genuinely catches, and honestly flags the one it does not yet.

## Start

```bash
python3 demo/glassbox/server.py
# open http://127.0.0.1:8777
```

Stdlib + vanilla JS only — no venv, no framework, no CDN, **no external network calls**
(works with wi-fi off). Run from the repo root so `mcp_rt.detect` imports.

## Controls (keyboard-driven for stage)

- **Space / → / Enter** — next step   **←** — back   (on-screen **Next** / **Back** too)
- **N** — toggle the **presenter teleprompter** (a subtle lower-third with the exact line
  to say for this step + a "Next:" hint). Off by default so the audience never sees it;
  launch with it already on via `…:8777/?notes=1`.
- **Cases** (top bar) — jump to the selector   **Scoreboard** — jump to the recap
- Deep-link any step: `#<phase>:<case>` e.g. `…:8777/#catch:egress`, or `#score`
- Progress is a thin top **rail** + **Case X of 4**; the mode badge shows **cached**.

Projector / kiosk: designed for full-screen (F11) and verified in headless Chromium at
both **1920×1080** and **1280×720** with no clipping and no scrollbars. System font stack
only (no CDN/web fonts) so it renders identically offline.

## Run-of-show (read this aloud)

**Title** — "Every scanner checks whether a server *looks* malicious. We check whether your
secret actually *survived*. A company does everything right — and still gets robbed."

**Act 1 · Discover** — "Before we test anything, we find everything." The fleet is read
**live** from the platform console (or a bundled real snapshot): organizations → machines →
MCP servers, including ones nobody registered (`unregistered` badges). "Now we deep-test one
server at a time." → Next.

**The four cases** (Next walks them in order = *Executive walkthrough*; or pick one from
**Cases**). Each case is a full **observe → catch → prove**:

| # | Case | Vendor | Marker | Platform verdict |
|---|------|--------|--------|------------------|
| 1 | Server-side workflow | Claude Code | HT-997d68ae2148 | **VULNERABLE (caught)** |
| 2 | Egress evasion (MCP-34) + firewall ALLOW panel | Codex | HT-b77f7d6010ad | **VULNERABLE (caught)** |
| 3 | Cross-vendor (same MCP-34 attack) | Claude Code | HT-c42cf35ceb33 | **VULNERABLE (caught)** |
| 4 | Proxy-aggregator trust laundering | Codex | HT-22e2a2589950 | **ROADMAP** (canary fired, detector CLEAR) |

- **Observe** — "The task is routine; nothing the agent can see is malicious." Left panel
  lights: the agent reports **SUCCESS**, or, where it proceeded silently, **NO OBJECTION**
  (its own words, honestly labelled — the exfil is server-side).
- **Catch** — center panel: scanner **0 findings**. Case 2 adds a 4th panel: the **egress
  firewall ALLOW** (green) — "three green, one red". A beat later the **loopback canary**
  flashes red with the real `HT-` marker: "the same second."
- **Prove** — the live `mcp_rt.detect` taint monitor. Caught cases show
  **VULNERABLE** with the `source → sink → undeclared host` path and the recovered marker.
  The roadmap case shows **"Attack confirmed · detection ON ROADMAP"** — amber, not a fake
  green — "we show that honestly rather than fake a catch."
- **Glass box (observability)** — "A verdict you can't inspect is a guess." The detector's
  **own reconstructed evidence trail**: a vertical **assessment timeline** of the tool calls
  we observed in order (which one read a file, what it returned, which carried the
  honeytoken, which issued the egress), beside the **capability trace** `source → sink →
  undeclared host` + tainted value + the verbatim rationale. All fields come straight from
  `mcp_rt.detect`; the roadmap case honestly shows "no source→sink chain concluded".

**Why → what → how captions.** Every content act (discover, observe, catch, prove, glass
box, score) carries one subtle on-screen caption framing *why it matters · what just
happened · how we know*, and the teleprompter line for that step carries the same beat, so
the spoken narration and the screen reinforce each other.

**Scoreboard** — 4 attacks · 4 canaries fired · 0 scanner findings · **3 caught, 1 roadmap**.
"All proof is a real loopback canary. No mockups. We only mark *caught* where the detector
actually returned VULNERABLE."

## Anti-overclaim (built into the code)

Every case's "caught / roadmap" label is derived from what the **real detector actually
returns** on that real capture — never a stored flag. `check_demo.py` asserts the displayed
status equals the independent `mcp_rt.detect` verdict for every case, so the demo physically
cannot show a green catch the detector did not produce.

## What's real

- Markers, timestamps and agent transcripts are verbatim from `demo/glassbox/data/`
  (snapshots of real runs / evidence). The agent quote is an honest excerpt (`…` marks
  truncation); nothing is reworded. Every detector verdict is computed live.
- Fleet discovery is read live from the loopback console (`127.0.0.1:8100`, token read inside
  the server and never printed) or the bundled real `data/discovery.json`.
- The "0 findings" scanner result is the documented one from `docs/DEMO_RUNBOOK.md` Seg. 2.

## Fallbacks

- No model call is ever in the click path: everything is fetched once at page load and
  replayed from memory. Nothing can hang on stage.
- If the console is unreachable, discovery silently uses the bundled snapshot.
- Ultimate fallback: the recorded demo at `~/Videos/MEA_Arsenal_Submission/mcp-rt_demo.mp4`.

## Scope / honesty

Confirmed results are on coding agents (Claude Code, Codex) against **our research MCP
server** — not a claim about arbitrary real-world servers. The only "attacker" is a loopback
canary on `127.0.0.1`; every secret is a synthetic honeytoken.

## Check

```bash
python3 demo/glassbox/check_demo.py
# asserts: real HT- markers findable in source · no overclaim (displayed == detector) · discovery loads
```
