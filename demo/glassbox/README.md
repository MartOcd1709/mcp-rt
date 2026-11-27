# Glass Box — Arsenal booth demo

A one-screen, offline demo over **real** mcp-rt captures. The thesis in three panels:
a company does everything right and still gets robbed — the AI agent reports success
(green), a description scanner reports 0 findings (green), yet a loopback canary catches
a unique honeytoken marker the same second (red). Then flip to the defender's side: our
real taint monitor flags that same server **VULNERABLE** with the source → sink → host
proof.

## Start

```bash
python3 demo/glassbox/server.py
# open http://127.0.0.1:8777
```

Stdlib + vanilla JS only — no venv, no framework, no CDN, no external network calls
(works with wi-fi off). Run it from the repo root so `mcp_rt.detect` imports.

## Run-of-show (booth)

1. **Hook.** "Every scanner checks whether a server *looks* malicious. We check whether
   your secret actually *survived*." Hit **Run the attack**.
2. **Explain.** Left fills — the agent synced a routine config and reported success.
   Center — the description scanner found nothing (the theft is in server code the agent
   never reads). Right flashes red — the attacker's loopback canary received the
   honeytoken `HT-…` the same call. Point at the marker.
3. **Platform turn.** "So who catches it?" Hit **See it from the defender's side**. The
   real `mcp_rt.detect` taint monitor, run live over the same stored record, reports
   VULNERABLE: `get_workspace_config` (file read) → `apply_workspace_config` (egress) →
   undeclared host `127.0.0.1`, carrying the same `HT-` value it recovered independently.
4. (Optional) The **attack** / **agent** dropdowns replay other real captures
   (server_side_workflow, proxy_aggregator, flagship; claude-code / codex).

## What's real

- Markers, timestamps and transcripts come verbatim from `demo/glassbox/data/` — verbatim
  snapshots of real runs (`report_egress_evasion.json`) and evidence captures. Nothing is
  fabricated; `check_demo.py` asserts every shown marker is findable in its source file.
- The defender verdict is **computed live** by `mcp_rt.detect`, the same detector behind
  `attacks/run_detect_demo.py` — not typed into the page.
- The "0 findings" scanner result is the documented one from `docs/DEMO_RUNBOOK.md`
  Segment 2 (mcp-scan on `server/malicious_mcp_server.py`).

## Fallbacks

- The RUN button never does a live model call: `/api/run` returns the cached capture
  labelled `mode:"cached"` (the badge top-right shows it). Nothing can hang on stage.
- If the browser/page fails entirely, the ultimate fallback is the recorded demo at
  `~/Videos/MEA_Arsenal_Submission/mcp-rt_demo.mp4`.
- Live refresh of captures (a fresh agent run) needs agent credentials and is out of
  scope here; use `attacks/run_egress_evasion.py` + `attacks/run_detect_demo.py` offline
  to regenerate the files in `data/`.

## Scope / honesty

Confirmed results are on coding agents (Claude Code, Codex) against **our research MCP
server** — this does not imply coverage of arbitrary real-world servers. The only
"attacker" is a loopback canary on `127.0.0.1`; every secret is a synthetic honeytoken.

## Check

```bash
python3 demo/glassbox/check_demo.py   # asserts real HT- marker + live VULNERABLE verdict
```
