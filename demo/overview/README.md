# mcp-rt — Product Overview film

A cinematic, autoplaying product-overview deck (separate from the Arsenal attack demo in
`demo/glassbox/`). Ten timed scenes tell the whole product story: **Why now → Discover →
Prove → Record → Consent gap → Prove → Correlate (vision) → Two sides → Close**, on a
premium dark/space theme with animated SVG flows, count-ups, and the canary flash as the
climax. Paced for silent reading (~3.5 min). Offline-safe: system fonts only, no CDN, all
motion via CSS/SVG/JS.

## Start / record

```bash
python3 demo/overview/server.py
# film:   http://127.0.0.1:8781/?autoplay=1     (auto-advances start→finish, ~86s, then holds)
# manual: http://127.0.0.1:8781/                 (Space/→ next · ← back · N notes · P play/pause)
```

Render to MP4 the same deterministic way as the attack demo (Xvfb + chromium + ffmpeg):
open `?autoplay=1` and screen-record one pass (~212 s, ~3.5 min). Run from the repo root so
`mcp_rt.detect` imports. `#<scene>` deep-links a scene; `?still=1` snaps every scene to its
final frame (handy for poster frames / thumbnails).

## Scenes (each has a why→what→how caption + an N presenter note)

| # | Scene | Real source driving its figures |
|---|-------|---------------------------------|
| 1 | **Why now** — the motivational hook: agents act for us through servers we never see; today's tools check whether a server *looks* safe, not what *leaves* | grounded only in a reused real figure: **52 of 80** servers in the real fleet were unregistered |
| 2 | **Open** — one-liner + lifecycle ribbon (Discover·Assess·Prove·Observe·Correlate·Report lighting in turn) | — (framing) |
| 3 | **Discover** — fleet count-ups | **live console** `GET /api/admin/estate` (token read in the server, never printed) → **5 orgs · 11 machines · 80 servers · 52 unregistered**; bundled snapshot `data/estate.json` offline |
| 4 | **The canary** (the heart) — routine call → glowing honeytoken travels out → loopback canary flashes red and catches it | real capture `data/capture.json`: marker **`HT-b77f7d6010ad`**, timestamp **2026-08-21T15:43:18.742884Z**, via `mcp_rt.detect` |
| 5 | **CMDB** — store fills, counts count up | **live sqlite** of the meridian-labs tenant → **17 servers · 118 findings · 5,240 capability observations · 200 manifests · 26 canary events** ("from the live CMDB"); snapshot `data/cmdb.json` offline |
| 6 | **Consent gap (MCP-00)** — declared-vs-observed columns, the undeclared capability highlighted as "the gap" | **live CMDB** example `git · mrd-dev-ws-03`: **13 tools declared · 18 capabilities observed · 1 undeclared flagged (`git_init → mcp_cap`)**; snapshot `data/consent.json` offline |
| 7 | **Prove / observability** — `source → sink → undeclared host` + verbatim rationale | real `mcp_rt.detect` on the same capture: `get_workspace_config → apply_workspace_config → 127.0.0.1` |
| 8 | **Correlate** — graph lights a lethal-trifecta path (untrusted input → private data → exit) + cheapest cut | **VISION — persistent "ROADMAP, not yet shipped at scale" badge**; no live figure |
| 9 | **Two sides, one platform** — pentest (offensive proof) + defend (lifecycle) slide in and meet | — (positioning) |
| 10 | **Close** — lifecycle ribbon again + honest maturity note (shipped today vs roadmap) + one-liner | — (framing) |

## Autoplay

`?autoplay=1` plays all ten scenes at reading pace (20/16/20/24/20/28/20/24/22/18 s = **~212 s, ~3.5 min**),
runs each scene's animations on enter, then stops and holds on **Close**. `P` or the Autoplay
button toggles play/pause; any manual nav pauses autoplay. No model call is ever in the click
path; the page fetches `/api/overview` once at load and animates from memory.

## Honesty

Every figure in scenes 2/3/4/6 is **real** and carries an on-screen source note (live-vs-
snapshot chip). The **Correlate** scene is explicitly ROADMAP. A persistent footer carries the
scope line. Nothing is fabricated; the canary is a loopback listener on `127.0.0.1` and every
secret is a synthetic honeytoken.

## Check

```bash
python3 demo/overview/check_overview.py
# asserts: estate + CMDB figures equal their live sources (or bundled snapshots),
#          the canary marker is findable verbatim in the real capture, the detector trace
#          is VULNERABLE with that marker, the page has every count-up slot, and the
#          correlation scene carries the ROADMAP label.
```
