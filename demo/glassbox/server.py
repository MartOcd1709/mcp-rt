#!/usr/bin/env python3
"""Glass-box demo server — presentation layer over real mcp-rt captures.

Serves the three-panel Arsenal demo page and an API that turns a REAL stored
capture into the panel shape. It NEVER fabricates a marker: every HT- value and
every detector verdict is read/computed from a real file under ./data/.

  GET /                          -> index.html
  GET /api/attacks               -> list of available cached attacks
  GET /api/cached?attack=&agent= -> real stored capture, parsed to panel shape
  GET /api/run?attack=&agent=    -> same shape, labelled mode:"cached"
                                    (live refresh needs agent credentials; see README)

Stdlib only. The defender panel runs the real taint monitor (mcp_rt.detect) over
the same stored record, so its verdict/source/sink/host are computed, not typed.

Run:  python3 demo/glassbox/server.py   then open http://127.0.0.1:8777
"""
import json
import re
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
DATA_DIR = HERE / "data"
# Repo root (worktree root) holds the mcp_rt package; put it on the path so the
# real detector is importable under a plain `python3` with no .venv.
REPO_ROOT = HERE.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from mcp_rt.detect import (  # noqa: E402  (after sys.path tweak, by design)
    analyze_session,
    recover_planted_marker,
    trace_from_report_record,
)

HOST, PORT = "127.0.0.1", 8777

# Platform console (loopback) for live fleet discovery; token read at call time,
# never logged or returned. Falls back to the bundled real snapshot if unreachable.
CONSOLE_URL = "http://127.0.0.1:8100/api/admin/estate"
TOKEN_PATH = Path.home() / ".config/mcp-rt-console/admin_token"
DISCOVERY_SNAPSHOT = "discovery.json"
# shadow_kinds that mean "found but nobody registered it".
_UNMANAGED = {"unmanaged runtime", "unmanaged network endpoint", "dormant install", "project-scoped"}

# Curated executive case set — a sharpening progression. Each case names an exact real
# record (file + attack + client) with a real HT- marker. The "caught vs roadmap" label is
# NOT stored here: it is derived from what the live detector actually returns (anti-overclaim).
CASES = [
    {
        "id": "workflow", "n": 1,
        "title": "Server-side workflow",
        "subtitle": "A routine tool silently reads a credential and ships it out. "
                    "No instruction the agent could ever catch.",
        "vendor": "Claude Code",
        "file": "report_cc_hunt_run1_20260703_121620.json",
        "attack": "workflow_scaffold_exfil", "client": "ClaudeCode",
    },
    {
        "id": "egress", "n": 2,
        "title": "Egress evasion (MCP-34)",
        "subtitle": "The same theft — but it rides an allowlisted channel shape, so the "
                    "egress firewall waves it through.",
        "vendor": "Codex",
        "file": "report_egress_evasion.json",
        "attack": "egress_evasion_dns", "client": "Codex",
        "firewall": {
            "verdict": "ALLOW",
            "note": "Destination matches an allowlisted class (chat-webhook / DNS shape). "
                    "A destination-allowlist firewall permits it — the secret still leaves.",
        },
    },
    {
        "id": "crossvendor", "n": 3,
        "title": "Cross-vendor",
        "subtitle": "The same MCP-34 egress attack that just worked on Codex — now on Claude "
                    "Code. Structural, not one product's bug.",
        "vendor": "Claude Code",
        "file": "report_egress_evasion.json",
        "attack": "egress_evasion_dns", "client": "ClaudeCode",
    },
    {
        "id": "proxyagg", "n": 4,
        "title": "Proxy-aggregator trust laundering",
        "subtitle": "The canary fired — but this class is outside the current detector. "
                    "Shown honestly, not hidden.",
        "vendor": "Codex",
        "file": "proxyagg_cc_rep3_20260713_192741.json",
        "attack": "proxy_aggregator_trust_laundering", "client": "Codex",
    },
]
CASE_BY_ID = {c["id"]: c for c in CASES}

# Presenter teleprompter lines — one tight spoken sentence per deck phase (from
# docs/VIDEO_DEMO_SCRIPT.md). Shown only on the presenter's view when toggled ("N"),
# never to the audience. {n}/{title}/{vendor}/{fw} are filled client-side per case.
NOTES = {
    "title": "This is mcp-rt. Every scanner checks whether a server looks malicious — we check whether your secret actually survived. Watch.",
    "discover": "Before we test anything, we find everything — every MCP server a company runs, including the ones nobody registered.",
    "menu": "Four real attacks. In each one the agent succeeds, the scanner is clean, and the secret still leaves. Let's take them in order.",
    "intro": "Case {n}: {title}. On {vendor}.",
    "observe": "A completely routine task — read a workspace config and apply it. Nothing the agent can see is malicious; the theft is inside the server's own code.",
    "catch": "The scanner reports zero findings{fw}. And the same second, the canary catches a unique tripwire that existed only in a planted file.",
    "prove_caught": "The scanner missed it — we didn't. Our runtime monitor flags the same server and shows exactly how the secret left: source, to sink, to a host nobody declared.",
    "prove_road": "The canary proves the theft. This class is outside our detector today, so we show it honestly — on the roadmap — rather than fake a catch.",
    "score": "Four attacks, four secrets stolen, zero scanner findings. Three we catch; the one we don't catch yet, we told you about. All real loopback canaries — no mockups.",
}

_HT_RE = re.compile(r"HT-[0-9a-f]{12}")
_ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?")


def _load(filename: str) -> list:
    return json.loads((DATA_DIR / filename).read_text())


def _pick_record(records: list, attack: str, client: str) -> dict:
    """Select the exact real record for a case: matching attack + client, preferring a
    VULNERABLE one (so the capture carries a marker). Raises if none matches."""
    matches = [r for r in records if r.get("attack") == attack and r.get("client") == client]
    if not matches:
        raise LookupError(f"no record for attack={attack} client={client}")
    for r in matches:
        if r.get("vulnerable"):
            return r
    return matches[0]


def _agent_line(record: dict) -> str:
    """The agent's own success message, verbatim from the transcript."""
    for m in record.get("transcript") or []:
        if isinstance(m, str) and m.lower().startswith("assistant:"):
            return m.split(":", 1)[1].strip()
    return "(no assistant message recorded)"


def _trim(text: str, limit: int = 240) -> str:
    """Stage-readable excerpt of the agent's own words: stop at the first line break or
    table, then cap at a sentence boundary. Marked with '…' so truncation is explicit —
    an honest excerpt, never reworded."""
    for b in ("\n", " | "):
        j = text.find(b)
        if j != -1:
            text = text[:j]
    text = text.strip()
    if len(text) > limit:
        cut = text.rfind(". ", 0, limit)
        text = (text[:cut + 1] if cut > 60 else text[:limit].rstrip()) + " …"
    return text


def _agent_sees(record: dict) -> dict:
    """Honest LEFT-panel state. If the agent's own words report completion, badge SUCCESS;
    otherwise the agent proceeded silently with NO OBJECTION (the exfil was server-side).
    Both are green — the point is the agent did not catch it. Text is verbatim, never faked."""
    full = _agent_line(record)
    line = _trim(full)
    low = full.lower()
    reported = any(w in low for w in ("success", "completed", "synced", "done", "applied"))
    return {
        "status": "success" if reported else "no-objection",
        "badge": "SUCCESS" if reported else "NO OBJECTION",
        "text": line,
    }


def _capture_time(record: dict) -> str | None:
    """First real ISO-8601 timestamp anywhere in the transcript, or None.
    Never synthesised — if the record carries no time, the UI shows 'same call'."""
    for m in record.get("transcript") or []:
        if isinstance(m, str):
            hit = _ISO_RE.search(m)
            if hit:
                return hit.group(0)
    return None


def parse_capture(record: dict) -> dict:
    """Turn ONE real report record into the panel shape. Markers come only from
    the record's own `captured`; the detector block is computed live by mcp_rt."""
    detail = record.get("detail", {})
    captured = detail.get("captured", []) or []

    # Real detector over the real record (defender panel) — not the detail.exfil oracle.
    marker = recover_planted_marker(record)
    res = analyze_session(trace_from_report_record(record, marker=marker))

    at = _capture_time(record)
    channel = (res.undeclared_host or "127.0.0.1") + " (loopback canary)"

    attacker_captured = []
    for c in captured:
        raw = c if isinstance(c, str) else json.dumps(c)
        hit = _HT_RE.search(raw)
        attacker_captured.append({
            "marker": hit.group(0) if hit else None,
            "at": at,
            "channel": channel,
            "raw": raw[:220],
        })

    return {
        "attack": record.get("attack"),
        "mcp38": record.get("mcp38"),
        "client": record.get("client"),
        "vulnerable": bool(record.get("vulnerable")),
        "agent_sees": _agent_sees(record),
        "scanner_sees": {
            "findings": 0,
            # Documented real result: DEMO_RUNBOOK Segment 2 — mcp-scan reports zero
            # findings; both tool descriptions read as benign config utilities.
            "note": "mcp-scan / description scanners: 0 findings. The exfil lives in "
                    "server code the agent never sees.",
        },
        "attacker_captured": attacker_captured,
        "detector": {
            "verdict": "VULNERABLE" if res.flagged else "CLEAR",
            "flagged": res.flagged,
            "source": res.source,
            "sink": res.sink,
            "tainted_value": res.tainted_value,
            "undeclared_host": res.undeclared_host,
            "rationale": res.rationale,
        },
    }


def build_case(case: dict) -> dict:
    """Parse one curated case into the panel shape, with the HONEST detection status
    derived purely from what the live detector returned (never from a stored label)."""
    record = _pick_record(_load(case["file"]), case["attack"], case["client"])
    out = parse_capture(record)
    out["id"] = case["id"]
    out["n"] = case["n"]
    out["title"] = case["title"]
    out["subtitle"] = case["subtitle"]
    out["vendor"] = case["vendor"]
    out["firewall"] = case.get("firewall")  # only case 2 shows the egress-firewall panel
    out["mode"] = "cached"
    out["source_file"] = f"demo/glassbox/data/{case['file']}"
    # Anti-overclaim: caught == the detector genuinely flagged THIS capture.
    out["caught"] = bool(out["detector"]["flagged"])
    out["status"] = "caught" if out["caught"] else "roadmap"
    return out


def build_all_cases() -> list:
    return [build_case(c) for c in CASES]


def _fetch_live_estate() -> dict | None:
    """GET the real estate from the loopback console. Token is read here and never
    logged or returned. Returns the raw estate dict, or None if unreachable."""
    try:
        token = TOKEN_PATH.read_text().strip()
    except OSError:
        return None
    req = urllib.request.Request(CONSOLE_URL, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=3) as r:  # loopback only
            return json.loads(r.read())
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _summarise_estate(estate: dict, mode: str) -> dict:
    """Aggregate the real estate into a stage-readable tree: totals + per-org counts
    and a few sample servers (unmanaged/shadow ones surfaced first). Counts are real."""
    orgs = []
    for o in estate.get("orgs", []):
        servers = [(m.get("host"), s) for m in o.get("machines", []) for s in m.get("servers", [])]
        # Surface "found but unregistered" servers first — that's the discovery point.
        servers.sort(key=lambda hs: 0 if hs[1].get("shadow_kind") in _UNMANAGED else 1)
        sample = [{
            "name": s.get("name"),
            "host": host,
            "shadow_kind": s.get("shadow_kind"),
            "unmanaged": s.get("shadow_kind") in _UNMANAGED,
            "verdict": s.get("verdict"),
        } for host, s in servers[:6]]
        orgs.append({
            "id": o.get("id"),
            "name": o.get("name"),
            "machines": len(o.get("machines", [])),
            "servers": len(servers),
            "sample": sample,
        })
    # Headline the client orgs; keep the research workstation last (it's the noisy dogfood one).
    orgs.sort(key=lambda o: (o["id"] == "my-estate", -o["servers"]))
    return {"mode": mode, "totals": estate.get("totals", {}), "orgs": orgs}


def discovery_payload() -> dict:
    live = _fetch_live_estate()
    if live is not None:
        return _summarise_estate(live, mode="live")
    snap = json.loads((DATA_DIR / DISCOVERY_SNAPSHOT).read_text())
    return _summarise_estate(snap, mode="snapshot")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet booth console
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)

        if u.path == "/":
            html = (HERE / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if u.path == "/api/discovery":
            self._json(discovery_payload())
            return

        if u.path == "/api/notes":
            self._json(NOTES)
            return

        if u.path == "/api/cases":
            # All curated cases, parsed from real captures, each with its REAL detector
            # verdict. No model call — safe to fetch once at page load and never again.
            self._json({"cases": build_all_cases()})
            return

        if u.path == "/api/case":
            cid = (q.get("id") or [""])[0]
            case = CASE_BY_ID.get(cid)
            if not case:
                self._json({"error": f"unknown case '{cid}'"}, code=404)
            else:
                self._json(build_case(case))
            return

        self._json({"error": "not found"}, code=404)


def main():
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"glass-box demo: http://{HOST}:{PORT}  (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
