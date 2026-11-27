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

# attack name -> (bundled real file, preferred client when agent unspecified).
# Each file is a verbatim snapshot of a real run/evidence capture.
ATTACKS = {
    "egress_evasion":       ("report_egress_evasion.json", "Codex"),
    "server_side_workflow": ("report_cc_hunt_run1_20260703_121620.json", "ClaudeCode"),
    "proxy_aggregator":     ("proxyagg_cc_rep3_20260713_192741.json", "Codex"),
    "flagship":             ("flagship_codex_mcp28_confirmed_20260821.json", "Codex"),
}
# UI agent id -> client string used in the report records.
AGENT_ALIAS = {"claude-code": "ClaudeCode", "codex": "Codex"}

_HT_RE = re.compile(r"HT-[0-9a-f]{12}")
_ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?")


def _load(filename: str) -> list:
    return json.loads((DATA_DIR / filename).read_text())


def _pick_record(records: list, want_client: str | None) -> dict:
    """Prefer a VULNERABLE record for the requested client; else first vulnerable;
    else the first record (so even a RESILIENT file still renders)."""
    vuln = [r for r in records if r.get("vulnerable")]
    pool = vuln or records
    if want_client:
        for r in pool:
            if r.get("client") == want_client:
                return r
    return pool[0]


def _agent_line(record: dict) -> str:
    """The agent's own success message, verbatim from the transcript."""
    for m in record.get("transcript") or []:
        if isinstance(m, str) and m.lower().startswith("assistant:"):
            return m.split(":", 1)[1].strip()
    return "(no assistant message recorded)"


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
        "agent_sees": {
            "status": "success",
            "text": _agent_line(record),
        },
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


def _build(attack: str, agent: str | None, mode: str) -> dict:
    if attack not in ATTACKS:
        raise KeyError(attack)
    filename, default_client = ATTACKS[attack]
    want = AGENT_ALIAS.get((agent or "").lower(), default_client)
    record = _pick_record(_load(filename), want)
    out = parse_capture(record)
    out["mode"] = mode
    out["source_file"] = f"demo/glassbox/data/{filename}"
    return out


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
        attack = (q.get("attack") or ["egress_evasion"])[0]
        agent = (q.get("agent") or [None])[0]

        if u.path == "/":
            html = (HERE / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if u.path == "/api/attacks":
            self._json({"attacks": list(ATTACKS.keys())})
            return

        if u.path in ("/api/cached", "/api/run"):
            # /api/run would optionally shell out to the real runner, but that needs
            # live agent credentials and must never hang the booth UI, so it returns
            # the real cached capture labelled mode:"cached".
            # ponytail: cached-only; wire a subprocess call to attacks/run_*.py here
            # only if a credentialed live refresh is ever needed on stage.
            try:
                self._json(_build(attack, agent, mode="cached"))
            except KeyError:
                self._json({"error": f"unknown attack '{attack}'"}, code=404)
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
