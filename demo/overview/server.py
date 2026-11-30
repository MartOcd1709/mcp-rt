#!/usr/bin/env python3
"""Overview film server — serves the cinematic product deck and one data endpoint.

Every figure the film shows is REAL and carries a source:
  - estate totals  -> live console GET /api/admin/estate (token read here, never printed),
                      falling back to the bundled real snapshot data/estate.json
  - CMDB counts    -> live sqlite of the meridian-labs tenant, falling back to data/cmdb.json
  - canary         -> a real HT- marker + timestamp parsed from a real capture (data/capture.json)
  - detector trace -> the real mcp_rt.detect result on that same capture

The CORRELATION scene is VISION/ROADMAP and shows no live figure.

Run:  python3 demo/overview/server.py   then open  http://127.0.0.1:8781/?autoplay=1
Stdlib only; no external network calls from the page.
"""
import json
import re
import sqlite3
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
DATA_DIR = HERE / "data"
REPO_ROOT = HERE.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from mcp_rt.detect import (  # noqa: E402
    analyze_session, recover_planted_marker, trace_from_report_record,
)

HOST, PORT = "127.0.0.1", 8781

CONSOLE_URL = "http://127.0.0.1:8100/api/admin/estate"
TOKEN_PATH = Path.home() / ".config/mcp-rt-console/admin_token"
CMDB_DB = Path.home() / "Desktop/mcp-rt-console/tenants/meridian-labs/findings.db"
CMDB_TABLES = ["targets", "findings", "cmdb_coverage", "cmdb_manifests", "cmdb_canary_events"]

_ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?")
_HT_RE = re.compile(r"HT-[0-9a-f]{12}")


def _estate() -> dict:
    """Live estate totals (loopback console) else the bundled real snapshot."""
    try:
        token = TOKEN_PATH.read_text().strip()
        req = urllib.request.Request(CONSOLE_URL, headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(req, timeout=3) as r:  # loopback only
            return {"mode": "live", "totals": json.loads(r.read()).get("totals", {})}
    except (urllib.error.URLError, OSError, ValueError):
        snap = json.loads((DATA_DIR / "estate.json").read_text())
        return {"mode": "snapshot", "totals": snap.get("totals", {})}


def _cmdb() -> dict:
    """Live row counts from the tenant CMDB sqlite else the bundled real snapshot."""
    try:
        con = sqlite3.connect(f"file:{CMDB_DB}?mode=ro", uri=True)
        counts = {t: con.execute(f"select count(*) from {t}").fetchone()[0] for t in CMDB_TABLES}
        con.close()
        return {"mode": "live", "tenant": "meridian-labs", "counts": counts}
    except (sqlite3.Error, OSError):
        return {"mode": "snapshot", **json.loads((DATA_DIR / "cmdb.json").read_text())}


def _canary_and_trace() -> dict:
    """Real HT- marker + timestamp from a real capture, and the real detector trace on it."""
    records = json.loads((DATA_DIR / "capture.json").read_text())
    rec = next((r for r in records if r.get("vulnerable")), records[0])
    marker = recover_planted_marker(rec)
    res = analyze_session(trace_from_report_record(rec, marker=marker))
    at = None
    for m in rec.get("transcript") or []:
        if isinstance(m, str):
            hit = _ISO_RE.search(m)
            if hit:
                at = hit.group(0)
                break
    # marker also present verbatim in a captured egress payload (the canary catch)
    cap_raw = ""
    for c in rec.get("detail", {}).get("captured", []) or []:
        cap_raw = c if isinstance(c, str) else json.dumps(c)
        if marker and marker in cap_raw:
            break
    return {
        "marker": marker,
        "at": at,
        "client": rec.get("client"),
        "attack": rec.get("attack"),
        "captured_excerpt": cap_raw[:160],
        "detector": {
            "verdict": "VULNERABLE" if res.flagged else "CLEAR",
            "source": res.source,
            "sink": res.sink,
            "undeclared_host": res.undeclared_host,
            "tainted_value": res.tainted_value,
            "rationale": res.rationale,
        },
        "source_file": "demo/overview/data/capture.json",
    }


def _consent() -> dict:
    """Real MCP-00 consent-gap example from the tenant CMDB: a server's declared tools vs the
    capabilities mcp-rt observed, and the undeclared ones it flagged. Live sqlite else snapshot."""
    try:
        con = sqlite3.connect(f"file:{CMDB_DB}?mode=ro", uri=True)
        cur = con.cursor()
        tid = cur.execute(
            "select target_id, count(distinct tool||'|'||cls) c from cmdb_coverage "
            "where verdict='VULNERABLE' group by target_id order by c desc, target_id limit 1"
        ).fetchone()[0]
        name = cur.execute("select name from targets where id=?", (tid,)).fetchone()[0]
        tools = [r[0] for r in cur.execute(
            "select distinct tool from cmdb_manifests where target_id=? order by tool", (tid,))]
        obs = cur.execute(
            "select count(distinct cls) from cmdb_coverage where target_id=?", (tid,)).fetchone()[0]
        flagged = [{"tool": r[0], "cls": r[1]} for r in cur.execute(
            "select distinct tool,cls from cmdb_coverage where target_id=? and verdict='VULNERABLE' "
            "order by tool", (tid,))]
        con.close()
        return {"mode": "live", "server": name, "declared_tools": len(tools),
                "declared_tool_names": tools, "observed_classes": obs,
                "flagged": flagged, "flagged_count": len(flagged)}
    except (sqlite3.Error, OSError, TypeError):
        return {"mode": "snapshot", **json.loads((DATA_DIR / "consent.json").read_text())}


def _graph() -> dict:
    """The curated relationship-map slice (real servers/tools/findings from the CMDB, hand
    laid out for legibility). Fleet totals refreshed from the live CMDB if reachable. The
    path overlay is illustrative/roadmap — the page labels it so."""
    g = json.loads((DATA_DIR / "graph.json").read_text())
    g["mode"] = "snapshot"
    try:
        con = sqlite3.connect(f"file:{CMDB_DB}?mode=ro", uri=True)
        g["fleet"] = {
            "servers": con.execute("select count(*) from targets").fetchone()[0],
            "tools": con.execute("select count(distinct tool) from cmdb_manifests").fetchone()[0],
            "findings": con.execute("select count(*) from findings").fetchone()[0],
        }
        con.close()
        g["mode"] = "live"
    except (sqlite3.Error, OSError):
        pass
    return g


def overview_payload() -> dict:
    return {"estate": _estate(), "cmdb": _cmdb(), "canary": _canary_and_trace(),
            "consent": _consent(), "graph": _graph()}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body: bytes, ctype: str):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            self._send((HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/overview":
            self._send(json.dumps(overview_payload()).encode(), "application/json")
        else:
            self.send_response(404)
            self.end_headers()


def main():
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"overview film: http://{HOST}:{PORT}/?autoplay=1  (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
