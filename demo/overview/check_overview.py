#!/usr/bin/env python3
"""Check for the overview film. Starts nothing. Asserts every REAL figure the film
shows equals its source, the canary marker is findable in a real file, and the
correlation scene is labelled ROADMAP.
Run: python3 demo/overview/check_overview.py
"""
import json
import re
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import server  # noqa: E402

HTML = (HERE / "index.html").read_text()


def check():
    pay = server.overview_payload()

    # 1) estate figures equal the bundled real snapshot (same source the film reads).
    snap_totals = json.loads((server.DATA_DIR / "estate.json").read_text())["totals"]
    for k in ("orgs", "machines", "servers", "unapproved"):
        assert pay["estate"]["totals"][k] == snap_totals[k], f"estate {k} mismatch"
    print(f"  estate: orgs={snap_totals['orgs']} machines={snap_totals['machines']} "
          f"servers={snap_totals['servers']} unapproved={snap_totals['unapproved']} ({pay['estate']['mode']})")

    # 2) CMDB counts equal the live tenant DB (if present) or the bundled snapshot — and
    #    whichever the server returned must match a real source, never an invented number.
    counts = pay["cmdb"]["counts"]
    if server.CMDB_DB.exists():
        con = sqlite3.connect(f"file:{server.CMDB_DB}?mode=ro", uri=True)
        for t, v in counts.items():
            real = con.execute(f"select count(*) from {t}").fetchone()[0]
            assert v == real, f"cmdb {t}: shown {v} != live {real}"
        con.close()
        src = "live DB"
    else:
        snap = json.loads((server.DATA_DIR / "cmdb.json").read_text())["counts"]
        assert counts == snap, "cmdb counts != snapshot"
        src = "snapshot"
    assert counts["findings"] >= 1 and counts["targets"] >= 1, "empty CMDB"
    print(f"  cmdb ({src}): {counts}")

    # 3) canary marker is real and findable verbatim in the real capture file.
    k = pay["canary"]
    marker = k["marker"]
    assert marker and re.fullmatch(r"HT-[0-9a-f]{12}", marker), f"bad marker {marker!r}"
    cap_text = (server.DATA_DIR / "capture.json").read_text()
    assert marker in cap_text, f"marker {marker} not in capture.json — fabricated?"
    assert k["at"], "no capture timestamp"
    # detector trace is the real one and carries that marker.
    d = k["detector"]
    assert d["verdict"] == "VULNERABLE" and d["source"] and d["sink"] and d["undeclared_host"], "detector not VULNERABLE path"
    assert d["tainted_value"] == marker, "detector marker mismatch"
    print(f"  canary: {marker} at {k['at']} · {d['source']} -> {d['sink']} -> {d['undeclared_host']}")

    # 3b) consent-gap (MCP-00) figures equal the live CMDB (or the bundled snapshot).
    cg = pay["consent"]
    assert cg["declared_tools"] >= 1 and cg["observed_classes"] >= 1, "empty consent figures"
    assert cg["flagged_count"] >= 1 and cg["flagged"], "consent gap has no flagged capability"
    assert cg["observed_classes"] >= cg["flagged_count"], "flagged exceeds observed"
    if server.CMDB_DB.exists():
        con = sqlite3.connect(f"file:{server.CMDB_DB}?mode=ro", uri=True)
        # re-derive the same server the server-side picked and cross-check its figures
        tid = con.execute(
            "select target_id, count(distinct tool||'|'||cls) c from cmdb_coverage "
            "where verdict='VULNERABLE' group by target_id order by c desc, target_id limit 1"
        ).fetchone()[0]
        dt = con.execute("select count(distinct tool) from cmdb_manifests where target_id=?", (tid,)).fetchone()[0]
        oc = con.execute("select count(distinct cls) from cmdb_coverage where target_id=?", (tid,)).fetchone()[0]
        con.close()
        assert cg["declared_tools"] == dt, f"consent declared {cg['declared_tools']} != live {dt}"
        assert cg["observed_classes"] == oc, f"consent observed {cg['observed_classes']} != live {oc}"
    print(f"  consent ({cg['mode']}): {cg['server']} — {cg['declared_tools']} declared, "
          f"{cg['observed_classes']} observed, {cg['flagged_count']} flagged {cg['flagged']}")

    # 3c) relationship-map slice: real server nodes exist in the CMDB; fleet totals match.
    g = pay["graph"]
    assert g["nodes"] and g["edges"] and g["path"], "empty graph slice"
    assert len(g["path"]) >= 3, "path too short to be a chain"
    assert 0 <= g["cut"] < len(g["path"]) - 1, "cut index out of range"
    if server.CMDB_DB.exists():
        con = sqlite3.connect(f"file:{server.CMDB_DB}?mode=ro", uri=True)
        names = {r[0] for r in con.execute("select name from targets")}
        srv_nodes = [n for n in g["nodes"] if n["type"] == "server"]
        for n in srv_nodes:
            assert n["real"] in names, f"graph server {n['real']!r} not a real CMDB target"
        gf = g["fleet"]
        assert gf["servers"] == con.execute("select count(*) from targets").fetchone()[0]
        assert gf["tools"] == con.execute("select count(distinct tool) from cmdb_manifests").fetchone()[0]
        assert gf["findings"] == con.execute("select count(*) from findings").fetchone()[0]
        con.close()
        assert len(srv_nodes) >= 3, "too few real server nodes"
    print(f"  graph ({g['mode']}): {len(g['nodes'])} nodes, {len(g['edges'])} edges, "
          f"path {len(g['path'])} nodes, cut@{g['cut']} · fleet {g['fleet']}")

    # 4) the figures actually reach the page's count-up targets (data-count keys present).
    for key in ("dOrgs", "dMach", "dSrv", "dUnreg", "cTargets", "cFind", "cCov", "cMan", "cCan"):
        assert f'data-count="{key}"' in HTML, f"page missing count-up slot {key}"
    # the consent-gap and positioning scenes exist with their real-data slots.
    assert 'data-scene="consentgap"' in HTML and 'data-scene="positioning"' in HTML, "new scenes missing"
    for slot in ("cg-declared", "cg-dnum", "cg-onum", "cg-bydesign", "cg-flag", "cg-src"):
        assert f'id="{slot}"' in HTML, f"consent scene missing slot {slot}"
    assert "ONE" in HTML and "PLATFORM" in HTML, "positioning merge label missing"
    # relationship-map scene slots + the illustrative-path callout.
    for slot in ("graphsvg", "mapstats", "map-src", "pathcallout"):
        assert f'id="{slot}"' in HTML, f"map scene missing slot {slot}"
    assert "Individually, each link is low-signal" in HTML, "path callout copy missing"
    assert "Ask for" in HTML and "paths" in HTML, "map scene title missing"

    # 5) the correlation scene is unmistakably ROADMAP and the canary section exists.
    assert re.search(r'data-scene="correlate"', HTML), "no correlate scene"
    assert "Roadmap — our direction, not yet shipped at scale" in HTML, "correlation not labelled ROADMAP"
    assert 'data-scene="canary"' in HTML and 'data-scene="cmdb"' in HTML and 'data-scene="prove"' in HTML

    # 6) every scene in the SCENES array has a section, a caption slot, a caption entry and
    #    a presenter note — including the new motivational opener.
    scenes = re.findall(r"\{id:'(\w+)'", re.search(r"const SCENES=\[(.+?)\];", HTML, re.S).group(1))
    assert scenes[0] == "why", f"first scene should be 'why', got {scenes[0]}"
    assert len(scenes) == 10, f"expected 10 scenes, got {len(scenes)}: {scenes}"
    assert "consentgap" in scenes and "positioning" in scenes, "new scenes not in SCENES array"
    # A sits by Prove, B sits by Close.
    assert abs(scenes.index("consentgap") - scenes.index("prove")) == 1, "consentgap not adjacent to prove"
    assert scenes.index("positioning") == scenes.index("close") - 1, "positioning not right before close"
    cap_block = re.search(r"const CAPTIONS=\{(.+?)\n\};", HTML, re.S).group(1)
    note_block = re.search(r"const NOTES=\{(.+?)\n\};", HTML, re.S).group(1)
    for s in scenes:
        assert f'data-scene="{s}"' in HTML, f"no section for scene {s}"
        assert f'data-cap="{s}"' in HTML, f"no caption slot for scene {s}"
        assert re.search(rf"\b{s}:\{{", cap_block), f"no caption entry for scene {s}"
        assert re.search(rf'\b{s}:"', note_block), f"no presenter note for scene {s}"
    # the hook is grounded only in real, reused figures (the fleet's unregistered count).
    assert 'id="why-stat"' in HTML and "were unregistered" in HTML, "grounded hook stat missing"
    print(f"  scenes: {len(scenes)} ({', '.join(scenes)}) — each has caption + note")

    print("OK — real figures match sources, marker real, correlation labelled ROADMAP, 10 scenes complete.")


if __name__ == "__main__":
    check()
