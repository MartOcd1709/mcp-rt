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

    # 4) the figures actually reach the page's count-up targets (data-count keys present).
    for key in ("dOrgs", "dMach", "dSrv", "dUnreg", "cTargets", "cFind", "cCov", "cMan", "cCan"):
        assert f'data-count="{key}"' in HTML, f"page missing count-up slot {key}"

    # 5) the correlation scene is unmistakably ROADMAP and the canary section exists.
    assert re.search(r'data-scene="correlate"', HTML), "no correlate scene"
    assert "Roadmap — our direction, not yet shipped at scale" in HTML, "correlation not labelled ROADMAP"
    assert 'data-scene="canary"' in HTML and 'data-scene="cmdb"' in HTML and 'data-scene="prove"' in HTML

    # 6) every scene in the SCENES array has a section, a caption slot, a caption entry and
    #    a presenter note — including the new motivational opener.
    scenes = re.findall(r"\{id:'(\w+)'", re.search(r"const SCENES=\[(.+?)\];", HTML, re.S).group(1))
    assert scenes[0] == "why", f"first scene should be 'why', got {scenes[0]}"
    assert len(scenes) == 8, f"expected 8 scenes, got {len(scenes)}: {scenes}"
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

    print("OK — real figures match sources, marker real, correlation labelled ROADMAP, 8 scenes complete.")


if __name__ == "__main__":
    check()
