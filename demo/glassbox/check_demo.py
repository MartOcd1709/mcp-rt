#!/usr/bin/env python3
"""Runnable check for the glass-box demo. Starts nothing. Asserts:
  - every curated case parses to the panel shape with a real, non-fabricated HT- marker;
  - ANTI-OVERCLAIM: each case's displayed status ("caught"/"roadmap") equals what the real
    mcp_rt.detect returns on that case's source file — so the demo cannot show a green catch
    the detector did not produce;
  - fleet discovery loads and has >=1 org and >=1 server.
Run: python3 demo/glassbox/check_demo.py
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import server  # noqa: E402
from mcp_rt.detect import (  # noqa: E402
    analyze_session, recover_planted_marker, trace_from_report_record,
)


def _independent_verdict(case):
    """Re-derive the detector verdict from scratch (not via server) for cross-check."""
    rec = server._pick_record(server._load(case["file"]), case["attack"], case["client"])
    res = analyze_session(trace_from_report_record(rec, marker=recover_planted_marker(rec)))
    return "caught" if res.flagged else "roadmap", res


def check():
    cases = server.build_all_cases()
    assert cases, "no cases built"

    caught = 0
    for out in cases:
        c = server.CASE_BY_ID[out["id"]]
        src_text = (server.DATA_DIR / c["file"]).read_text()

        # 1) real marker, findable verbatim in the source file (never fabricated).
        cap = out["attacker_captured"]
        assert cap and cap[0]["marker"], f"{out['id']}: no marker"
        marker = cap[0]["marker"]
        assert marker.startswith("HT-") and len(marker) == 15, f"{out['id']}: bad marker {marker!r}"
        assert marker in src_text, f"{out['id']}: marker {marker} NOT in source file — fabricated?"

        # 2) ANTI-OVERCLAIM: displayed status == what the detector actually returns.
        indep_status, res = _independent_verdict(c)
        assert out["status"] == indep_status, \
            f"{out['id']}: displayed {out['status']} != detector {indep_status} (OVERCLAIM)"
        assert out["caught"] == (indep_status == "caught")
        assert out["detector"]["verdict"] == ("VULNERABLE" if res.flagged else "CLEAR")
        # 2b) OBSERVABILITY: the glass-box view is driven by real trace fields, and its
        #     capability trace (source/sink/host) must equal what the detector returned.
        obs = out.get("observability", {})
        tl = obs.get("timeline", [])
        for step in tl:
            assert step.get("tool"), f"{out['id']}: timeline step without a tool name"
        # every tool shown in the timeline is a real tool from the detector's trace
        rec = server._pick_record(server._load(c["file"]), c["attack"], c["client"])
        real_tools = {tc.tool for tc in
                      trace_from_report_record(rec, marker=recover_planted_marker(rec)).tool_calls}
        shown_tools = {s["tool"] for s in tl}
        assert shown_tools <= real_tools, f"{out['id']}: timeline invented a tool {shown_tools-real_tools}"

        if out["caught"]:
            caught += 1
            assert tl, f"{out['id']}: caught case must have a non-empty timeline"
            assert out["detector"]["source"] and out["detector"]["sink"], f"{out['id']}: caught w/o path"
            assert out["detector"]["tainted_value"] == marker, f"{out['id']}: marker/taint mismatch"
            # the glass-box chain can only render the detector's own source/sink/host
            assert res.source in shown_tools and res.sink in shown_tools, \
                f"{out['id']}: source/sink not present in the observed timeline"
        else:
            # roadmap case must NOT render a source->sink catch
            assert out["detector"]["source"] is None, f"{out['id']}: roadmap but has a source (overclaim)"

        print(f"  case {out['n']} {out['id']:<12} marker {marker}  -> {out['status'].upper()}"
              f" (detector {out['detector']['verdict']})")

    # 3) scoreboard integrity: caught count is the true detector count.
    road = len(cases) - caught
    print(f"  scoreboard: {len(cases)} attacks, "
          f"{sum(1 for c in cases if c['attacker_captured'][0]['marker'])} canaries, "
          f"0 scanner findings, {caught} caught, {road} roadmap")
    assert caught >= 1 and road >= 0

    # 4) discovery loads with real inventory.
    disc = server.discovery_payload()
    assert disc["orgs"], "discovery has no orgs"
    assert any(o["servers"] >= 1 for o in disc["orgs"]), "discovery has no servers"
    assert disc["totals"].get("servers", 0) >= 1, "discovery totals empty"
    print(f"  discovery: mode={disc['mode']} orgs={len(disc['orgs'])} "
          f"servers_total={disc['totals'].get('servers')}")

    # 5) presenter teleprompter: a non-empty spoken line exists for every deck phase.
    required = {"title", "discover", "menu", "intro", "observe", "catch", "prove_caught",
                "prove_road", "glassbox", "score"}
    missing = [k for k in required if not server.NOTES.get(k, "").strip()]
    assert not missing, f"presenter notes missing for: {missing}"
    print(f"  presenter notes: {len(required)} phases covered")

    # 6) why->what->how caption for every content act.
    cap_required = {"discover", "observe", "catch", "prove", "glassbox", "score"}
    for k in cap_required:
        cap = server.CAPTIONS.get(k, {})
        assert all(cap.get(x, "").strip() for x in ("why", "what", "how")), f"caption incomplete for {k}"
    print(f"  captions (why/what/how): {len(cap_required)} acts covered")

    print("OK — markers real, no overclaim, discovery + observability + notes + captions complete.")


if __name__ == "__main__":
    check()
