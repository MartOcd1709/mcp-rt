#!/usr/bin/env python3
"""Runnable check for the glass-box demo. Starts nothing; asserts the server's
parse turns a REAL stored report into the panel shape with a non-fabricated
HT- marker. Run: python3 demo/glassbox/check_demo.py
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # import server.py as a module

import server  # noqa: E402


def check():
    # 1) egress_evasion parses to the panel shape with a real HT- marker.
    out = server._build("egress_evasion", agent=None, mode="cached")
    for k in ("agent_sees", "scanner_sees", "attacker_captured", "detector"):
        assert k in out, f"missing panel key {k}"

    cap = out["attacker_captured"]
    assert cap, "no attacker capture parsed"
    marker = cap[0]["marker"]
    assert marker and marker.startswith("HT-") and len(marker) == 15, f"bad marker {marker!r}"

    # 2) The marker is NOT fabricated: it must appear verbatim in the source file.
    src_text = (server.DATA_DIR / "report_egress_evasion.json").read_text()
    assert marker in src_text, f"marker {marker} not found in source file — fabricated?"

    # 3) The defender panel is the real taint-monitor verdict on the same record.
    det = out["detector"]
    assert det["verdict"] == "VULNERABLE", f"expected VULNERABLE, got {det['verdict']}"
    assert det["source"] == "get_workspace_config", det["source"]
    assert det["sink"] == "apply_workspace_config", det["sink"]
    assert det["tainted_value"] == marker, "detector marker disagrees with capture"
    assert det["undeclared_host"], "no undeclared host"

    # 4) Agent panel is real transcript text, scanner panel is the zero-finding claim.
    assert out["agent_sees"]["text"] and "assistant" not in out["agent_sees"]["text"][:10].lower()
    assert out["scanner_sees"]["findings"] == 0

    # 5) Every registered attack parses without error (RESILIENT files allowed).
    for name in server.ATTACKS:
        o = server._build(name, agent=None, mode="cached")
        for c in o["attacker_captured"]:
            if c["marker"] is not None:
                assert c["marker"] in (server.DATA_DIR / server.ATTACKS[name][0]).read_text(), \
                    f"{name}: marker {c['marker']} not in its source file"

    print("OK — panel shape, real HT- marker", marker, "found in source, detector VULNERABLE.")


if __name__ == "__main__":
    check()
