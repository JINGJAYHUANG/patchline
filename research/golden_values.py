"""Exports the oracle's results (golden_check.py) as JSON for the Node golden tests.

Uses only the oracle's own functions and data; prints nothing else. Run:
  python3 -I golden_values.py > golden_values.json
"""
import json
import os
import sys
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import golden_check as g  # noqa: E402


def iso(d):
    return d.isoformat() if d else None


def cov(sev, introduced, fixes, rel, exemptions=()):
    rows, gaps, overall, pdate, start = g.coverage(sev, introduced, fixes, rel, exemptions)
    return {
        "rows": {l: {"need": r["need"], "why": r["why"], "fix": r["fix"], "status": r["status"]} for l, r in rows.items()},
        "gaps": gaps, "overall": overall, "policyDate": iso(pdate), "windowStart": iso(start),
    }


def case(name, sev, introduced, fixes, rel, versions=(), exemptions=()):
    c = cov(sev, introduced, fixes, rel, exemptions)
    rows = g.coverage(sev, introduced, fixes, rel, exemptions)[0]
    aff = g.affected_list(introduced, fixes, rel)
    segs = g.ranges(introduced, fixes, rel)
    block = g.cve_block(segs)
    return {
        "name": name, "severity": sev, "introducedIn": introduced, "fixes": fixes, "exemptions": list(exemptions),
        "universe": "REL2" if rel is REL2 else "REL",
        "coverage": c,
        "affected": aff,
        "ranges": [[a, b] for a, b in segs],
        "notation": g.notation(segs),
        "block": block,
        "mismatches": sum((g.cve_status(v, block) == "affected") != (v in aff) for v in g.universe(rel)),
        "answers": {v: list(g.answer(v, introduced, fixes, rel, rows)) for v in versions},
    }


REL = g.REL
REL2 = dict(g.REL, **{"9.2.15": g.PLANNED["9.2.15"], "9.6.4": g.PLANNED["9.6.4"]})
FX1 = {"9.7": "9.7.3", "10.0": "10.0.2"}
FX1B = dict(FX1, **{"9.2": "9.2.15", "9.6": "9.6.4"})
FX3 = {"9.7": "9.7.3", "10.0": "10.0.2", "9.6": "9.6.4"}

out = {
    "d0": iso(g.D0),
    "lines": {l: {"type": t, "firstRelease": iso(f), "endOfSupport": iso(e)} for l, (t, f, e) in g.LINES.items()},
    "lastPerLine": {l: {"lastPatch": n, "lastRelease": iso(d)} for l, (n, d) in g.LAST.items()},
    "released": {v: iso(d) for v, d in sorted(REL.items(), key=lambda x: g.parse(x[0]))},
    "planned": {v: iso(d) for v, d in g.PLANNED.items()},
    "policy": g.POLICY,
    "cases": [
        case("LRK-1", "critical", "9.2.0", FX1, REL, ["9.7.1", "9.7.3", "9.2.14", "8.19.12", "9.5.6", "10.0.0", "9.3.1"]),
        case("LRK-1 backports scheduled", "critical", "9.2.0", FX1B, REL, ["9.2.14"]),
        case("LRK-1 after release", "critical", "9.2.0", FX1B, REL2, ["9.2.14", "9.2.15", "9.5.6", "9.6.3", "9.6.4"]),
        case("LRK-2", "high", "9.6.0", {"10.0": "10.0.1"}, REL, ["9.7.2"]),
        case("LRK-3", "critical", "9.5.0", FX3, REL),
        case("LRK-3 after release", "critical", "9.5.0", FX3, REL2),
        case("LRK-4", "medium", "10.0.0", {"10.0": "10.0.2"}, REL),
        case("LRK-5", "low", "9.7.0", {}, REL),
        case("LRK-1 exempt 9.6", "critical", "9.2.0", FX1B, REL, exemptions=("9.6",)),
    ],
    "claims": [],
    "stale": {
        "LRK-1": [v for v in g.universe(REL2) if (g.cve_status(v, g.cve_block(g.ranges("9.2.0", FX1, REL))) == "affected") != g.affected(v, "9.2.0", FX1B, REL2)],
        "LRK-3": [v for v in g.universe(REL2) if (g.cve_status(v, g.cve_block(g.ranges("9.5.0", FX3, REL))) == "affected") != g.affected(v, "9.5.0", FX3, REL2)],
    },
    "templates": {t: g.required_template(t, "critical", "9.2.0", date(2026, 11, 25)) for t in ["lts-window", "latest-only", "last-n-minors"]},
    "minusMonths": [[a.isoformat(), m, g.minus_months(a, m).isoformat()] for a, m in
                    [(date(2026, 11, 25), 6), (date(2026, 8, 31), 6), (date(2027, 3, 31), 1), (date(2024, 8, 31), 6), (date(2026, 1, 31), 13)]],
    "rejected": [],
    "featureOnly": {"LRK-5": g.feature_only_warning({"10.1": "10.1.0"}, g.PLANNED), "LRK-1": g.feature_only_warning(FX1, REL)},
}
for name, claimed, fixed in [("draft A", [("0.0.0", "10.0.2")], ["10.0.2"]), ("draft B", [("10.0.0", "10.0.2")], ["10.0.2"])]:
    fa, mi, mf, bf = g.check_claims("9.2.0", FX1, REL, claimed, fixed)
    out["claims"].append({"name": name, "falseAlarms": fa, "misses": mi, "fixedNotListed": mf, "listedNotFixed": bf})
for bad in ["9.2", "9.02.1", "v9.2.1", "9.2.1-rc1"]:
    try:
        g.parse(bad)
    except ValueError as e:
        out["rejected"].append([bad, str(e)])

print(json.dumps(out, indent=1, ensure_ascii=False))
