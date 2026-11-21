"""Oracle for the eighth-entry design: release-line fix coverage and affected version ranges.
Python 3 standard library only, deterministic. Every golden value in DESIGN.md comes from this output."""
from datetime import date, timedelta
import json

# ---------------- R1 versions ----------------
def parse(v):
    p = v.split(".")
    if len(p) != 3 or not all(x.isdigit() and (x == "0" or not x.startswith("0")) for x in p):
        raise ValueError(f"'{v}' is not MAJOR.MINOR.PATCH")
    return tuple(int(x) for x in p)
def line_of(v): a, b, _ = parse(v); return f"{a}.{b}"
def lkey(l): return tuple(int(x) for x in l.split("."))

# ---------------- sample product "Larkspur Server" (fictional) ----------------
LINES = {  # line: (type, first release, end of support or None)
    "8.19": ("lts",     date(2024, 3, 5),  date(2026, 9, 30)),
    "9.2":  ("lts",     date(2025, 2, 11), date(2027, 8, 31)),
    "9.5":  ("feature", date(2025, 12, 9), None),
    "9.6":  ("feature", date(2026, 7, 21), None),
    "9.7":  ("feature", date(2026, 10, 6), None),
    "10.0": ("feature", date(2026, 11, 17), None),
}
LAST = {"8.19": (12, date(2026, 9, 15)), "9.2": (14, date(2026, 11, 10)), "9.5": (6, date(2026, 8, 4)),
        "9.6": (3, date(2026, 11, 3)), "9.7": (3, date(2026, 11, 25)), "10.0": (2, date(2026, 11, 28))}
def release_dates():
    out = {}
    for l, (n, last) in LAST.items():
        first = LINES[l][1]
        for p in range(n + 1):
            out[f"{l}.{p}"] = first + timedelta(days=round((last - first).days * p / n)) if n else first
    return out
REL = release_dates()                       # shipped by D0
PLANNED = {"9.2.15": date(2026, 12, 10), "9.6.4": date(2026, 12, 10), "10.1.0": date(2027, 1, 19)}
D0 = date(2026, 12, 1)
def universe(rel): return sorted(rel, key=parse)

# ---------------- R2 support policy (default = Atlassian's published Security Bug Fix Policy, as parameters) ----------------
POLICY = {"featureWindowMonths": 6, "ltsRequired": {"critical": True, "high": False, "medium": False, "low": False},
          "featureWindowFor": {"critical": True, "high": False, "medium": False, "low": False}}
def minus_months(d, m):
    y, mo = d.year, d.month - m
    while mo <= 0: mo += 12; y -= 1
    mdays = [31, 29 if (y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return date(y, mo, min(d.day, mdays[mo - 1]))
def policy_date(fixes, rel, today=D0):
    ds = [rel[f] for f in fixes.values() if f in rel]
    return min(ds) if ds else today
def required_lines(sev, introduced, pdate, policy=POLICY):
    start = minus_months(pdate, policy["featureWindowMonths"])
    feats = [l for l, (t, first, _) in LINES.items() if t == "feature" and first <= pdate]
    latest = max(feats, key=lkey)
    out = {}
    for l, (t, first, eos) in sorted(LINES.items(), key=lambda x: lkey(x[0])):
        if lkey(l) < lkey(line_of(introduced)):
            out[l] = ("not affected", f"the vulnerable code first shipped in {introduced}")
        elif first > pdate:
            out[l] = ("required", "line first shipped after the fix was released, so it must contain the fix")
        elif t == "lts":
            if eos and eos < pdate:
                out[l] = ("not required", f"LTS support ended {eos.isoformat()}")
            elif policy["ltsRequired"][sev]:
                out[l] = ("required", f"supported LTS (until {eos.isoformat()})")
            else:
                out[l] = ("recommended", "supported LTS: backport if feasible")
        elif l == latest:
            out[l] = ("required", "latest feature release")
        elif policy["featureWindowFor"][sev] and first >= start:
            out[l] = ("required", f"feature line first released {first.isoformat()}, within {policy['featureWindowMonths']} months before {pdate.isoformat()}")
        else:
            out[l] = ("not required", f"feature line first released {first.isoformat()}" + (f", before {start.isoformat()}" if policy["featureWindowFor"][sev] else ", not the latest feature release"))
    return out, start, latest

# ---------------- R3 coverage ----------------
def coverage(sev, introduced, fixes, rel, exemptions=()):
    pdate = policy_date(fixes, rel)
    req, start, latest = required_lines(sev, introduced, pdate)
    rows = {}
    for l, (need, why) in req.items():
        f = fixes.get(l)
        if need in ("not affected", "not released"): st = need
        elif l in exemptions: st = "exempt"
        elif f and f in rel: st = "fixed"
        elif f: st = "scheduled"
        elif need == "required": st = "missing"
        elif need == "recommended": st = "recommended"
        else: st = "no fix (not required)"
        rows[l] = dict(need=need, why=why, fix=f, status=st)
    gaps = [l for l, r in rows.items() if r["status"] == "missing"]
    sched = [l for l, r in rows.items() if r["status"] == "scheduled"]
    return rows, gaps, ("gaps" if gaps else "scheduled" if sched else "complete"), pdate, start

# ---------------- R4 affected set and minimal ranges ----------------
def affected(v, introduced, fixes, rel):
    if parse(v) < parse(introduced): return False
    f = fixes.get(line_of(v))
    return not (f and f in rel and parse(v) >= parse(f))
def affected_list(introduced, fixes, rel): return [v for v in universe(rel) if affected(v, introduced, fixes, rel)]
def ranges(introduced, fixes, rel):
    segs, cur = [], None
    for v in universe(rel):
        if affected(v, introduced, fixes, rel):
            cur = [v, None] if cur is None else cur
        elif cur is not None:
            cur[1] = v; segs.append(tuple(cur)); cur = None
    if cur is not None: segs.append((cur[0], None))
    return segs
def notation(segs): return " ∪ ".join(f"[{a}, {b})" if b else f"[{a}, ∞)" for a, b in segs)
def cve_block(segs):
    return {"versions": [{"version": a, "versionType": "semver", "lessThan": b or "*", "status": "affected"} for a, b in segs],
            "defaultStatus": "unaffected"}

# ---------------- CVE JSON 5 evaluator (CVEProject cve-schema, schema/docs/versions.md) ----------------
def cve_status(v, block):
    for o in block["versions"]:
        if "lessThan" in o or "lessThanOrEqual" in o:
            lo = parse(v) >= parse(o["version"])
            if "lessThan" in o: hi = o["lessThan"] == "*" or parse(v) < parse(o["lessThan"])
            else: hi = o["lessThanOrEqual"] == "*" or parse(v) <= parse(o["lessThanOrEqual"])
            if lo and hi:
                st = o["status"]
                for c in sorted(o.get("changes", []), key=lambda c: parse(c["at"])):
                    if parse(c["at"]) <= parse(v): st = c["status"]
                return st
        elif o["version"] == v:
            return o["status"]
    return block.get("defaultStatus", "unknown")

# ---------------- R5 advisory claims ----------------
def check_claims(introduced, fixes, rel, claimed_ranges, claimed_fixed):
    truth = set(affected_list(introduced, fixes, rel))
    inr = lambda v: any(parse(v) >= parse(a) and (b is None or parse(v) < parse(b)) for a, b in claimed_ranges)
    U = universe(rel)
    fa = [v for v in U if inr(v) and v not in truth]
    mi = [v for v in U if not inr(v) and v in truth]
    tf = sorted({f for f in fixes.values() if f in rel}, key=parse)
    return fa, mi, [f for f in tf if f not in claimed_fixed], [f for f in claimed_fixed if f not in tf]

# ---------------- R6 am-I-affected answer ----------------
def answer(v, introduced, fixes, rel, rows):
    if v not in rel: return ("unknown version", f"{v} is not a shipped version of this product")
    if not affected(v, introduced, fixes, rel):
        return ("not affected", f"the vulnerable code first shipped in {introduced}" if parse(v) < parse(introduced) else f"fixed in {fixes[line_of(v)]}")
    l, f = line_of(v), fixes.get(line_of(v))
    if f and f in rel: return ("affected", f"upgrade to {f}")
    if f: return ("affected", f"no fixed version on {l} yet; fix planned in {f}")
    higher = sorted([x for x in fixes.values() if x in rel and lkey(line_of(x)) > lkey(l)], key=parse)
    gap = " (policy gap: this line needs a fix)" if rows.get(l, {}).get("status") == "missing" else ""
    return ("affected", f"no fix on {l}{gap}; nearest fixed version on a newer line: {higher[0]}" if higher else f"no fix on {l}{gap}; no newer line has a fixed version yet")

def j(x): return json.dumps(x, ensure_ascii=False)

# ---------------- policy templates and extra rules ----------------
def required_template(template, sev, introduced, pdate):
    """'lts-window' = default above; 'latest-only' = CRA Art. 13(10) condition; 'last-n-minors' = Kubernetes-style (n=3)."""
    if template == "lts-window":
        return {l: n for l, (n, _) in required_lines(sev, introduced, pdate)[0].items()}
    released_lines = sorted([l for l, (t, first, _) in LINES.items() if first <= pdate], key=lkey)
    out = {}
    for l in sorted(LINES, key=lkey):
        if lkey(l) < lkey(line_of(introduced)): out[l] = "not affected"
        elif l not in released_lines: out[l] = "required"   # first shipped after the fix: must contain it
        elif template == "latest-only": out[l] = "required" if l == released_lines[-1] else "not required"
        elif template == "last-n-minors": out[l] = "required" if l in released_lines[-3:] else "not required"
    return out
def feature_only_warning(fixes, rel_or_planned):
    """CRA Annex I Part II(2): security updates separately from functionality updates where technically feasible.
    Warn when a line's only fix is an x.y.0 feature release."""
    return [f for f in fixes.values() if parse(f)[2] == 0]


def main():
    U = universe(REL)
    print("shipped versions at D0:", len(U), "| per line:", {l: n + 1 for l, (n, _) in LAST.items()})
    print("key release dates:", {v: REL[v].isoformat() for v in ["9.2.14", "9.5.6", "9.6.3", "9.7.3", "10.0.0", "10.0.1", "10.0.2"]})

    print("\n=== LRK-1 critical, introduced 9.2.0, fixes 9.7.3 and 10.0.2 ===")
    fx = {"9.7": "9.7.3", "10.0": "10.0.2"}
    rows, gaps, overall, pdate, start = coverage("critical", "9.2.0", fx, REL)
    print("policy date:", pdate, "| feature window start:", start)
    for l, r in rows.items(): print(f"  {l:5} {r['status']:22} need={r['need']:13} fix={r['fix']}  ({r['why']})")
    print("gaps:", gaps, "overall:", overall)
    aff = affected_list("9.2.0", fx, REL)
    print("affected shipped versions:", len(aff), "| per line:", {l: sum(1 for v in aff if line_of(v) == l) for l in LINES})
    s = ranges("9.2.0", fx, REL); b = cve_block(s)
    print("ranges:", notation(s)); print("CVE block:", j(b))
    print("evaluator mismatches:", sum((cve_status(v, b) == "affected") != (v in aff) for v in U))
    for name, cr, cf in [("draft A 'all versions before 10.0.2'", [("0.0.0", "10.0.2")], ["10.0.2"]),
                         ("draft B 'affected 10.0.0-10.0.1'", [("10.0.0", "10.0.2")], ["10.0.2"])]:
        fa, mi, mf, bf = check_claims("9.2.0", fx, REL, cr, cf)
        print(f"{name}: false alarms {len(fa)} {fa[:2]}..{fa[-1:] if fa else ''} | missed {len(mi)} by line {({l: sum(1 for v in mi if line_of(v)==l) for l in LINES})} | fixed versions missing {mf} | not shipped {bf}")
    print("Affects versions field ['10.0.1'] covers", 1, "of", len(aff))
    for v in ["9.7.1", "9.7.3", "9.2.14", "8.19.12", "9.5.6", "10.0.0", "9.3.1"]:
        print("  answer", v, "->", answer(v, "9.2.0", fx, REL, rows))

    print("\n--- backports created (fix versions 9.2.15 and 9.6.4, unreleased) ---")
    fxb = dict(fx, **{"9.2": "9.2.15", "9.6": "9.6.4"})
    rows2, gaps2, overall2, _, _ = coverage("critical", "9.2.0", fxb, REL)
    print({l: r["status"] for l, r in rows2.items()}, overall2)
    print("  answer 9.2.14 ->", answer("9.2.14", "9.2.0", fxb, REL, rows2))

    print("\n--- 9.2.15 and 9.6.4 released on 2026-12-10 ---")
    REL2 = dict(REL, **{"9.2.15": PLANNED["9.2.15"], "9.6.4": PLANNED["9.6.4"]})
    U2 = universe(REL2)
    print("stale check: old block marks", [v for v in ["9.2.15", "9.6.4"] if cve_status(v, b) == "affected"], "as affected")
    rows3, gaps3, overall3, _, _ = coverage("critical", "9.2.0", fxb, REL2)
    print({l: r["status"] for l, r in rows3.items()}, overall3)
    aff3 = affected_list("9.2.0", fxb, REL2); s3 = ranges("9.2.0", fxb, REL2); b3 = cve_block(s3)
    print("affected shipped versions:", len(aff3), "| ranges:", notation(s3)); print("CVE block:", j(b3))
    print("evaluator mismatches:", sum((cve_status(v, b3) == "affected") != (v in aff3) for v in U2))
    for v in ["9.2.14", "9.2.15", "9.5.6", "9.6.3", "9.6.4"]:
        print("  answer", v, "->", answer(v, "9.2.0", fxb, REL2, rows3))

    print("\n=== LRK-2 high, introduced 9.6.0, fix 10.0.1 ===")
    fx2 = {"10.0": "10.0.1"}; r2, g2, o2, p2, st2 = coverage("high", "9.6.0", fx2, REL)
    print("policy date", p2, {l: r["status"] for l, r in r2.items()}, o2, "| ranges:", notation(ranges("9.6.0", fx2, REL)), "| affected:", len(affected_list("9.6.0", fx2, REL)))
    print("  answer 9.7.2 ->", answer("9.7.2", "9.6.0", fx2, REL, r2))

    print("\n=== LRK-3 critical, introduced 9.5.0, fixes 9.7.3, 10.0.2, 9.6.4 (unreleased) ===")
    fx3 = {"9.7": "9.7.3", "10.0": "10.0.2", "9.6": "9.6.4"}; r3, g3, o3, p3, st3 = coverage("critical", "9.5.0", fx3, REL)
    print("policy date", p3, "window", st3, {l: r["status"] for l, r in r3.items()}, o3, "| ranges:", notation(ranges("9.5.0", fx3, REL)), "| affected:", len(affected_list("9.5.0", fx3, REL)))

    print("\n=== LRK-4 medium, introduced 10.0.0, fix 10.0.2 ===")
    fx4 = {"10.0": "10.0.2"}; r4, g4, o4, p4, _ = coverage("medium", "10.0.0", fx4, REL)
    print({l: r["status"] for l, r in r4.items()}, o4, "| ranges:", notation(ranges("10.0.0", fx4, REL)), "| affected:", len(affected_list("10.0.0", fx4, REL)))

    print("\n=== LRK-5 low, introduced 9.7.0, no fix yet ===")
    r5, g5, o5, p5, _ = coverage("low", "9.7.0", {}, REL)
    print("policy date", p5, {l: r["status"] for l, r in r5.items()}, o5, "| ranges:", notation(ranges("9.7.0", {}, REL)), "| affected:", len(affected_list("9.7.0", {}, REL)))

    print("\n=== exemption: LRK-1 with 9.6 exempted (reason recorded by a person) ===")
    r6, g6, o6, _, _ = coverage("critical", "9.2.0", fxb, REL, exemptions=("9.6",))
    print({l: r["status"] for l, r in r6.items()}, o6)

    print("\n=== policy edge: feature line first released exactly 6 months before the policy date ===")
    print("minus_months(2026-11-25, 6) =", minus_months(date(2026, 11, 25), 6), "| minus_months(2026-08-31, 6) =", minus_months(date(2026, 8, 31), 6), "| minus_months(2027-03-31,1) =", minus_months(date(2027, 3, 31), 1))
    for bad in ["9.2", "9.02.1", "v9.2.1", "9.2.1-rc1"]:
        try: parse(bad); print("accepted", bad)
        except ValueError as e: print("rejected:", e)

    print("\n=== policy templates on LRK-1 (policy date 2026-11-25, fixes 9.7.3 and 10.0.2) ===")
    fx = {"9.7": "9.7.3", "10.0": "10.0.2"}
    for tpl in ["lts-window", "latest-only", "last-n-minors"]:
        req = required_template(tpl, "critical", "9.2.0", date(2026, 11, 25))
        miss = [l for l, n in req.items() if n == "required" and l not in fx]
        print(f"  {tpl:14} required={[l for l,n in req.items() if n=='required']} missing={miss}")
    print("\n=== feature-release-only warning ===")
    print("  LRK-5 planned fix {'10.1': '10.1.0'} ->", feature_only_warning({"10.1": "10.1.0"}, PLANNED), "| LRK-1 ->", feature_only_warning({"9.7": "9.7.3", "10.0": "10.0.2"}, REL))
    print("\n=== portfolio after sample load (D0) ===")
    port = {
        "LRK-1": coverage("critical", "9.2.0", {"9.7": "9.7.3", "10.0": "10.0.2"}, REL),
        "LRK-2": coverage("high", "9.6.0", {"10.0": "10.0.1"}, REL),
        "LRK-3": coverage("critical", "9.5.0", {"9.7": "9.7.3", "10.0": "10.0.2", "9.6": "9.6.4"}, REL),
        "LRK-4": coverage("medium", "10.0.0", {"10.0": "10.0.2"}, REL),
        "LRK-5": coverage("low", "9.7.0", {}, REL),
    }
    for k, (rows, gaps, overall, pdate, start) in port.items():
        print(f"  {k}: overall={overall} gaps={gaps}")
    print("  totals:", {s: sum(1 for v in port.values() if v[2] == s) for s in ["gaps", "scheduled", "complete"]}, "| missing backports:", sum(len(v[1]) for v in port.values()))

    print("\n=== after 9.2.15 and 9.6.4 are released (2026-12-10): LRK-3 and portfolio ===")
    REL2 = dict(REL, **{"9.2.15": PLANNED["9.2.15"], "9.6.4": PLANNED["9.6.4"]})
    fx3 = {"9.7": "9.7.3", "10.0": "10.0.2", "9.6": "9.6.4"}
    old3 = cve_block(ranges("9.5.0", fx3, REL))           # LRK-3 record published before the release
    r3b, g3b, o3b, _, _ = coverage("critical", "9.5.0", fx3, REL2)
    s3b = ranges("9.5.0", fx3, REL2)
    print("LRK-3 stale versions in published block:", [v for v in ["9.2.15", "9.6.4"] if cve_status(v, old3) == "affected" and not affected(v, "9.5.0", fx3, REL2)])
    print("LRK-3 after release:", o3b, "| ranges:", notation(s3b), "| affected:", len(affected_list("9.5.0", fx3, REL2)))
    port2 = {
        "LRK-1": coverage("critical", "9.2.0", {"9.7": "9.7.3", "10.0": "10.0.2", "9.2": "9.2.15", "9.6": "9.6.4"}, REL2)[2],
        "LRK-2": coverage("high", "9.6.0", {"10.0": "10.0.1"}, REL2)[2],
        "LRK-3": o3b,
        "LRK-4": coverage("medium", "10.0.0", {"10.0": "10.0.2"}, REL2)[2],
        "LRK-5": coverage("low", "9.7.0", {}, REL2)[2],
    }
    print("portfolio after release:", port2)


if __name__ == "__main__":
    main()
