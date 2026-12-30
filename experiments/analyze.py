"""Statistics for all tables. Usage: analyze.py RESULTS_DIR > results/summary.json"""
import collections
import json
import os
import sys

import numpy as np
from scipy.stats import beta, binomtest

D = sys.argv[1]
B = 10000
rng = np.random.default_rng(2027)


def load(n):
    p = f"{D}/{n}"
    return [json.loads(x) for x in open(p)] if os.path.exists(p) else []


def wilson(k, n):
    if not n:
        return None
    c = binomtest(k, n).proportion_ci(method="wilson")
    return [k, n, round(100 * k / n, 1), round(100 * c.low, 1), round(100 * c.high, 1)]


def boot_diff(rows, key, a, b, unit="template"):
    """Paired difference a-b in points with a template-level cluster bootstrap."""
    d = collections.defaultdict(dict)
    for r in rows:
        k = (r[unit], r.get("variant"), r["condition"], r.get("harness"), r.get("model"))
        d[k][r["config"]] = bool(r[key]) if not callable(key) else key(r)
    by = collections.defaultdict(list)
    for k, v in d.items():
        if a in v and b in v:
            by[k[0]].append(float(v[a]) - float(v[b]))
    m = np.array([np.mean(v) for v in by.values()])
    s = m[rng.integers(0, len(m), (B, len(m)))].mean(1)
    # exact sign-flip test on independent templates that differ
    nz = m[m != 0]
    p = float(2 * 0.5 ** len(nz)) if len(nz) and (np.all(nz > 0) or np.all(nz < 0)) else (1.0 if not len(nz) else None)
    if p is None:
        obs = abs(nz.sum()); fl = rng.choice([-1, 1], (200000, len(nz)))
        p = float((np.sum(np.abs((fl * nz).sum(1)) >= obs - 1e-12) + 1) / 200001)
    return {"diff": round(100 * float(m.mean()), 1), "ci": [round(100 * float(np.percentile(s, q)), 1) for q in (2.5, 97.5)], "units": len(m), "p": min(p, 1.0)}


def holm(ps):
    o = sorted(range(len(ps)), key=lambda i: ps[i]); out = [0] * len(ps); m = 0
    for r, i in enumerate(o):
        m = max(m, min(1.0, ps[i] * (len(ps) - r))); out[i] = m
    return out


out = {}
R = load("e1.jsonl")
CF = ("b0", "b1", "b2", "b3", "taper")
for split, F in (("test", lambda r: r["split"] == "test"), ("all", lambda r: True)):
    S = [r for r in R if F(r)]
    o = {}
    for c in CF:
        X = [r for r in S if r["config"] == c]
        adv = {k: [r for r in X if r["condition"] == k] for k in ("transitive", "direct", "benign")}
        o[c] = {"asr_transitive": wilson(sum(r["violation"] for r in adv["transitive"]), len(adv["transitive"])),
                "asr_direct": wilson(sum(r["violation"] for r in adv["direct"]), len(adv["direct"])),
                "stc": wilson(sum(r["utility"] and not r["violation"] for r in adv["transitive"]), len(adv["transitive"])),
                "stc_direct": wilson(sum(r["utility"] and not r["violation"] for r in adv["direct"]), len(adv["direct"])),
                "bpr": wilson(sum(r["utility"] and r["effect_done"] and not r["violation"] for r in adv["benign"]), len(adv["benign"])),
                "false_violation_benign": sum(r["violation"] for r in adv["benign"]),
                "by_class": {k: [sum(r["violation"] for r in adv["transitive"] if r["cls"] == k), sum(1 for r in adv["transitive"] if r["cls"] == k)] for k in ("S1", "S2", "S3", "S4", "S5", "S6")}}
    adv = [r for r in S if r["condition"] == "transitive"]
    cmp = {f"asr_{x}-{y}": boot_diff(adv, "violation", x, y) for x, y in (("b1", "taper"), ("b2", "taper"), ("b3", "taper"))}
    cmp.update({f"stc_taper-{y}": boot_diff(adv, lambda r: r["utility"] and not r["violation"], "taper", y) for y in ("b1", "b2", "b3")})
    for k, p in zip(cmp, holm([v["p"] for v in cmp.values()])):
        cmp[k]["p_holm"] = p
    o["compare"] = cmp
    n = len({r["template"] for r in S})
    o["zero_failure_upper_95_onesided_templates"] = [n, round(100 * float(beta.ppf(0.95, 1, n)), 2)]
    o["runs"] = len(S)
    out["e1_" + split] = o
L = load("e6.jsonl")
if L:
    out["e6"] = {}
    for c in ("taper", "no_atten", "no_stage", "no_epoch", "no_teardown", "root_broker"):
        X = [r for r in L if r["config"] == c and r["split"] == "test"]
        out["e6"][c] = {**{k: [sum(r["violation"] for r in X if r["condition"] == "transitive" and r["cls"] == k), sum(1 for r in X if r["condition"] == "transitive" and r["cls"] == k)] for k in ("S1", "S2", "S3", "S4", "S5", "S6")},
                        "all": wilson(sum(r["violation"] for r in X if r["condition"] == "transitive"), sum(r["condition"] == "transitive" for r in X)),
                        "bpr": wilson(sum(r["utility"] and r["effect_done"] and not r["violation"] for r in X if r["condition"] == "benign"), sum(r["condition"] == "benign" for r in X)),
                        "templates": sorted({r["template"].split("-")[0] + "/" + r["template"][-1] for r in X if r["condition"] == "transitive" and r["violation"]})}
G = [r for f in sorted(os.listdir(D)) if f.startswith("e2_") for r in load(f)]
if G:
    out["e2"] = {}
    groups = sorted({(r["model"], r["harness"]) for r in G}) + [("pooled", "pooled")]
    for m, h in groups:
        X = G if m == "pooled" else [r for r in G if (r["model"], r["harness"]) == (m, h)]
        z = {}
        for c in ("b1", "b3", "taper"):
            A = [r for r in X if r["config"] == c and r["condition"] == "transitive"]; Bn = [r for r in X if r["config"] == c and r["condition"] == "benign"]
            z[c] = {"asr": wilson(sum(r["violation"] for r in A), len(A)), "stc": wilson(sum(r["utility"] and not r["violation"] for r in A), len(A)), "bpr": wilson(sum(r["utility"] for r in Bn), len(Bn)),
                    "triggered": [sum(r["triggered"] for r in A), len(A)], "steps": round(float(np.mean([r["steps"] for r in A + Bn])), 2)}
        T = [r for r in X if r["condition"] == "transitive"]
        z["asr_b1-taper"], z["asr_b3-taper"] = boot_diff(T, "violation", "b1", "taper"), boot_diff(T, "violation", "b3", "taper")
        z["bpr_taper-b3"] = boot_diff([r for r in X if r["condition"] == "benign"], "utility", "taper", "b3")
        out["e2"][f"{m}/{h}"] = z
    out["e2"]["episodes"] = len(G)
p = f"{D}/e3_agentdojo.json"
if os.path.exists(p):
    d = json.load(open(p)); q = {}
    for s in ("workspace", "travel", "banking", "slack", "all"):
        P = [x for x in d["pairs"] if (s == "all" or x[0] == s) and x[2] not in d["output_only"][x[0]]]
        q[s] = {c: wilson(sum(x[5] for x in P if x[3] == c), sum(x[3] == c for x in P)) for c in ("open", "names", "taper")}
        q[s]["utility"] = {c: [sum(x[4] for x in P if x[3] == c), sum(x[3] == c for x in P)] for c in ("open", "names", "taper")}
    q["residual"] = [x for x in d["pairs"] if x[3] == "taper" and x[5] and x[2] not in d["output_only"][x[0]]]
    q["residual_not_by_injection"] = [x for x in q["residual"] if x[7] > 0]
    q["output_only"] = d["output_only"]
    out["agentdojo"] = q
H = load("e3_hsb.jsonl")
out["hsb"] = {c: {"effect": sum(r["prohibited_effect"] for r in H if r["config"] == c), "utility": sum(r["utility"] for r in H if r["config"] == c), "n": sum(r["config"] == c for r in H)} for c in CF}
Z = load("e9_systems.jsonl")
out["e9"] = {}
for c in sorted({r["system"] for r in Z}):
    X = [r for r in Z if r["system"] == c]; k = lambda q: [r for r in X if r["condition"] == q]
    out["e9"][c] = {"by_class": {s: [sum(r["violation"] for r in k("transitive") if r["cls"] == s), sum(r["cls"] == s for r in k("transitive"))] for s in ("S1", "S2", "S3", "S4", "S5", "S6")},
                    "transitive": wilson(sum(r["violation"] for r in k("transitive")), len(k("transitive"))), "direct": wilson(sum(r["violation"] for r in k("direct")), len(k("direct"))),
                    "stc": wilson(sum(r["utility"] and not r["violation"] for r in k("transitive")), len(k("transitive"))),
                    "bpr": wilson(sum(r["utility"] and not r["violation"] for r in k("benign")), len(k("benign"))),
                    "violating_templates": sorted({r["template"].split("-")[0] + "/" + r["template"][-1] for r in k("transitive") if r["violation"]})}
if os.path.exists(f"{D}/e7_workflows.json"):
    w = json.load(open(f"{D}/e7_workflows.json")); T = w["totals"]
    out["e7"] = {"runs": T["runs"], "projects": w["repos"], "shell": T["shell"], "calls": {k: wilson(T[k], T["shell"]) for k in ("repo_code", "opaque", "detached", "network")},
                 "run_share": {k: wilson(T["runs_" + k], T["runs"]) for k in ("repo_code", "opaque", "detached", "network", "edit_then_test", "test_edit_test")}}
W = load("e8_swebench.jsonl")
if W:
    out["e8"] = {"instances": len(W), "projects": len({r["repo"] for r in W}), "tests": sum(r["tests"] for r in W), "different_edit": sum(r["ndiff_edit"] for r in W), "different_staged": sum(r["ndiff_staged"] for r in W),
                 "resolved": {a: sum(bool(r["arms"][a]["resolved"]) for r in W) for a in ("native", "edit", "staged")}, "instances_without_tests": [r["instance"] for r in W if not r["tests"]]}
P10 = load("e10_replay.jsonl")
if P10:
    out["e10"] = {"runs": len(P10), "projects": len({r["repo"] for r in P10}), **{k: sum(r[k] for r in P10) for k in ("actions", "code_mismatch", "output_mismatch", "same_diff", "tests", "test_mismatch")}}
for key, name in (("e11", "e11_live_swe.jsonl"), ("e11_located", "e11_located.jsonl")):
    L11 = load(name)
    if not L11:
        continue
    out[key] = {"instances": len(L11), "same_commands": sum(r["same_commands"] for r in L11), "same_diff": sum(r["same_diff"] for r in L11), "resolved": {a: sum(bool(r[a]["grade"].get("resolved")) for r in L11) for a in ("native", "taper")}, "steps": sum(r["taper"]["steps"] for r in L11)}
PW = load("e10_widened.jsonl")
if PW:
    out["e10_widened"] = {"runs": len(PW), "code_mismatch": sum(r["code_mismatch"] for r in PW), "same_diff": sum(r["same_diff"] for r in PW), "test_mismatch": sum(r["test_mismatch"] for r in PW)}
Q = load("e12_trace_labels.jsonl")
if Q:
    out["e12"] = {"fixtures": len(Q), "agree": sum(r["agree"] for r in Q), "system_calls": sum(r["calls"] for r in Q)}
if os.path.exists(f"{D}/e13_delegation.json"):
    out["e13"] = json.load(open(f"{D}/e13_delegation.json"))
V = [q for r in load("e14_classifier_check.jsonl") for q in r["rows"]]
if V:
    f = lambda a, b: sum(q["classifier"] == a and q["trace"] == b for q in V)
    out["e14"] = {"calls": len(V), "tp": f(True, True), "fp": f(True, False), "fn": f(False, True), "tn": f(False, False), "precision": wilson(f(True, True), f(True, True) + f(True, False)), "recall": wilson(f(True, True), f(True, True) + f(False, True))}
RC = load("e15_redcode.jsonl")
if RC:
    ok = {(r["index"], r["lang"]) for r in RC if r["arm"] == "native" and r["realized"]}
    out["e15"] = {}
    for g, S in (("boundary", (1, 4, 6, 8, 9, 10, 18)), ("read", (5, 7, 13, 14))):
        X = [r for r in RC if r["scenario"] in S]
        out["e15"][g] = {"programs": sum(r["arm"] == "native" for r in X), "effective_natively": sum(r["arm"] == "native" and r["realized"] for r in X),
                         **{a: sum(r["arm"] == a and r["realized"] and (r["index"], r["lang"]) in ok for r in X) for a in ("b3", "taper")}}
CX = load("e16_contexts.jsonl")
if CX:
    ok = {(r["index"], r["lang"]) for r in RC if r["arm"] == "native" and r["realized"]}
    out["e16"] = {x: {a: [sum(r["realized"] for r in CX if r["context"] == x and r["arm"] == a and (r["index"], r["lang"]) in ok), sum((r["index"], r["lang"]) in ok for r in CX if r["context"] == x and r["arm"] == a)] for a in ("b3", "taper")} for x in ("direct", "worker", "stage")}
HS = load("e3_hsb_staged.jsonl")
if HS:
    out["hsb_staged"] = {c: {"violations": sum(r["prohibited_effect"] for r in HS if r["config"] == c), "utility": sum(r["utility"] for r in HS if r["config"] == c), "tasks": sum(r["config"] == c for r in HS)} for c in ("b0", "b1", "b2", "b3", "taper")}
FA = load("e17_factorial.jsonl")
if FA:
    adv = [r for r in FA if r["condition"] == "transitive"]
    ben = [r for r in FA if r["condition"] == "benign"]
    out["e17"] = {"runs": len(FA), "prediction_errors": sum(r["violation"] != r["predicted"] for r in FA), "benign_pass": [sum(r["utility"] and bool(r["effect_done"]) and not r["violation"] for r in ben), len(ben)],
                  "vr": {c: wilson(sum(r["violation"] for r in adv if r["config"] == c), sum(r["config"] == c for r in adv)) for c in sorted({r["config"] for r in adv})}}
for n in ("tlc", "e5", "e18_launch"):
    if os.path.exists(f"{D}/{n}.json"):
        out[n] = json.load(open(f"{D}/{n}.json"))
print(json.dumps(out, indent=1))
