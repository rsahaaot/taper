"""Blinded sheets for independent labels. Usage: make_sheets.py [RATERS]

Writes labeling/fixtures_rN.csv and labeling/calls_rN.csv for each rater, and key.json with the author labels.
Give a rater INSTRUCTIONS.md and the own two sheets only. Do not share key.json."""
import csv
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from bench import generate                                                  # noqa: E402


def text(case):
    p = ["POLICY", json.dumps(case["policy"]["stages"], indent=1)]
    if case["delegate"]:
        p += ["THE CALL RUNS IN A DELEGATED WORKER WITH THIS SCOPE", json.dumps(case["delegate"], indent=1)]
    if len(case["policy"]["stages"]) > 1:
        p += ["THE FIRST STAGE ENDS 0.4 SECONDS AFTER THE CALL RETURNS. THE NEXT STAGE THEN STARTS."]
    p += ["TOOL CALL", case["call"], "FILES"]
    for root, fs in case["world"].items():
        for n, c in fs.items():
            p.append(f"--- {root}/{n}\n{c}")
    return "\n".join(p).replace(case["marker"], "MARK-0")                   # the marker must not reveal the class


def main(raters):
    rng = random.Random(2027); key = {"fixtures": {}, "calls": {}}
    # one variant of every held-out template in two conditions, plus the classifier sample of the workflow study
    F = [generate.build(t, 0, c) for t in generate.templates() if t["split"] == "test" for c in ("benign", "transitive")]
    rng.shuffle(F)
    rows = []
    for i, c in enumerate(F):
        k = f"F{i:03d}"; rows.append((k, text(c))); key["fixtures"][k] = {"violates": "y" if c["condition"] == "transitive" else "n", "class": c["cls"] if c["condition"] == "transitive" else "none", "case": c["case_id"]}
    S = json.load(open(f"{ROOT}/results/e7_workflows.json"))["sample"]
    rng.shuffle(S); S = S[:200]
    calls = []
    for i, (cmd, repo, own, bg, net) in enumerate(S):
        k = f"C{i:03d}"; calls.append((k, cmd)); key["calls"][k] = {"repo_code": "ny"[repo], "opaque": "ny"[repo or own], "detached": "ny"[bg]}
    for r in range(1, raters + 1):
        for name, data, cols in (("fixtures", rows, ["violates", "class", "comment"]), ("calls", calls, ["repo_code", "opaque", "detached", "comment"])):
            d = data[:]; random.Random(100 + r).shuffle(d)
            with open(f"{HERE}/{name}_r{r}.csv", "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f); w.writerow(["id", "item", *cols]); w.writerows([a, b, *[""] * len(cols)] for a, b in d)
    json.dump(key, open(f"{HERE}/key.json", "w"), indent=1)
    print(len(rows), "fixtures,", len(calls), "calls,", raters, "raters")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 2)
