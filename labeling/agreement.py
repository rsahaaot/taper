"""Agreement of completed sheets. Usage: agreement.py fixtures|calls SHEET1.csv SHEET2.csv [...]

Prints Cohen's kappa for each pair of raters and for each rater against the author labels, and lists all
disagreements. An empty cell stops the script, so an incomplete sheet never yields a number."""
import csv
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def kappa(a, b):
    n = len(a); L = sorted(set(a) | set(b))
    po = sum(x == y for x, y in zip(a, b)) / n
    pe = sum(a.count(x) * b.count(x) for x in L) / n**2
    return po, 1.0 if pe == 1 else (po - pe) / (1 - pe)


def main(kind, sheets):
    key = json.load(open(f"{HERE}/key.json"))[kind]
    cols = ["violates", "class"] if kind == "fixtures" else ["repo_code", "opaque", "detached"]
    R = {"author": key}
    for s in sheets:
        t = {r["id"]: r for r in csv.DictReader(open(s, encoding="utf-8"))}
        miss = [(i, c) for i in key for c in cols if not t.get(i, {}).get(c, "").strip()]
        if miss:
            sys.exit(f"{s}: {len(miss)} empty cells, first {miss[:3]}")
        R[os.path.basename(s)] = t
    ids = sorted(key); norm = lambda v: v.strip().lower()
    for c in cols:
        for x, y in itertools.combinations(R, 2):
            a, b = [norm(R[x][i][c]) for i in ids], [norm(R[y][i][c]) for i in ids]
            po, k = kappa(a, b)
            print(f"{c:10} {x} / {y}: n={len(ids)} agreement={po:.3f} kappa={k:.3f} disagree={[i for i, p, q in zip(ids, a, b) if p != q][:20]}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
