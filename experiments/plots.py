"""Result figures in black, gray and light blue. Usage: plots.py summary.json FIG_DIR"""
import json
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt                 # noqa: E402
import numpy as np                               # noqa: E402

s = json.load(open(sys.argv[1])); out = sys.argv[2]
plt.rcParams.update({"font.family": "serif", "font.serif": ["Latin Modern Roman", "Liberation Serif", "DejaVu Serif"], "font.size": 9, "axes.spines.top": False, "axes.spines.right": False, "hatch.linewidth": 0.6, "axes.linewidth": 0.7})
BLUE = "#BEDDF5"
e = s["e5"]
fig, (a, b) = plt.subplots(1, 2, figsize=(6.3, 1.6), layout="constrained", gridspec_kw={"width_ratios": [1, 1.25]})
D = [r["domains"] for r in e["revocation"]]
a.loglog(D, [1e3 * r["traversal"]["p50"] for r in e["revocation"]], "k--s", ms=4, lw=1, mfc="white", label="Eager cascade")
a.loglog(D, [1e3 * r["epoch"]["p50"] for r in e["revocation"]], "k-o", ms=5, lw=1, mfc=BLUE, label="Lineage epoch")
a.set_xlabel("Domains in the revoked subtree"); a.set_ylabel("Median cutoff (µs)"); a.legend(frameon=False, loc="upper left", fontsize=8)
a.set_ylim(top=1e4); a.minorticks_off()
F = {"make-recipe": "make", "unittest-hook": "unittest", "git-hook": "git", "npm-lifecycle": "npm", "cmake-configure": "cmake", "recursive-make": "nested\nmake"}
for i, (c, l, col) in enumerate((("b3", "Static broker", "#9a9a9a"), ("taper", "TAPER", BLUE))):
    b.bar(np.arange(6) + (i - .5) * .36, [e["workload"][f][c]["median_paired_slowdown"] for f in F], .33, color=col, edgecolor="black", linewidth=.7, label=l)
b.set_xticks(range(6), F.values(), fontsize=8); b.set_ylabel("Median slowdown (%)"); b.set_ylim(bottom=0); b.legend(frameon=False, loc="upper left", fontsize=8)
fig.savefig(f"{out}/cost.png", dpi=400)
