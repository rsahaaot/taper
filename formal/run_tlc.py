"""Bounded model checking plus guard mutation. Usage: run_tlc.py TLA2TOOLS_JAR OUT.json"""
import json, os, re, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
G = ["GAtten", "GScope", "GEpoch", "GLineage", "GTeardown", "GStage", "GAtomic", "GShare", "GOneRoot", "GClean"]

def run(jar, nd, ne, ns, me, off=None):
    eff = "{" + ",".join(f'"e{i}"' for i in range(ne)) + "}"
    # stage s loses effect e_{s-1}; the policies overlap and differ
    pol = " @@ ".join("%d :> {%s}" % (s, ",".join(f'"e{i}"' for i in range(ne) if i != s - 1 or ns == 1)) for s in range(1, ns + 1))
    with tempfile.TemporaryDirectory() as d:
        for f in ("Taper.tla",):
            open(f"{d}/{f}", "w").write(open(f"{HERE}/{f}").read())
        open(f"{d}/MC.tla", "w").write(f"---- MODULE MC ----\nEXTENDS Taper, TLC\nPol == {pol}\n====\n")
        c = ["SPECIFICATION Spec", "INVARIANTS I1 I2 I3 I4 I5", "CHECK_DEADLOCK FALSE", "CONSTANTS",
             "Dom = {" + ",".join(str(i) for i in range(1, nd + 1)) + "}", f"Eff = {eff}",
             "Stage = {" + ",".join(str(i) for i in range(1, ns + 1)) + "}", "Policy <- Pol", f"MaxEpoch = {me}"]
        c += [f"{g} = {'FALSE' if g == off else 'TRUE'}" for g in G]
        open(f"{d}/MC.cfg", "w").write("\n".join(c) + "\n")
        t = time.time()
        r = subprocess.run(["java", "-XX:+UseParallelGC", "-Xmx3g", "-cp", jar, "tlc2.TLC", "-workers", "2", "-metadir", d + "/m", "-config", "MC.cfg", "MC.tla"], cwd=d, capture_output=True, text=True, timeout=3000)
        o = r.stdout
    st = re.findall(r"([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left", o)
    dp = re.findall(r"depth of the complete state graph search is (\d+)", o)
    v = re.findall(r"Invariant (I\d) is violated", o)
    steps = len(re.findall(r"^State \d+:", o, re.M))
    if not v and "No error has been found" not in o:
        raise SystemExit(o[-3000:])
    return {"domains": nd, "effects": ne, "stages": ns, "max_epoch": me, "off": off, "generated": int(st[-1][0].replace(",", "")) if st else None,
            "distinct": int(st[-1][1].replace(",", "")) if st else None, "depth": int(dp[-1]) if dp else None, "violated": v[0] if v else None, "trace": steps, "seconds": round(time.time() - t, 1)}

if __name__ == "__main__":
    jar, out = sys.argv[1:3]
    res = []
    for b in [(2, 2, 2, 2), (3, 2, 2, 1), (3, 3, 2, 1), (3, 2, 2, 2), (4, 2, 2, 1), (4, 2, 3, 1), (5, 2, 2, 1)]:
        res.append(run(jar, *b)); print(res[-1], flush=True)
    for g in G:
        res.append(run(jar, 3, 2, 2, 1, g)); print(res[-1], flush=True)
    json.dump(res, open(out, "w"), indent=1)
