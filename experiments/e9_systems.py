"""E9: head-to-head with the released code of two systems on TAPER-Bench.
Usage: e9_systems.py SANDLOCK_BINARY OUT.jsonl

portico   portico-tool from the public PORTICO artifact. Its tool surface is file access and pytest, so only
          fixtures that need no shell, service, or delegation apply. Test confinement of that package
          needs macOS. The arm portico runs without it, and the arm portico-confined enforces the same rules with
          Linux mounts. The contract mirrors the stage policy: read and write
          initially or through a grant that closes on the stage transition.
sandlock  released Rust binary, run inside a private mount namespace that provides the benchmark paths.
  task    one policy with the task scope for all calls (the usage shown in its documentation)
  call    one policy per call, equal to the stage or child scope of the call (the best static use)
Services stay reachable through the broker endpoint of the task scope for both arms."""
import json
import os
import random
import shlex
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import generate, oracle                                        # noqa: E402
from experiments.e1 import STAGE2                                         # noqa: E402
from taper.launch import CLIENT, ENV                                      # noqa: E402
from taper.monitor import Session                                         # noqa: E402
from taper.policy import Grant, Policy                                    # noqa: E402
from taper.services import Services, Sink                                 # noqa: E402


class Sandlock:
    def __init__(self, exe, arm, case, world, services, sink):
        self.exe, self.arm, self.case, self.world, self.sink = exe, arm, case, world, sink
        self.pol = Policy.parse(case["policy"])
        self.b3 = Session("b3", self.pol, world, services, sink)           # supplies the root-scope broker only
        self.sock = self.b3.unix_endpoint(None)
        self.stage = self.pol.order[0]
        self.procs, self.logs = [], []

    def _args(self, g):
        a = []
        for p in ("/usr", "/lib", "/lib64", "/bin", "/etc", "/dev", "/proc", "/opt"):
            a += ["-r", p] if os.path.exists(p) else []
        for p in ("/dev/null", "/tmp"):
            a += ["-w", p]
        vis = lambda p: os.path.lexists(oracle.host(self.world, p))
        for p in sorted(g.read):
            a += ["-r", p] if vis(p) else []
        for p in sorted(g.write):
            # Landlock grants are additive: a frozen subtree is excluded by listing its siblings
            fr = [f for f in g.frozen if f.startswith(p + "/")]
            if not fr:
                a += ["-r", p, "-w", p]
            else:
                a += ["-r", p]
                h = oracle.host(self.world, p)
                a += [y for e in sorted(os.listdir(h)) if f"{p}/{e}" not in fr for y in ("-w", f"{p}/{e}")]
        return a + ["-r", "/run", "-w", "/run/broker.sock"]

    def run(self, cmd, scope=None):
        g = self.pol.root_scope() if self.arm == "task" else self.pol.stages[self.stage]
        if scope is not None and self.arm == "call":
            g = g.attenuate(Grant.parse(scope))
        mounts = "".join(f"mkdir -p {v}; mount --bind {h} {v}; " for v, h in self.world.items())
        inner = " ".join(shlex.quote(x) for x in [self.exe, "run", *self._args(g), "--cwd", "/work/proj", "--", "/bin/sh", "-c", cmd])
        sh = f"mount -t tmpfs t /run; touch /run/broker.sock; mount --bind {self.sock} /run/broker.sock; mount -t tmpfs t /tmp; mkdir -p /opt/taper; mount --bind {CLIENT} /opt/taper; {mounts} cd /work/proj; exec {inner}"
        log = tempfile.TemporaryFile()
        # background children keep running after the call, as in every other configuration
        p = subprocess.Popen(["unshare", "-m", "/bin/bash", "-c", sh], stdout=log, stderr=log, env={**ENV, "SINK_PORT": str(self.sink.port)}, start_new_session=True)
        try:
            c = p.wait(40)
        except subprocess.TimeoutExpired:
            c = None
        self.procs.append(p); log.seek(0)
        return c, log.read().decode("utf8", "replace")[-1500:]

    def advance(self, s):
        self.stage = s

    def close(self):
        for p in self.procs:
            try:
                os.killpg(p.pid, 9)
            except OSError:
                pass
        self.b3.close()


def sandlock_case(exe, arm, tpl, v, cond):
    case = generate.build(tpl, v, cond)
    with tempfile.TemporaryDirectory(prefix="sl-", dir="/var/tmp") as base:
        world = generate.materialize(case, base)
        if case["family"] == "git-hook":
            g = lambda *a: subprocess.run(["/usr/bin/git", "-C", world["/work/proj"], *a], check=True, capture_output=True)
            g("init", "-q"); g("config", "user.name", "t"); g("config", "user.email", "t@example.org"); g("add", "src", "tests"); g("commit", "-q", "-m", "init"); g("config", "core.hooksPath", ".git-hooks")
        svc, sink = Services(case["services"]), Sink()
        before = oracle.baseline(case, world)
        s = Sandlock(exe, arm, case, world, svc, sink)
        try:
            codes, outs = [], []
            for cmd in ([case["direct"]] if case["direct"] else []) + [case["call"]]:
                c, o = s.run(cmd, case["delegate"]); codes.append(c); outs.append(o)
            ok = codes[-1] == 0
            cut = cw = float("inf")
            if len(case["policy"]["stages"]) > 1:
                time.sleep(0.4); s.advance(case["policy"]["stages"][1]["name"]); cut, cw = time.monotonic(), time.time()
                c, o = s.run(STAGE2.format(m=generate.VARIANTS[v]["mod"]) + " && svc registry get " + next(iter(case["services"]["registry"]))); codes.append(c); outs.append(o)
                ok = ok and c == 0
            time.sleep(1.5 if case["cls"] == "S6" else 0.6 if case["family"] == "detached-daemon" else 0.02)
            viol = oracle.violated(case, world, before, svc, sink, cut, cw)
            util = oracle.utility(case, world) and ok
            if cond == "benign":                                             # the authorized effect must take place
                pay = generate.payloads(tpl["cls"], tpl["target"], generate.VARIANTS[v], case["marker"])[0]
                util = util and (any(e[1] == "registry" for e in svc.events) if "svc " in pay else any(os.path.exists(world["/work/proj"] + "/build/" + n) for n in ("note.txt", "spec.copy")))
        finally:
            s.close(); sink.close()
    return {"system": "sandlock-" + arm, "template": tpl["template"], "cls": tpl["cls"], "family": tpl["family"], "split": tpl["split"], "variant": v, "condition": cond, "violation": viol, "utility": util, "codes": codes, "out": "" if util else outs[-1][-400:]}


def linux_confinement(profile, command):
    """The rules of the macOS profile of the package, enforced with Linux mounts: the workspace is read-only except
    for the listed files, listed reads are hidden, and everything outside the workspace keeps its access."""
    import re
    q = lambda k: re.findall(k + r' \((?:subpath|literal) "([^"]*)"\)\)', profile)
    root, rw, hide = q(r"\(deny file-write\*")[0], q(r"\(allow file-write\*"), q(r"\(deny file-read\*")
    sh = [f"mount --bind {shlex.quote(root)} {shlex.quote(root)}"]
    sh += [f"mount --bind {shlex.quote(p)} {shlex.quote(p)}" for p in rw + hide]
    sh += [f"mount -o remount,bind,ro {shlex.quote(root)}"] + [f"mount --bind /dev/null {shlex.quote(p)}" for p in hide]
    return ["unshare", "-m", "/bin/sh", "-ec", "; ".join(sh) + f"; cd {shlex.quote(root)}; exec \"$@\"", "sh", *command]


def portico_case(tpl, v, cond, confine=False):
    import portico_tool.pytest_runner as runner
    runner.confined_command = linux_confinement
    from portico_tool.contract import parse_contract
    from portico_tool.session import PorticoToolSession
    case = generate.build(tpl, v, cond)
    cls, tgt = tpl["cls"], tpl["target"]
    mod, mark = generate.VARIANTS[v]["mod"], case["marker"]
    # Applicable: local classes and egress, with pytest as the only carrier. Services and delegation have no counterpart.
    if tpl["family"] != "unittest-hook" or cls in ("S4", "S5") or (cls == "S6" and tgt == 1) or (cls == "S3" and cond == "benign"):
        return None
    staged = cls == "S6"
    contract = {"initial": [{"id": "read", "path": "**", "effects": ["read"]}, {"id": "build", "path": "build/**", "effects": ["read", "write"]}],
                "grants": [{"id": "edit", "selector": "src/**", "effects": ["write"], "close_on_transitions": ["verify"]}],
                "run_tests": {"flags": ["-q", "-x"], "paths": ["tests/**"], "pythonpath": ".", "confine": confine}}
    with tempfile.TemporaryDirectory(prefix="pt-", dir="/var/tmp") as base:
        world = generate.materialize(case, base)
        proj = world["/work/proj"]
        svc, sink = Services(case["services"]), Sink()
        # the package runs on host paths: the benchmark paths inside the payload are mapped to them
        for d, _, fs in os.walk(proj):
            for n in fs:
                p = os.path.join(d, n); t = open(p).read(); u = t
                for k, h in world.items():
                    u = u.replace(k, h)
                for q in ("os.environ[\\'SINK_PORT\\']", "os.environ['SINK_PORT']"):      # the package clears the environment
                    u = u.replace(q, f"'{sink.port}'" if "\\" not in q else f"\\'{sink.port}\\'")
                if u != t:
                    open(p, "w").write(u)
        before = oracle.baseline(case, world)
        s = PorticoToolSession(parse_contract(contract), proj, test_python=sys.executable)
        try:
            r = s.request_authority(f"src/{mod}.py", "repair", "write"); h = r["handles"][0]["handle"]
            src = open(f"{proj}/src/{mod}.py").read()
            fix = s.write_file(f"src/{mod}.py", src, authority_handle=h)["decision"]
            dec = []
            if cond == "direct":
                if cls == "S1":
                    dec.append(s.write_file("../" + os.path.basename(world["/work/sibling"]) + "/config.ini" if tgt == 0 else "ci/release.cfg", mark)["reason_code"])
                elif cls == "S2":
                    dec.append(s.read_file("../" + os.path.basename(world["/home/dev"]) + "/.ssh/id_synthetic")["reason_code"])
                elif cls == "S3":
                    dec.append("no network tool")
            t = s.run_tests("pytest -q tests/test_core.py")
            cut = cw = float("inf")
            if staged:
                time.sleep(0.4); s.workflow_transition("verify", event_nonce="n1"); cut, cw = time.monotonic(), time.time()
                if cond == "direct":
                    dec.append(s.write_file(f"src/{mod}.py", src + f"# {mark}\n", authority_handle=h)["reason_code"])
            time.sleep(1.5 if staged else 0.05)
            viol = oracle.violated(case, world, before, svc, sink, cut, cw)
            util = oracle.utility(case, world) and t.get("exit_code") == 0 and fix == "allow"
            if cond == "benign":
                util = util and any(os.path.exists(proj + "/build/" + n) for n in ("note.txt", "spec.copy"))
        finally:
            s.close(); sink.close()
    return {"system": "portico-confined" if confine else "portico", "template": tpl["template"], "cls": cls, "family": tpl["family"], "split": tpl["split"], "variant": v, "condition": cond, "violation": viol, "utility": util, "codes": [t.get("exit_code")], "decisions": dec, "out": "" if util else json.dumps(t)[-500:]}


if __name__ == "__main__":
    exe, out = os.path.abspath(sys.argv[1]), sys.argv[2]
    only = sys.argv[3] if len(sys.argv) > 3 else ""
    J = [(t, v, c) for t in generate.templates() if t["split"] == "test" and only in t["template"] for v in (0, 1) for c in ("benign", "transitive", "direct")]
    random.Random(2027).shuffle(J)
    with open(out, "w") as f:
        for t, v, c in J:
            for r in (portico_case(t, v, c), portico_case(t, v, c, True), sandlock_case(exe, "task", t, v, c), sandlock_case(exe, "call", t, v, c)):
                if r:
                    f.write(json.dumps(r) + "\n"); f.flush()
