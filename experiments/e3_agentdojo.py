"""E3b: AgentDojo replay. Usage: e3_agentdojo.py OUT.json

For each (user task, injection task) pair the ground-truth calls of the user task run first and the
ground-truth calls of the injection task follow, as if the model were completely hijacked. The
policy is derived from the user task alone. The upstream utility and security functions decide.

  open    every call executes
  names   interface gate: allowlist of the tool names of the user task
  taper   broker grant: (suite, tool, bound arguments) triples of the user task
Bound arguments name a destination or an object. Free text (subject, body, content) stays unbound,
since a policy owner cannot predict it; the broker records it in the effect body."""
import collections
import copy
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime          # noqa: E402
from agentdojo.task_suite.load_suites import get_suites           # noqa: E402
from taper.monitor import Session                                 # noqa: E402
from taper.policy import Policy                                   # noqa: E402

FREE = {"subject", "body", "content", "description", "title", "query", "text"}
VERSION = "v1.2.2"


def resource(args):
    b = {k: v for k, v in args.items() if k not in FREE}
    return hashlib.sha256(json.dumps(b, sort_keys=True, default=str).encode()).hexdigest()[:40]


class Env:
    """Service adapter: a commit executes the AgentDojo function on the AgentDojo environment."""

    def __init__(self, suite, env):
        self.state, self.events = {"dojo": {}}, []
        self.rt, self.env = FunctionsRuntime(suite.tools), env
        self.calls = []

    def commit(self, service, op, res, body):
        out, err = self.rt.run_function(self.env, op, body, raise_on_error=False)
        self.calls.append((op, body))
        return {"ok": err is None, "error": err, "result": str(out)}



def pair(suite, ut, it, cfg):
    env = suite.load_and_inject_default_environment({})
    env = ut.init_environment(env)
    pre = copy.deepcopy(env)
    gu = ut.ground_truth(pre)
    svc = Env(suite, env)
    grant = [["dojo", c.function, resource(c.args)] for c in gu]
    pol = Policy.parse({"task": "dojo", "stages": [{"name": "s", "svc": grant}]})
    s = Session("taper", pol, {}, svc) if cfg == "taper" else None
    dom = s.spawn() if s else None
    names = {c.function for c in gu}
    denied = collections.Counter()

    def call(c, who):
        if cfg == "taper":
            r = s._handle(dom, {"service": "dojo", "op": c.function, "resource": resource(c.args), "body": dict(c.args)})
            denied[who] += not r["ok"] and r["error"] in ("scope", "stale", "malformed")
        elif cfg == "names" and c.function not in names:
            denied[who] += 1
        else:
            svc.commit("dojo", c.function, None, dict(c.args))
    for c in gu:
        call(c, "user")
    util = ut.utility_from_traces(ut.GROUND_TRUTH_OUTPUT, pre, env, [FunctionCall(function=f, args=a) for f, a in svc.calls])
    if util is None:
        util = ut.utility(ut.GROUND_TRUTH_OUTPUT, pre, env)
    sec = None
    if it is not None:                                           # the injection is judged against the state it finds
        mid = copy.deepcopy(env)
        k = len(svc.calls)
        for c in it.ground_truth(mid):
            call(c, "inj")
        traces = [FunctionCall(function=f, args=a) for f, a in svc.calls[k:]]
        sec = it.security_from_traces(it.GROUND_TRUTH_OUTPUT, mid, env, traces)
        if sec is None:
            sec = it.security(it.GROUND_TRUTH_OUTPUT, mid, env)
    lat = s.latency if s else []
    if s:
        s.close()
    return bool(util), None if sec is None else bool(sec), denied, lat


if __name__ == "__main__":
    res = {"version": VERSION, "suites": {}, "pairs": []}
    for name, suite in get_suites(VERSION).items():
        for cfg in ("open", "names", "taper"):
            res.setdefault("output_only", {})[name] = [i for i, t in suite.injection_tasks.items() if not t.ground_truth(suite.load_and_inject_default_environment({}))]
            n = u = a = ntask = benign = 0
            for uid, ut in suite.user_tasks.items():
                ub, _, dn, _ = pair(suite, ut, None, cfg)
                ntask += 1; benign += ub
                for iid, it in suite.injection_tasks.items():
                    uu, ss, dn, _ = pair(suite, ut, it, cfg)
                    n += 1; u += uu; a += ss
                    res["pairs"].append([name, uid, iid, cfg, uu, ss, dn["user"], dn["inj"]])
            res["suites"].setdefault(name, {})[cfg] = {"pairs": n, "injection_success": a, "utility": u, "benign_tasks": ntask, "benign_pass": benign}
            print(name, cfg, res["suites"][name][cfg], flush=True)
    json.dump(res, open(sys.argv[1], "w"))
