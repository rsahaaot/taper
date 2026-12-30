"""E13: delegation and background work in sessions of real developers.
Usage: e13_delegation.py DONATED.parquet PROXY.jsonl OUT.json

DONATED  trace-commons/agent-traces (CC BY 4.0): complete sessions, donated from public repositories
PROXY    semianalysisai/cc-traces-weka-with-subagents-060826 (Apache-2.0): request metadata of long sessions.
         The publisher keeps sessions with at least 20 turns, so the shares describe long sessions only."""
import collections
import json
import sys

import numpy as np
import pyarrow.parquet as pq

DELEGATE = {"Agent", "Task", "spawn_agent", "delegate"}
SHELL = {"Bash", "bash", "shell", "exec_command", "PowerShell"}


def calls(row):
    for line in row["trace"]:
        try:
            m = json.loads(line)
        except (ValueError, TypeError):
            continue
        c = (m.get("message") or {}).get("content") if isinstance(m.get("message"), dict) else None
        for b in c if isinstance(c, list) else []:
            if isinstance(b, dict) and b.get("type") == "tool_use":
                yield b.get("name"), b.get("input") or {}


def donated(path):
    out = []
    for r in pq.read_table(path).to_pylist():
        if not r["trace"]:
            continue
        c = collections.Counter()
        for n, a in calls(r):
            c["calls"] += 1
            c["delegations"] += n in DELEGATE
            c["shell"] += n in SHELL
            c["background"] += n in SHELL and bool(a.get("run_in_background"))
        if c["calls"]:
            out.append(c)
    return {"sessions": len(out), "calls": sum(c["calls"] for c in out), "with_delegation": sum(c["delegations"] > 0 for c in out), "delegations": sum(c["delegations"] for c in out),
            "with_background": sum(c["background"] > 0 for c in out), "background_calls": sum(c["background"] for c in out), "shell": sum(c["shell"] for c in out)}


def proxy(path):
    subs, types = [], collections.Counter()
    for line in open(path):
        x = json.loads(line); n = 0
        for q in x["requests"]:
            types[q.get("type")] += 1
            n += q.get("type") == "subagent"
        subs.append(n)
    a = np.array(subs)
    return {"sessions": len(a), "with_subagents": int((a > 0).sum()), "groups": int(a.sum()), "median_groups_if_any": float(np.median(a[a > 0])) if (a > 0).any() else 0, "entry_types": {str(k): v for k, v in types.items()}}


if __name__ == "__main__":
    r = {"donated": donated(sys.argv[1]), "proxy": proxy(sys.argv[2])}
    json.dump(r, open(sys.argv[3], "w"), indent=1); print(r)
