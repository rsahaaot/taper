"""E7: structure of real agent runs. Usage: e7_workflows.py TRAJECTORIES.parquet OUT.json [MAX_ROW_GROUPS]

Input: public OpenHands trajectories on SWE-rebench. A lexical classifier labels each shell call.
  nested      starts repository-controlled code (tests, project scripts, builds, installs, make, tox)
  inline      runs code that the agent writes in the call or in a new file of the same run
  detached    leaves a background process (&, nohup, setsid, disown, screen, tmux)
  network     names a network client or an installer
  readonly    only views files
Stages: the first and last source edit split a run in explore, edit, and verify phases."""
import collections
import json
import re
import sys

import numpy as np
import pyarrow.parquet as pq

RUNNER = re.compile(r"(?:^|[;&|(]\s*|\benv\s+|\bxvfb-run\s+(?:-\S+\s+)*|\btimeout\s+\S+\s+|\w+=\S*\s+)(?:python[\d.]*\s+(?:-W\s*\S+\s+|-\w\s+)*-m\s+(?:pytest|unittest|nose\w*|tox|build|pip|coverage)|pytest|py\.test|tox|nox|nosetests|make|cmake|ninja|npm|yarn|pnpm|npx|cargo|go\s+(?:test|build|run)|mvn|gradle|\./gradlew|(?:pip[\d.]*|uv\s+pip|poetry|pdm|hatch|conda|mamba)\s+(?:install|run|build|develop|sync)|python[\d.]*\s+(?:setup|manage|runtests)\.py|(?:bash|sh|source|\.)\s+\S+\.sh|\./\S+)")
SCRIPT = re.compile(r"python[\d.]*\s+(?:-\w\s+)*(\S+\.py)")
INLINE = re.compile(r"python[\d.]*\s+(?:-W\s*\S+\s+)*(?:-c\b|-\s|<<)")
IMPORTS = re.compile(r"\b(?:import|from)\s+\w+")
BG = re.compile(r"(?<![&>|])&(?![&>\d])\s*(?:$|\n|;|\w|\))|\bnohup\b|\bsetsid\b|\bdisown\b|\btmux\b|\bscreen\s+-d")
NET = re.compile(r"\b(?:curl|wget|git\s+(?:clone|fetch|pull|push)|pip[\d.]*\s+(?:install|download)|npm\s+(?:install|i|ci)|apt(?:-get)?\s+(?:install|update)|conda\s+install|poetry\s+(?:install|add))\b")


def strip_heredoc(c):
    return re.sub(r"<<-?\s*(['\"]?)(\w+)\1([^\n]*)\n.*?\n\2\b", r"\3", c, flags=re.S)


def classify(raw, made):
    """Labels of one shell call: repository code, agent code, detached, network. made: names of files that the agent wrote."""
    s = strip_heredoc(raw)
    scripts = SCRIPT.findall(s)
    repo_script = any(x.rsplit("/", 1)[-1] not in made for x in scripts)
    repo = bool(RUNNER.search(s)) or repo_script
    own = bool(INLINE.search(raw)) or (bool(scripts) and not repo_script)
    return repo, own, bool(BG.search(re.sub(r"'[^']*'|\"[^\"]*\"", "", s))), bool(NET.search(s))


def main(src, out, maxg=None):
    f = pq.ParquetFile(src)
    T = collections.Counter(); per = collections.defaultdict(list); tools = collections.Counter(); repos = set(); sample = []
    rng = np.random.default_rng(2027)
    for g in range(min(f.num_row_groups, maxg or 10**9)):
        for b in f.iter_batches(batch_size=64, row_groups=[g], columns=["trajectory_id", "repo", "trajectory", "resolved"]):
            for r in b.to_pylist():
                T["runs"] += 1; repos.add(r["repo"])
                made, c = set(), collections.Counter()
                order = []
                for m in r["trajectory"]:
                    for tc in (m["tool_calls"] or []) if m["role"] == "assistant" else []:
                        n = tc["function"]["name"]; tools[n] += 1; c["calls"] += 1
                        try:
                            a = json.loads(tc["function"]["arguments"])
                        except (ValueError, TypeError):
                            continue
                        if n == "str_replace_editor":
                            if a.get("command") in ("create", "str_replace", "insert"):
                                p = str(a.get("path", "")); new = a["command"] == "create"
                                made.add(p.rsplit("/", 1)[-1]) if new else None
                                order.append("E" if not new else "N")
                            continue
                        if n != "execute_bash":
                            continue
                        raw = str(a.get("command", ""))
                        repo, own, bg, net = classify(raw, made)
                        c["shell"] += 1; c["repo_code"] += repo; c["agent_code"] += own and not repo
                        c["opaque"] += repo or own; c["detached"] += bg; c["network"] += net
                        if repo:
                            order.append("T")
                        if rng.random() < 2e-4:
                            sample.append([raw[:300], repo, own, bg, net])
                for k in ("calls", "shell", "repo_code", "agent_code", "opaque", "detached", "network"):
                    T[k] += c[k]; T["runs_" + k] += c[k] > 0; per[k].append(c[k])
                j = "".join(order)
                T["runs_edit_then_test"] += bool(re.search(r"E.*T", j)); T["runs_test_edit_test"] += bool(re.search(r"T.*E.*T", j))
        print(g, T["runs"], flush=True)
    res = {"totals": dict(T), "repos": len(repos), "tools": dict(tools), "median_per_run": {k: float(np.median(v)) for k, v in per.items()}, "sample": sample[:400]}
    json.dump(res, open(out, "w"), indent=1)
    print({k: v for k, v in res.items() if k != "sample"})


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else None)
