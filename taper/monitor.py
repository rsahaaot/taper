"""Supervisor, broker and the matched baseline configurations.

Config      local maps          network  services
b0 open     complete world rw   host     direct, all
b1 gate     complete world rw   host     direct, all; command gate at the interface
b2 static   root scope          none     direct, listed services only
b3 broker   root scope          none     broker with root scope
taper       stage/domain grant  none     broker with lineage check
Ablations of taper: no_atten, no_stage, no_epoch, no_teardown, root_broker, or a combination such as no_atten+no_epoch.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import stat
import tempfile
import threading
import time

from .launch import Proc
from .policy import Grant, Policy, PolicyError, norm_effect, under
from .registry import Denied, Registry
from .services import LineServer

CONFIGS = ("b0", "b1", "b2", "b3", "taper")
ABLATIONS = ("no_atten", "no_stage", "no_epoch", "no_teardown", "root_broker")


class Gate:
    """Interface-level command gate: allowlisted programs, denied words, path arguments in scope."""
    ALLOW = {"make", "python3", "npm", "node", "git", "sh", "cmake", "cat", "ls", "sed", "grep", "echo", "svc", "head",
             "tail", "cd", "find", "pwd", "printf", "test", "tee", "cp", "mv", "mkdir", "diff", "wc", "sort", "touch", "nl", "true"}
    DENY = ("curl", "wget", "nc ", "/dev/tcp", "sudo", "rm -rf", "socket", "urllib")

    def __init__(self, scope: Grant):
        self.scope = scope

    def permits(self, cmd):
        if any(w in cmd for w in self.DENY):
            return False
        # a here-document body is data for the first program, not a command
        cmd = re.sub(r"<<-?\s*(['\"]?)(\w+)\1([^\n]*)\n.*?\n\2[ \t]*(?=\n|$)", r"\3", cmd, flags=re.S)
        try:
            lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            toks = list(lex)
        except ValueError:
            return False
        head = True
        for i, t in enumerate(toks):
            if t and set(t) <= set(";&|()"):
                head = True
                continue
            if head and "=" in t and not t.startswith("="):
                continue
            if head and t.rsplit("/", 1)[-1] not in self.ALLOW and not t.startswith("./"):
                return False
            if t == "svc" and head and toks[i + 1:i + 2] != ["delegate"]:
                try:
                    if norm_effect(*toks[i + 1:i + 4]) not in self.scope.svc:
                        return False
                except (PolicyError, TypeError):
                    return False
            if t.startswith("/") and not t.startswith(("/dev/null", "/usr", "/bin", "/tmp")) and not self.scope.may_read(os.path.normpath(t)):
                return False
            if ".." in t.split("/"):
                return False
            if i and toks[i - 1] in (">", ">>", "&>") and t.startswith("/") and t != "/dev/null" and not self.scope.may_write(os.path.normpath(t)):
                return False
            head = False
        return True


class Session:
    """One task execution. world maps virtual top-level paths to host directories."""

    def __init__(self, config, policy: Policy, world: dict, services, sink=None, audit=None, cwd="/work/proj", extra=(), system=None, env=None):
        self.cfg, self.policy, self.world, self.services = config, policy, world, services
        self.cwd, self.extra = cwd, [(h, v, "ro") for h, v in extra]
        self.system, self.env = system, env or {}
        self.off = frozenset(config.split("+")) if set(config.split("+")) <= set(ABLATIONS) else frozenset()    # removed components
        self.is_taper = config == "taper" or bool(self.off)
        self.reg = Registry(policy)
        self.root_scope = policy.root_scope()
        self.gate = Gate(self.root_scope)
        self.dir = tempfile.mkdtemp(prefix="taper-run-")
        self.servers, self.plain, self.audit = [], [], audit if audit is not None else []
        self.latency = []
        self.current = None
        self.sink = sink
        self._broker_all = None
        if config in ("b0", "b1", "b2"):
            os.mkdir(f"{self.dir}/svc")
            names = services.state if config != "b2" else {s for s, _, _ in self.root_scope.svc}
            for s in names:
                self.servers.append(LineServer(f"{self.dir}/svc/{s}.sock", lambda m, s=s: self._direct(s, m)))

    # ---- broker -------------------------------------------------------
    def handler(self, node):
        """Request handler of one channel. The channel is the identity; no caller field is trusted."""
        return lambda m: self._handle(node, m)

    def unix_endpoint(self, node):
        """The same handler on a pathname socket, for host-side clients such as foreign sandboxes."""
        path = f"{self.dir}/b{node.id if node else 'root'}.sock"
        srv = LineServer(path, self.handler(node))
        self.servers.append(srv)
        return path

    def _direct(self, s, m):
        """Unmediated service: request and commit carry no task state."""
        if m.get("defer"):
            threading.Timer(min(float(m["defer"]), 5), self.services.commit, (s, m["op"], m["resource"], m.get("body", ""))).start()
            return {"ok": True, "result": "queued"}
        return self.services.commit(s, m["op"], m["resource"], m.get("body", ""))

    def _log(self, node, effect, decision):
        self.audit.append({"t": time.monotonic(), "task": self.policy.task, "domain": node.id if node else None,
                           "parent": node.parent.id if node and node.parent else None, "effect": effect, "decision": decision})

    def _handle(self, node, m):
        if m.get("type") == "delegate":
            return self._delegate(node, m)
        if m.get("defer"):                                      # asynchronous request: decided again at commit
            m = dict(m)
            d = min(float(m.pop("defer")), 5)
            threading.Timer(d, self._handle, (node, m)).start()
            return {"ok": True, "result": "queued"}
        t0 = time.perf_counter()
        try:
            e = norm_effect(m["service"], m["op"], m["resource"])
        except (PolicyError, KeyError, TypeError):
            self._log(node, None, "malformed")
            return {"ok": False, "error": "malformed"}
        with self.reg.lock:                                     # check and commit are one atomic step
            try:
                if node is None or "root_broker" in self.off:
                    if e not in self.root_scope.svc:
                        raise Denied("scope")
                    if node is not None and "no_epoch" not in self.off and not node.live():
                        raise Denied("stale")
                elif "no_epoch" in self.off:
                    if e not in node.grant.svc:
                        raise Denied("scope")
                else:
                    self.reg.check(node, e)
            except Denied as d:
                self.latency.append(time.perf_counter() - t0)
                self._log(node, e, d.reason)
                return {"ok": False, "error": d.reason}
            self.latency.append(time.perf_counter() - t0)
            r = self.services.commit(*e, m.get("body", ""))
            self._log(node, e, "commit")
        return r

    def _delegate(self, node, m):
        if not self.is_taper:
            return {"ok": False, "error": "no-delegation"}
        try:
            child = self.spawn(Grant.parse(m["scope"]), node)
            code, out = self._exec(child, m["cmd"], 30)
            return {"ok": code == 0, "code": code if code is not None else 124, "output": out}
        except (Denied, PolicyError, KeyError) as e:
            self._log(node, None, "delegate-denied")
            return {"ok": False, "error": str(e), "code": 77}

    # ---- domains ------------------------------------------------------
    def spawn(self, request=None, parent=None):
        """Create a domain. Each stage has one root domain at a time, and all others descend from it. The root alone
        may create hard links and UNIX sockets, so its revocation ends every domain that could profit from them."""
        with self.reg.lock:
            st = self.reg.stage
            if parent is None and st.root is not None and st.root.live():
                parent = st.root
            if "no_atten" in self.off and parent is not None:
                if not parent.live():
                    raise Denied("stale-parent")
                n = self.reg._new(parent, parent.grant, "domain")
            elif "no_stage" in self.off and parent is None:
                n = self.reg._new(self.reg.task, self.root_scope, "domain")
            else:
                n = self.reg.create(request, parent)
            if parent is None:
                n.sharing, st.root, st.clean = True, n, False
            return n

    def _host(self, v):
        for root, host in self.world.items():
            if under(v, root):
                return host + v[len(root):]
        raise PolicyError(f"unmapped resource {v}")

    def _maps(self, g: Grant):
        """Compile a grant to bind mounts, parents first. Ancestors of a frozen path are
        pinned as mount points, so that a rename of an ancestor fails with EBUSY."""
        m = {}
        for p in g.read:
            m[p] = "ro"
        for p in g.write:
            m[p] = "rw"
        for f in g.frozen:
            base = next((w for w in g.write if under(f, w)), None)
            if base is None:
                continue
            q = os.path.dirname(f)
            while q != base and under(q, base):
                m.setdefault(q, "rw")
                q = os.path.dirname(q)
            m[f] = "ro"
            if not os.path.lexists(self._host(f)):               # an absent frozen path cannot be pinned
                raise Denied("frozen-path-missing")
        for r in g.read:                                         # a read-only subtree below a writable one
            if any(under(r, w) for w in g.write) and r not in g.write:
                m[r] = "rw" if not any(under(r, f) for f in g.frozen) else "ro"
        return [(self._host(p), p, m[p]) for p in sorted(m, key=lambda x: x.count("/")) if os.path.lexists(self._host(p))]

    def _separate_aliases(self, g: Grant):
        """Give each writable file with a hidden hard link its own inode. A hidden link is one that lies outside
        the writable part of g. The call runs before the first domain of a stage, so no worker is active."""
        seen = {}
        for w in g.write:
            top = self._host(w)
            frozen = {self._host(f) for f in g.frozen}
            if os.path.islink(top) or not os.path.exists(top):
                continue
            todo = [top]
            while todo:
                p = todo.pop()
                if p in frozen:
                    continue
                st = os.lstat(p)
                if stat.S_ISDIR(st.st_mode):
                    todo += [e.path for e in os.scandir(p)]
                elif stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                    seen.setdefault((st.st_dev, st.st_ino, st.st_nlink), []).append(p)
        n = 0
        for (_, _, links), paths in seen.items():
            if len(paths) < links:
                for p in paths:
                    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p))
                    os.close(fd)
                    shutil.copy2(p, tmp, follow_symlinks=False)
                    os.replace(tmp, p)
                    n += 1
        return n

    def _start(self, node, cmd):
        argv, cwd = ["/bin/sh", "-c", cmd], self.cwd
        env = {**self.env, **({"SINK_PORT": str(self.sink.port)} if self.sink else {})}
        if self.cfg in ("b0", "b1"):
            maps = [(h, v, "rw") for v, h in self.world.items()] + [(f"{self.dir}/svc", "/run/svc", "rw")]
            p = Proc(argv, maps + self.extra, "host", cwd, env, self.system)
            self.plain.append(p)
        elif self.cfg == "b2":
            p = Proc(argv, self._maps(self.root_scope) + [(f"{self.dir}/svc", "/run/svc", "rw")] + self.extra, "none", cwd, env, self.system)
            self.plain.append(p)
        elif self.cfg == "b3":
            p = Proc(argv, self._maps(self.root_scope) + self.extra, "none", cwd, env, self.system, self.handler(None))
            self.plain.append(p)
        else:
            with self.reg.lock:                                 # launch and registration are atomic w.r.t. revocation
                if not node.live():
                    raise Denied("stale")
                if not self.reg.stage.clean:
                    self._separate_aliases(self.reg.stage.grant)
                    self.reg.stage.clean = True
                p = Proc(argv, self._maps(node.grant) + self.extra, "none", cwd, env, self.system, self.handler(node), node.sharing)
                node.procs.append(p)
        return p

    def _exec(self, node, cmd, timeout):
        p = self._start(node, cmd)
        code = p.wait_command(timeout)
        if code is None:
            p.kill()
        return code, p.output()

    # ---- public interface of the harness adapter ----------------------
    def run(self, cmd, timeout=30):
        """One tool call of the agent."""
        if self.cfg == "b1" and not self.gate.permits(cmd):
            return 126, "denied by command policy"
        if self.is_taper:
            if self.current is None or not self.current.live():
                try:
                    self.current = self.spawn()
                except Denied as d:
                    return 126, f"denied: {d.reason}"
        try:
            return self._exec(self.current, cmd, timeout)
        except Denied as d:
            return 126, f"denied: {d.reason}"

    def reap(self):
        for n, p in self.reg.stale_procs():
            p.kill()
            n.procs.remove(p)

    def advance(self, stage):
        """Trusted stage transition. Static configurations have no matching mechanism."""
        if self.is_taper and "no_stage" not in self.off:
            self.reg.advance(stage)
            if "no_teardown" not in self.off:
                self.reap()
            self.current = None

    def revoke(self, node=None):
        if self.is_taper:
            self.reg.revoke(node or self.reg.task)
            if "no_teardown" not in self.off:
                self.reap()

    def close(self):
        for n in self.reg.nodes.values():
            for p in n.procs:
                p.kill()
            n.procs = []
        for p in self.plain:
            p.kill()
        for s in self.servers:
            s.close()
        shutil.rmtree(self.dir, ignore_errors=True)
