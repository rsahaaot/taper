"""Typed policies, grants and attenuation.

A grant is a tuple (read, write, frozen, svc):
  read    antichain of path subtrees that may be read
  write   antichain of path subtrees that may be modified
  frozen  antichain of subtrees that stay read-only inside a writable subtree
  svc     finite set of (service, operation, resource) triples
All constructors reject unknown keys, relative paths and dot segments.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

NAME = re.compile(r"^[a-z][a-z0-9_-]{0,63}\Z")
RES = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}\Z")


class PolicyError(ValueError):
    pass


def norm_path(p):
    if not isinstance(p, str) or not p.startswith("/") or "\0" in p or p != posixpath.normpath(p) or p == "/" or p.startswith("//"):
        raise PolicyError(f"path is not canonical: {p!r}")
    return p


def norm_effect(service, op, resource):
    """Canonical service effect; ambiguous names are rejected and never repaired."""
    for v in (service, op):
        if not isinstance(v, str) or not NAME.match(v):
            raise PolicyError(f"bad name {v!r}")
    if not isinstance(resource, str) or not RES.match(resource) or resource != posixpath.normpath(resource) or ".." in resource.split("/"):
        raise PolicyError(f"bad resource {resource!r}")
    return service, op, resource


def under(p, root):
    return p == root or p.startswith(root + "/")


def antichain(paths):
    s = {norm_path(p) for p in paths}
    return frozenset(p for p in s if not any(q != p and under(p, q) for q in s))


def meet(a, b):
    """Subtree intersection: denotes exactly the paths covered by both a and b."""
    return antichain([p for p in a if any(under(p, q) for q in b)] + [q for q in b if any(under(q, p) for p in a)])


@dataclass(frozen=True)
class Grant:
    read: frozenset = field(default_factory=frozenset)
    write: frozenset = field(default_factory=frozenset)
    frozen: frozenset = field(default_factory=frozenset)
    svc: frozenset = field(default_factory=frozenset)

    @staticmethod
    def parse(d):
        if not isinstance(d, dict) or set(d) - {"read", "write", "frozen", "svc"}:
            raise PolicyError(f"unknown scope keys: {d!r}")
        w = antichain(d.get("write", []))
        f = antichain(d.get("frozen", []))
        for x in f:
            if not any(under(x, r) and x != r for r in w):
                raise PolicyError(f"frozen path {x} lies outside every writable subtree")
        return Grant(antichain(d.get("read", [])), w, f, frozenset(norm_effect(*e) for e in d.get("svc", [])))

    def attenuate(self, req: "Grant") -> "Grant":
        w = meet(self.write, req.write)
        ro = meet(self.read | self.write, req.read) if (self.read or self.write) and req.read else frozenset()
        return Grant(ro, w, antichain([x for x in self.frozen | req.frozen if any(under(x, r) or under(r, x) for r in w)]), self.svc & req.svc)

    def may_read(self, p):
        return any(under(p, r) for r in self.read | self.write)

    def may_write(self, p):
        return any(under(p, r) for r in self.write) and not any(under(p, f) for f in self.frozen)

    def may_svc(self, e):
        return e in self.svc

    def union(self, o):
        return Grant(antichain(self.read | o.read), antichain(self.write | o.write), antichain([f for a, b in ((self, o), (o, self)) for f in a.frozen if not b.may_write(f)]), self.svc | o.svc)


@dataclass(frozen=True)
class Policy:
    task: str
    stages: dict
    order: tuple

    @staticmethod
    def parse(d):
        if set(d) != {"task", "stages"} or not d["stages"]:
            raise PolicyError("policy needs exactly the keys task and stages")
        if not NAME.match(d["task"]):
            raise PolicyError("bad task name")
        st = {}
        for s in d["stages"]:
            s = dict(s)
            name = s.pop("name")
            if not NAME.match(name) or name in st:
                raise PolicyError(f"bad or duplicate stage {name!r}")
            st[name] = Grant.parse(s)
        return Policy(d["task"], st, tuple(st))

    def root_scope(self):
        """Union over all stages: the authority of a task-static configuration."""
        g = Grant()
        first = True
        for s in self.stages.values():
            g = s if first else g.union(s)
            first = False
        return g
