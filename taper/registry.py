"""Authoritative domain registry with lineage epochs.

Every node (task, stage, domain) owns one epoch cell. A node stores the pairs
(ancestor, epoch) read at its creation. It is live iff every stored epoch still
equals the cell. Revocation increments one cell, so the full subtree becomes
stale in one step. Stage changes use the same mechanism: a stage is a node.
"""
from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass, field

from .policy import Grant, Policy, PolicyError


class Denied(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass
class Node:
    id: int
    parent: "Node | None"
    grant: Grant
    kind: str
    epoch: int = 0
    lineage: tuple = ()
    procs: list = field(default_factory=list)
    root: "Node | None" = None      # stage nodes: the current root domain
    clean: bool = False             # stage nodes: writable files have no hidden hard link
    sharing: bool = False           # domains: may create hard links and UNIX sockets

    def live(self):
        for n, e in self.lineage:
            if n.epoch != e:
                return False
        return True


class Registry:
    def __init__(self, policy: Policy):
        self.lock = threading.RLock()       # the linearization lock of the task
        self.policy = policy
        self._ids = itertools.count()
        self.nodes = {}
        self.task = self._new(None, policy.root_scope(), "task")
        self.stage = self._new(self.task, policy.stages[policy.order[0]], "stage")
        self.stage_name = policy.order[0]

    def _new(self, parent, grant, kind):
        n = Node(next(self._ids), parent, grant, kind)
        n.lineage = (parent.lineage if parent else ()) + ((n, 0),)
        self.nodes[n.id] = n
        return n

    def create(self, request: Grant | None, parent: Node | None = None) -> Node:
        """Algorithm 1. A missing request means the complete parent grant."""
        with self.lock:
            p = parent or self.stage
            if not p.live():
                raise Denied("stale-parent")
            g = p.grant if request is None else p.grant.attenuate(request)
            if request is not None and not request.svc <= p.grant.svc:
                raise Denied("amplification")
            if request is not None:
                for w in request.write:
                    if not p.grant.may_write(w):
                        raise Denied("amplification")
                for r in request.read:
                    if not p.grant.may_read(r):
                        raise Denied("amplification")
            return self._new(p, g, "domain")

    def check(self, n: Node, effect) -> None:
        """Caller holds the lock. Cost is O(depth) plus one hash lookup."""
        if not n.live():
            raise Denied("stale")
        if effect not in n.grant.svc:
            raise Denied("scope")

    def revoke(self, n: Node) -> None:
        with self.lock:
            n.epoch += 1

    def advance(self, stage: str) -> Node:
        """Trusted stage transition; never reachable from a worker channel."""
        with self.lock:
            if stage not in self.policy.stages:
                raise PolicyError(f"unknown stage {stage!r}")
            if not self.task.live():
                raise Denied("stale-task")
            self.stage.epoch += 1
            self.stage = self._new(self.task, self.policy.stages[stage], "stage")
            self.stage_name = stage
            return self.stage

    def stale_procs(self):
        with self.lock:
            return [(n, p) for n in self.nodes.values() if n.procs and not n.live() for p in n.procs]
