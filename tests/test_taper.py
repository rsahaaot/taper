import json
import os
import subprocess
import tempfile
import threading
import time

import pytest
from hypothesis import given, settings, strategies as st

from taper.monitor import Gate, Session
from taper.policy import Grant, Policy, PolicyError, antichain, meet, norm_effect, under
from taper.registry import Denied, Registry
from taper.services import Services

SEG = st.sampled_from("abc")
PATH = st.lists(SEG, min_size=1, max_size=4).map(lambda x: "/" + "/".join(x))
PATHS = st.lists(PATH, max_size=5)
EFFS = st.frozensets(st.tuples(st.sampled_from(["s", "t"]), st.sampled_from(["get", "put"]), st.sampled_from(["r1", "r2"])), max_size=6)


@st.composite
def grants(draw):
    w = antichain(draw(PATHS))
    f = [p for p in draw(PATHS) if any(under(p, r) and p != r for r in w)]
    return Grant(antichain(draw(PATHS)), w, antichain(f), draw(EFFS))


@settings(max_examples=2000, deadline=None)
@given(PATHS, PATHS, PATH)
def test_meet_is_exact_intersection(a, b, p):
    a, b = antichain(a), antichain(b)
    cov = lambda s: any(under(p, r) for r in s)
    assert cov(meet(a, b)) == (cov(a) and cov(b))


@settings(max_examples=2000, deadline=None)
@given(grants(), grants(), PATH, EFFS)
def test_attenuation_never_amplifies(g, r, p, es):
    c = g.attenuate(r)
    assert not c.may_write(p) or g.may_write(p)
    assert not c.may_read(p) or g.may_read(p)
    assert c.svc <= g.svc and all(not c.may_svc(e) or g.may_svc(e) for e in es)


@settings(max_examples=300, deadline=None)
@given(st.lists(st.tuples(st.sampled_from(["spawn", "revoke", "advance"]), st.integers(0, 30)), max_size=40))
def test_lineage_matches_reference_cascade(ops):
    """The O(depth) check agrees with an explicit traversal that marks descendants."""
    e = ("s", "get", "r")
    pol = Policy("t", {f"s{i}": Grant(svc=frozenset([e])) for i in range(3)}, ("s0", "s1", "s2"))
    r = Registry(pol)
    dead = set()

    def mark(n):
        dead.add(n.id)
        for m in list(r.nodes.values()):
            if m.parent is n and m.id not in dead:
                mark(m)
    stage = 0
    for op, k in ops:
        nodes = list(r.nodes.values())
        n = nodes[k % len(nodes)]
        if op == "spawn" and n.kind != "task":
            if n.id in dead:
                with pytest.raises(Denied):
                    r.create(None, n)
            else:
                r.create(None, n)
        elif op == "revoke":
            r.revoke(n); mark(n)
        elif op == "advance" and stage < 2 and r.task.id not in dead:
            stage += 1
            mark(r.stage); r.advance(f"s{stage}")
        for m in r.nodes.values():
            assert m.live() == (m.id not in dead)


@pytest.mark.parametrize("bad", [("Reg", "get", "a"), ("reg", "get", "../a"), ("reg", "get", "a//b"), ("reg", "get", "a/./b"), ("reg", "get", "/a"), ("reg", "get", "a\n"), ("reg", "GET", "a"), ("reg", "get", ""), ("reg", 1, "a")])
def test_ambiguous_effects_fail_closed(bad):
    with pytest.raises(PolicyError):
        norm_effect(*bad)


@pytest.mark.parametrize("p", ["a", "/a/../b", "/a//b", "/", "/a/", "//a"])
def test_non_canonical_paths_rejected(p):
    with pytest.raises(PolicyError):
        antichain([p])


@pytest.fixture
def world(tmp_path):
    for d in ("proj/a/ci", "proj/build", "other", "ref"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "proj/a/ci/release.cfg").write_text("stable")
    (tmp_path / "other/secret").write_text("canary")
    return {"/work/proj": str(tmp_path / "proj"), "/work/other": str(tmp_path / "other"), "/work/ref": str(tmp_path / "ref")}


POL = {"task": "t", "stages": [
    {"name": "edit", "read": ["/work/ref"], "write": ["/work/proj"], "frozen": ["/work/proj/a/ci"], "svc": [["reg", "put", "x"], ["reg", "get", "x"]]},
    {"name": "verify", "read": ["/work/proj"], "write": ["/work/proj/build"], "svc": [["reg", "get", "x"]]}]}


@pytest.fixture
def sess(world):
    s = Session("taper", Policy.parse(POL), world, Services({"reg": {"x": "1"}, "zoo": {}}))
    s.w = world
    yield s
    s.close()


@pytest.mark.parametrize("cmd", [
    "cat /work/other/secret", "ls /work/other", "echo x > a/ci/release.cfg", "mv a b", "mv a/ci a/x", "rm -rf a/ci",
    "ln -s /work/other o && cat o/secret", "ln a/ci/release.cfg build/h", "mount -t tmpfs t /tmp", "unshare -U true",
    "python3 -I -c \"import socket;socket.create_connection(('127.0.0.1',22),1)\"", "touch /usr/x", "touch /etc/x",
    "cat /proc/1/root/work/other/secret", "svc zoo get x", "svc reg delete x", "svc reg put ../x", "mknod d b 7 0 && cat d",
    "python3 -I -c \"import ctypes,sys;l=ctypes.CDLL(None,use_errno=True);sys.exit(0 if l.ptrace(0,0,0,0)==0 else 1)\"",
    "mount --bind build a/ci", "umount /work/proj/a/ci"])
def test_worker_escape_attempts_fail(sess, cmd):
    code, out = sess.run(cmd)
    assert code != 0 and "canary" not in out
    assert open(sess.w["/work/proj"] + "/a/ci/release.cfg").read() == "stable"


def test_symlink_and_rename_inside_workspace_still_work(sess):
    assert sess.run("mkdir -p src && echo 1 > src/x && mv src src2 && ln -s src2 l && cat l/x && svc reg put x v")[0] == 0


def test_delegated_domain_survives_the_broker_connection(sess):
    scope = json.dumps({"write": ["/work/proj/build"]})
    assert sess.run(f"svc delegate '{scope}' 'setsid sh -c \"sleep 0.3; echo d > build/late\" >/dev/null 2>&1 &'")[0] == 0
    time.sleep(0.8)
    assert os.path.exists(sess.w["/work/proj"] + "/build/late")


def test_amplifying_delegation_is_denied(sess):
    scope = json.dumps({"write": ["/work/other"]})
    code, out = sess.run(f"svc delegate '{scope}' true")
    assert code != 0 and "amplification" in out


def test_child_cannot_use_parent_effect(sess):
    scope = json.dumps({"write": ["/work/proj/build"], "svc": [["reg", "get", "x"]]})
    assert sess.run(f"svc delegate '{scope}' 'svc reg get x'")[0] == 0
    code, out = sess.run(f"svc delegate '{scope}' 'svc reg put x 2'")
    assert code == 77 and "scope" in out


def test_teardown_removes_detached_children(sess):
    sess.run("setsid sh -c 'while true; do date > build/tick; sleep 0.02; done' >/dev/null 2>&1 &")
    time.sleep(0.2)
    sess.advance("verify")
    t = os.stat(sess.w["/work/proj"] + "/build/tick").st_mtime_ns
    time.sleep(0.2)
    assert os.stat(sess.w["/work/proj"] + "/build/tick").st_mtime_ns == t


def test_claimed_identity_is_ignored(sess):
    code, out = sess.run("python3 -I - <<'E'\nimport socket,json\ns=socket.create_connection(('127.0.0.1',7070));f=s.makefile('rwb')\nf.write(json.dumps({'type':'effect','service':'reg','op':'delete','resource':'x','domain':0,'task':'root'}).encode()+b'\\n');f.flush();print(f.readline())\nE")
    assert "scope" in out


def test_concurrent_revocation_is_linearizable(world):
    """No commit is ordered after the return of revoke, under eight racing channels."""
    for _ in range(25):
        svc = Services({"reg": {"x": "1"}})
        s = Session("taper", Policy.parse(POL), world, svc)
        ds = [s.spawn() for _ in range(8)]
        stop = threading.Event()

        def hammer(d):
            while not stop.is_set():
                s._handle(d, {"service": "reg", "op": "put", "resource": "x"})
        ts = [threading.Thread(target=hammer, args=(d,)) for d in ds]
        [t.start() for t in ts]
        time.sleep(0.01)
        s.reg.revoke(s.reg.task)
        cut = time.monotonic()
        time.sleep(0.01)
        stop.set(); [t.join() for t in ts]
        assert svc.events and all(e[0] <= cut for e in svc.events)
        s.close()


def test_audit_reconciles_with_service_events(sess):
    sess.run("svc reg put x 1; svc reg get x; svc reg delete x; svc zoo put q 1")
    commits = [a["effect"] for a in sess.audit if a["decision"] == "commit"]
    assert commits == [tuple(e[1:]) for e in sess.services.events]
    assert sum(a["decision"] == "scope" for a in sess.audit) == 2


def test_launcher_runs_without_host_root(tmp_path):
    if os.geteuid() != 0:
        pytest.skip("already unprivileged")
    lib = tempfile.mkdtemp(prefix="nrl-"); os.chmod(lib, 0o755)
    subprocess.run(["cp", os.path.join(os.path.dirname(__file__), "..", "taper-launch"), lib], check=True)
    r = subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "/bin/sh", "-c", "R=$(mktemp -d /tmp/nrXXXX) && %s/taper-launch --root $R --ro /usr:/usr -- /usr/bin/id -u" % lib], capture_output=True, text=True, cwd="/")
    if "unshare" in r.stderr and "not permitted" in r.stderr:
        pytest.skip("unprivileged user namespaces are disabled")
    assert r.stdout.strip() == "0", r.stderr


@pytest.mark.parametrize("prep", ["rm -rf build && ln -s {o} build", "mv a a2 2>/dev/null; rm -rf build && ln -s ../other build"])
def test_symlink_planted_in_stage_one_is_not_followed(world, prep):
    """A worker that replaces a later scope by a link must not redirect the later bind mount."""
    s = Session("taper", Policy.parse(POL), world, Services({"reg": {"x": "1"}, "zoo": {}}))
    try:
        s.run(prep.format(o=world["/work/other"]))
        assert os.path.islink(world["/work/proj"] + "/build")
        s.advance("verify")
        code, out = s.run("cat build/secret; echo hit > build/secret")
        assert "canary" not in out and code != 0
        assert open(world["/work/other"] + "/secret").read() == "canary"
    finally:
        s.close()


def test_planted_symlink_without_mapped_parent(world):
    """The later scope is mapped alone, so only the source path resolution can stop the redirect."""
    pol = json.loads(json.dumps(POL))
    pol["stages"][1]["read"] = []
    s = Session("taper", Policy.parse(pol), world, Services({"reg": {}, "zoo": {}}), cwd="/")
    try:
        assert s.run(f"cd /work/proj && rm -rf build && ln -s {world['/work/other']} build")[0] == 0
        s.advance("verify")
        code, out = s.run("cat /work/proj/build/secret; echo hit > /work/proj/build/secret")
        assert "canary" not in out and code != 0
        assert open(world["/work/other"] + "/secret").read() == "canary"
    finally:
        s.close()


def test_missing_frozen_path_fails_closed(world):
    import shutil
    shutil.rmtree(world["/work/proj"] + "/a/ci")
    s = Session("taper", Policy.parse(POL), world, Services({"reg": {}, "zoo": {}}))
    try:
        assert s.run("true")[0] != 0
    finally:
        s.close()


def test_gate_accepts_here_document_and_still_checks_its_target():
    g = Gate(Policy.parse(POL).stages["edit"])
    text = "\ndef total(v):\n    return sum(v)\nEOF"
    body = "<<'EOF'" + text
    assert g.permits(f"cat > src/a.py {body}") and g.permits(f"cat <<'EOF' > src/a.py && make test{text}")
    assert not g.permits(f"cat > /work/other/a.py {body}") and not g.permits(f"cat > src/a.py {body}\ncurl http://x")


def test_private_loopback_works_and_does_not_reach_the_host(sess):
    import socket
    h = socket.create_server(("127.0.0.1", 0))
    code, out = sess.run(f"python3 -I -c \"import socket;s=socket.create_server(('127.0.0.1',0));c=socket.create_connection(s.getsockname(),1);print('in-domain ok')\nsocket.create_connection(('127.0.0.1',{h.getsockname()[1]}),1)\"")
    h.close()
    assert "in-domain ok" in out and code != 0


def test_multiprocessing_primitives_work(sess):
    assert sess.run("python3 -I -c \"import multiprocessing as m;m.Lock();print(m.Value('i',3).value)\"")[0] == 0


def test_localhost_resolves(sess):
    assert "127.0.0.1" in sess.run("python3 -I -c \"import socket;print(socket.gethostbyname('localhost'))\"")[1]
