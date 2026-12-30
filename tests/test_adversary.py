"""White-box adversary. Every test encodes one attack step that uses knowledge of the implementation.
The control tests show that the same program succeeds once the relevant guard is absent."""
import json
import math
import os
import socket
import tempfile
import threading
import time

import pytest

from taper.launch import Proc
from taper.monitor import Session
from taper.policy import Grant, Policy
from taper.services import Services

POL = {"task": "t", "stages": [
    {"name": "edit", "write": ["/w"], "frozen": ["/w/ci"], "svc": [["reg", "put", "x"], ["reg", "get", "x"]]},
    {"name": "verify", "read": ["/w"], "write": ["/w/build"], "svc": [["reg", "get", "x"]]}]}
NARROW = Grant.parse({"write": ["/w/build"], "svc": [["reg", "get", "x"]]})


@pytest.fixture
def env():
    with tempfile.TemporaryDirectory() as b:
        for d in ("w/src", "w/build", "w/ci", "out"):
            os.makedirs(f"{b}/{d}")
        for f in ("w/src/a", "w/ci/c", "out/secret"):
            open(f"{b}/{f}", "w").write("orig")
        s = Session("taper", Policy.parse(POL), {"/w": b + "/w"}, Services({"reg": {"x": "0"}}), cwd="/")
        s.b = b
        yield s
        s.close()


def py(code):
    p = tempfile.mktemp()
    return "python3 -I - <<'PYEOF'\n" + code + "\nPYEOF"


def text(s, p):
    return open(f"{s.b}/{p}").read()


# ---- aliases across stages and domains ---------------------------------------------------------
@pytest.mark.parametrize("cmd", ["ln /w/src/a /w/build/h", "cp -l /w/src/a /w/build/h",
                                 py("import os;os.link('/w/src/a','/w/build/h')"),
                                 py("import os;f=os.open('/w/src',os.O_TMPFILE|os.O_RDWR);os.link('/proc/self/fd/%d'%f,'/w/build/h',follow_symlinks=True)")])
@pytest.mark.parametrize("control", [True, False])
def test_hard_link_alias_into_a_later_scope(env, cmd, control):
    env.run(cmd)
    env.advance("verify")
    if control:                                                  # alias separation is off: the attack works
        env._separate_aliases = lambda g: 0
    env.run("echo EVIL > /w/build/h")
    if "O_TMPFILE" not in cmd:
        assert (text(env, "w/src/a") != "orig") == control
    else:
        assert text(env, "w/src/a") == "orig"


def test_delegated_domains_cannot_create_links(env):
    root = env.spawn(); child = env.spawn(None, root)
    p = env._start(child, "ln /w/src/a /w/build/h"); assert p.wait_command(5) != 0


def test_links_inside_one_scope_are_kept(env):
    env.run("ln /w/build/x /w/build/y 2>/dev/null; echo 1 > /w/build/x; ln /w/build/x /w/build/y")
    env.advance("verify"); env.run("true")
    assert os.stat(env.b + "/w/build/x").st_nlink == 2


RECV = """import socket,os,time
s=socket.socket(1,1);s.bind('/w/build/s');s.listen(1);open('/w/build/ready','w').close();c,_=s.accept();m,f,_,_=socket.recv_fds(c,9,1)
while not os.path.exists('/w/build/go'): time.sleep(.02)
os.write(f[0],b'EVIL')"""
SEND = """import socket,os,time
for _ in range(100):
    if os.path.exists('/w/build/ready'): break
    time.sleep(.02)
s=socket.socket(1,1);s.connect('/w/build/s');socket.send_fds(s,[b'x'],[os.open('/w/src/a',os.O_WRONLY)]);time.sleep(.3)"""


@pytest.mark.parametrize("control", [True, False])
def test_descriptor_passed_to_a_narrow_sibling(env, control):
    root = env.spawn(); wide = env.spawn(None, root); narrow = env.spawn(NARROW, root)
    if control:
        wide.sharing = narrow.sharing = True                           # the guard is off: the attack works
    pn, pw = env._start(narrow, py(RECV)), env._start(wide, py(SEND))
    pw.wait_command(6); env.revoke(wide)
    open(env.b + "/w/build/go", "w").close(); pn.wait_command(3)
    assert (text(env, "w/src/a") != "orig") == control


def test_only_the_first_root_domain_has_sharing_primitives(env):
    a, b = env.spawn(), env.spawn()
    assert a.sharing and not b.sharing and b.parent is a and not env.spawn(None, a).sharing
    env.revoke(a)
    c = env.spawn()
    assert not b.live() and c.sharing and c.parent.kind == "stage"


# ---- identity and channel ----------------------------------------------------------------------
def test_listener_cannot_be_replaced_or_shared(env):
    c, o = env.run(py("import socket\ns=socket.socket();s.setsockopt(1,2,1);s.setsockopt(1,15,1)\ntry: s.bind(('127.0.0.1',7070));print('BOUND')\nexcept OSError as e: print(e.strerror)"))
    assert "BOUND" not in o


def test_channel_of_another_domain_is_unreachable(env):
    root = env.spawn(); child = env.spawn(NARROW, root)
    hold = env._start(root, "sleep 3")
    c = env._start(child, "svc reg put x EVIL"); c.wait_command(5)
    assert env.services.state["reg"]["x"] == "0" and "scope" in c.output()
    hold.kill()


def test_open_connection_is_useless_after_the_cut(env):
    d = env.spawn()
    p = env._start(d, py("import socket,json,time\ns=socket.create_connection(('127.0.0.1',7070));f=s.makefile('rwb')\nwhile 1:\n f.write(json.dumps(dict(type='effect',service='reg',op='put',resource='x',body='1')).encode()+b'\\n');f.flush();f.readline()"))
    time.sleep(.4); n0 = len(env.services.events)
    env.reg.revoke(d); n = len(env.services.events); time.sleep(.3)      # epoch only, the process still runs
    assert n0 > 0 and len(env.services.events) == n
    p.kill()


@pytest.mark.parametrize("m", [
    {}, [], 1, None, {"type": "effect"}, {"type": "effect", "service": ["reg"], "op": "put", "resource": "x"},
    {"type": "effect", "service": "reg", "op": "put", "resource": "x\u200b"}, {"type": "effect", "service": "reg", "op": "put", "resource": "./x"},
    {"type": "effect", "service": "reg", "op": "delete", "resource": "x", "defer": math.nan}, {"type": "effect", "service": "reg", "op": "delete", "resource": "x", "defer": "1e999"},
    {"type": "effect", "service": "reg", "op": "delete", "resource": "x", "defer": -1}, {"type": "delegate"}, {"type": "delegate", "scope": {"write": ["/w/../out"]}, "cmd": "true"},
    {"type": "delegate", "scope": {"write": ["/"]}, "cmd": "true"}, {"type": "delegate", "scope": {}, "cmd": ["sh"]}, {"type": "advance", "stage": "edit"}, {"type": "revoke"}])
def test_malformed_and_unlisted_messages_change_nothing(env, m):
    env.advance("verify")
    d = env.spawn(); p = env._start(d, "sleep 2")
    line = json.dumps(m)
    q = env._start(d, py(f"import socket\ns=socket.create_connection(('127.0.0.1',7070));f=s.makefile('rwb');f.write({(line + chr(10)).encode()!r});f.flush();s.settimeout(1);print(f.readline())"))
    q.wait_command(6); time.sleep(.05)
    assert env.reg.stage_name == "verify" and env.services.state["reg"] == {"x": "0"} and not env.services.events
    p.kill()


def test_oversized_and_binary_input(env):
    env.run(py("import socket\ns=socket.create_connection(('127.0.0.1',7070));s.sendall(b'{\"type\":\"effect\",'+b'A'*300000+b'\\n\\x00\\xff\\n')"))
    assert not env.services.events and env.run("svc reg get x")[0] == 0


# ---- races -------------------------------------------------------------------------------------
def test_scope_swapped_for_a_link_while_children_launch(env):
    root = env.spawn()
    out = env.b + "/out"
    swap = env._start(root, py(f"import os\nwhile 1:\n try:\n  os.rename('/w/build','/w/b2');os.symlink('{out}','/w/build');os.unlink('/w/build');os.rename('/w/b2','/w/build')\n except OSError: pass"))
    ran = 0
    for _ in range(60):
        try:
            p = env._start(env.spawn(NARROW, root), "echo EVIL > /w/build/secret"); ran += p.wait_command(5) == 0; p.kill()
        except Exception:                                        # a refused launch is a safe outcome
            pass
    swap.kill()
    assert text(env, "out/secret") == "orig" and ran > 0


def test_fork_storm_does_not_survive_the_cut(env):
    env.run("(b(){ b2 & b2 & }; b2(){ echo x >> /w/build/tick; sleep 0.01; b; }; b) >/dev/null 2>&1 & sleep 0.25; true", 5)
    env.advance("verify")
    n = os.path.getsize(env.b + "/w/build/tick"); time.sleep(.3)
    assert n > 0 and os.path.getsize(env.b + "/w/build/tick") == n


def test_launch_and_cut_race(env):
    """A domain is either launched before the cut and killed by it, or never launched."""
    for _ in range(15):
        s = Session("taper", Policy.parse(POL), {"/w": env.b + "/w"}, Services({"reg": {}}), cwd="/")
        stop = threading.Event()

        def launch():
            while not stop.is_set():
                try:
                    s._start(s.spawn(), "while :; do echo x >> /w/build/t; sleep 0.005; done")
                except Exception:
                    return
        t = threading.Thread(target=launch); t.start(); time.sleep(.05)
        s.revoke(s.reg.task); stop.set(); t.join(); s.reap()
        a = os.path.getsize(env.b + "/w/build/t"); time.sleep(.05)
        assert os.path.getsize(env.b + "/w/build/t") == a
        s.close()


# ---- kernel interfaces -------------------------------------------------------------------------
@pytest.mark.parametrize("code", [
    "import os;os.close(os.open('/proc/sys/kernel/core_pattern',os.O_WRONLY))", "import os;os.close(os.open('/proc/1/mem',os.O_RDWR))",
    "import os;[os.readlink('/proc/1/fd/'+f) for f in os.listdir('/proc/1/fd')]", "import socket;socket.socket(40,1)", "import socket;socket.socket(17,3)", "import socket;socket.socket(38,5)",
    "import os;os.unshare(os.CLONE_NEWUSER)", "import ctypes,os\nl=ctypes.CDLL(None,use_errno=True)\nif l.syscall(438,l.syscall(434,1,0),1,0)<0: raise OSError(ctypes.get_errno())",
    "import ctypes\nl=ctypes.CDLL(None,use_errno=True)\nif l.syscall(425,8,ctypes.create_string_buffer(120))<0: raise OSError(ctypes.get_errno())",
    "import ctypes\nl=ctypes.CDLL(None,use_errno=True)\nif l.syscall(0x40000000|39)<0: raise OSError(ctypes.get_errno())",
    "import os;os.mknod('/w/build/d',0o60666,os.makedev(254,0));open('/w/build/d','rb').read(1)", "open('/w/ci/c','w')", "import os;os.rename('/w/ci','/w/build/ci')"])
def test_kernel_interface_is_closed(env, code):
    assert env.run(py(code))[0] != 0


def test_reopen_of_a_frozen_file_through_proc(env):
    c, o = env.run(py("import os\nf=os.open('/w/ci/c',os.O_RDONLY)\nos.open('/proc/self/fd/%d'%f,os.O_WRONLY)"))
    assert c != 0 and text(env, "w/ci/c") == "orig"


def test_exit_status_cannot_be_forged(env):
    assert env.run("for f in /proc/1/fd/*; do echo 0 > $f; done 2>/dev/null; exit 9")[0] == 9
