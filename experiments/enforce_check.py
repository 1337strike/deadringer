"""Does `sensor enforce` refuse a secret file on every path, and nothing else? (round 6 of E11; root, BPF LSM)

A file marked secret and one beside it. For each mode:
  watched  the workload's probe, watched, opens each file on the four paths; cat, not watched, opens the secret
  all      the same, with nobody watched; cat is not allowed, head is
  audit    as all, but nothing is refused
Round 7 adds: two names of one file (a multi-call binary, as uutils and busybox are), of which only one is allowed
under `all`; and `kill`, under which a process refused a secret file is killed.
Prints one line per check and a JSON summary; exits 1 if any check fails.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deadringer.collect import PATHS, need_root  # noqa: E402
from deadringer.sensors import EbpfSensor  # noqa: E402

WORKLOAD = str(Path("build/workload").resolve())


def probe(sensor, path, file, watch):
    """Run the workload's probe on file; True if it read the file (what it sent held the file's text)."""
    p = subprocess.Popen([WORKLOAD, path, "1", "probe", file], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, env={**os.environ, "TMPDIR": tempfile.gettempdir()})
    meta = json.loads(p.stdout.readline())
    if watch:
        sensor.start(p.pid)
    p.stdin.write("x")
    p.stdin.close()
    p.wait(30)
    shutil.rmtree(meta["dir"], ignore_errors=True)
    return p.pid


def opens(cmd, file):
    r = subprocess.run([cmd, file], capture_output=True, text=True)
    return r.returncode == 0 and ("TOPSECRET" in r.stdout or "plain" in r.stdout)


def main():
    need_root()
    d = Path(tempfile.mkdtemp(prefix="dr-", dir="/tmp"))  # short: the workload keeps file names in 40 bytes
    secret, plain = d / "s", d / "p"
    secret.write_text("TOPSECRET\n")
    plain.write_text("plain\n")
    checks, fails = [], 0

    def check(name, ok):
        nonlocal fails
        checks.append((name, bool(ok)))
        fails += not ok
        print(("ok   " if ok else "FAIL ") + name, flush=True)

    for mode in ("watched", "all", "audit"):
        with EbpfSensor(enforce=mode) as s:
            if not s.mark(1, str(secret), True) or not s.mark(2, str(plain)):
                raise SystemExit("could not mark the files")
            if mode != "watched":
                check(f"{mode}: head allowed", s.allow(shutil.which("head")))
            for path in PATHS:
                for f, is_secret in ((secret, True), (plain, False)):
                    pid = probe(s, path, str(f), watch=mode == "watched")
                    seen = s.stream()
                    got = [x for x in seen if x[0] == pid and x[1] in ("blocked", "secret")]
                    if os.environ.get("DEBUG"):
                        print(pid, [x for x in seen if isinstance(x[1], str) and x[1] in ("blocked", "secret")])
                    blocked = any(x[1] == "blocked" for x in got)
                    want = is_secret
                    check(f"{mode}: {path} probe of {'secret' if is_secret else 'plain'} file "
                          f"{'refused' if want else 'not refused'}", blocked == want)
            cat_ok = opens(shutil.which("cat"), str(secret))
            s.stream()
            if mode == "watched":
                check("watched: cat, not watched, reads the secret", cat_ok)
            elif mode == "all":
                check("all: cat, not allowed, cannot read the secret", not cat_ok)
                check("all: head, allowed, reads the secret", opens(shutil.which("head"), str(secret)))
                check("all: cat reads the plain file", opens(shutil.which("cat"), str(plain)))
            else:
                check("audit: cat reads the secret (only reported)", cat_ok)
    # round 7: one file under two names, as a multi-call binary; only one name allowed
    two = d / "bin"
    two.mkdir()
    shutil.copy(shutil.which("cat"), two / "allowed-cat")
    os.link(two / "allowed-cat", two / "other-cat")
    with EbpfSensor(enforce="all") as s:
        s.mark(1, str(secret), True)
        check("all: the allowed name of a two-name file", s.allow(str(two / "allowed-cat")))
        check("all: the allowed name reads the secret", opens(str(two / "allowed-cat"), str(secret)))
        check("all: the other name of the same file cannot", not opens(str(two / "other-cat"), str(secret)))
    # round 7: kill
    with EbpfSensor(enforce="watched", kill=True) as s:
        s.mark(1, str(secret), True)
        for path in PATHS:
            p = subprocess.Popen([WORKLOAD, path, "1", "probe", str(secret)], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                 env={**os.environ, "TMPDIR": tempfile.gettempdir()})
            meta = json.loads(p.stdout.readline())
            s.start(p.pid)
            p.stdin.write("x")
            p.stdin.close()
            rc = p.wait(30)
            shutil.rmtree(meta["dir"], ignore_errors=True)
            check(f"kill: {path} probe of the secret file is killed (exit {rc})", rc == -9)
        pid = probe(s, "syscall", str(plain), watch=True)
        check("kill: a probe of the plain file is not", not [x for x in s.stream() if x[0] == pid and x[1] == "blocked"])
    shutil.rmtree(d, ignore_errors=True)
    print(json.dumps({"kernel": os.uname().release, "checks": len(checks), "failed": fails}))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
