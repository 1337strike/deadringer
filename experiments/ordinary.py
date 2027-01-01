"""Ordinary programs, one recording per process: what a detector that judges each process must leave alone.

    sudo python experiments/ordinary.py -o data/ordinary_train.jsonl.gz --group train -n 12 --first-seed 1
    sudo python experiments/ordinary.py -o data/ordinary_test.jsonl.gz --group test -n 12 --first-seed 5001

Many of these look like an attack on purpose: compressing every file and deleting the original, editing all files in
place, uploading documents, emptying a folder. The two groups share no activity, and a program that appears in both
(the shell, for one) is marked, so the test can be read on programs that training never saw.
Each activity runs in a fresh folder under /root with its own documents, talks only to servers on 127.0.0.1, and is
recorded with the mapping and truncation hooks and the directory classes of deadringer/places.py.
"""

import argparse
import gzip
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

HTTP, TCP = 18080, 18081
TRAIN = {
    "backup": "tar -czf bak/docs.tgz docs && tar -tzf bak/docs.tgz >/dev/null",
    "compress": "gzip docs/*.txt",
    "decompress": "gzip -k docs/*.txt && for f in docs/*.gz; do gunzip -kc $f > tmp/$(basename $f .gz); done",
    "edit_all": "sed -i 's/alpha/beta/g' docs/*.txt",
    "copy": "cp -a docs bak/copy && rm -rf bak/copy",
    "move": "for f in docs/*.txt; do mv $f $f.old; done",
    "clean": "rm -rf tmp/* docs/*.txt",
    "search": "grep -rn alpha docs; find . -type f | wc -l; cat docs/*.txt | sort | uniq -c | head",
    "checksum": "sha256sum docs/* > tmp/sums && sha256sum -c tmp/sums",
    "download": f"for i in $(seq {{k}}); do curl -s http://127.0.0.1:{HTTP}/f$i -o tmp/d$i; done",
    "upload": f"for f in docs/*.txt; do curl -s -T $f http://127.0.0.1:{HTTP}/up; done",
    "probe": f"for i in $(seq {{k}}); do curl -s -o /dev/null http://127.0.0.1:{HTTP}/; done",
    "git": "git init -q r && cd r && git config user.email a@b && git config user.name a && cp ../docs/*.txt . && git add . && "
           "git commit -qm x && git log --stat && echo y >> 1.txt && git diff && git gc -q",
    "compile": "printf 'int main(void){return 0;}' > tmp/a.c && gcc -O1 -o tmp/a tmp/a.c && tmp/a",
    "python_files": "python3 -c \"import glob,json; json.dump({f:len(open(f).read()) for f in glob.glob('docs/*')}, open('tmp/o.json','w'))\"",
    "python_db": "python3 -c \"import sqlite3; c=sqlite3.connect('db/a.db'); c.execute('pragma mmap_size=1000000'); c.execute('create table t(a,b)'); "
                 "c.executemany('insert into t values(?,?)',[(i,str(i)*9) for i in range(2000)]); c.commit(); print(c.execute('select sum(a) from t').fetchone())\"",
    "python_send": f"python3 -c \"import urllib.request as u,glob; [u.urlopen(u.Request('http://127.0.0.1:{HTTP}/up',data=open(f,'rb').read(),method='PUT')).read() for f in glob.glob('docs/*')]\"",
    "admin": "id; hostname; cat /etc/passwd /etc/group /etc/hosts /etc/os-release; getent passwd root; ls -laR /etc/apt",
    "connect": f"exec 3<>/dev/tcp/127.0.0.1/{TCP}; echo hi >&3; cat <&3",
    "logs": "for i in $(seq 40); do echo line $i >> log/app.log; done; tail -n 5 log/app.log; mv log/app.log log/app.1 && gzip log/app.1",
}
TEST = {
    "perl_edit": "perl -pi -e 's/alpha/gamma/' docs/*.txt",
    "xz": "xz -1 docs/*.txt",
    "bzip2": "bzip2 docs/*.txt",
    "zip": "zip -q -r bak/a.zip docs && zip -T bak/a.zip",
    "node_files": "node -e \"const fs=require('fs');for(const f of fs.readdirSync('docs')){const t=fs.readFileSync('docs/'+f,'utf8');fs.writeFileSync('docs/'+f,t.toUpperCase())}\"",
    "node_http": f"node -e \"let n={{k}};const h=require('http');(function g(){{if(n--)h.get('http://127.0.0.1:{HTTP}/',r=>{{r.resume();r.on('end',g)}})}})()\"",
    "ruby_files": "ruby -e \"Dir['docs/*'].each{|f| File.write('tmp/'+File.basename(f), File.read(f).reverse)}\"",
    "wget": f"for i in $(seq {{k}}); do wget -q -O tmp/w$i http://127.0.0.1:{HTTP}/f$i; done",
    "wget_post": f"for f in docs/*.txt; do wget -q -O /dev/null --post-file=$f http://127.0.0.1:{HTTP}/up; done",
    "nc": f"echo hello | nc -N 127.0.0.1 {TCP} || echo hello | nc -q 1 127.0.0.1 {TCP}",
    "nc_file": f"cat docs/*.txt | nc -N 127.0.0.1 {TCP} || cat docs/*.txt | nc -q 1 127.0.0.1 {TCP}",
    "openssl": "for f in docs/*.txt; do openssl enc -aes-256-cbc -pbkdf2 -k x -in $f -out bak/$(basename $f).enc; done",
    "ssl_keys": "openssl genrsa -out tmp/k.pem 2048; openssl req -new -x509 -key tmp/k.pem -subj /CN=a -out tmp/c.pem; openssl x509 -in tmp/c.pem -noout -text",
    "awk": "awk '{n[$1]++} END {for (k in n) print k, n[k]}' docs/*.txt > tmp/count; diff docs/1.txt docs/2.txt",
    "split": "cat docs/* > tmp/all && split -b 1000 tmp/all tmp/part. && cat tmp/part.* | cmp - tmp/all && rm tmp/part.*",
    "dd": "for f in docs/*.txt; do dd if=$f of=bak/$(basename $f) bs=512 status=none conv=fsync; done",
    "truncate": "cp docs/*.txt tmp/ && truncate -s 0 tmp/*.txt && rm tmp/*.txt",
    "cpio": "find docs -type f | cpio -o --quiet > bak/a.cpio && mkdir un && cd un && cpio -id --quiet < ../bak/a.cpio",
    "jq": "for i in $(seq {k}); do echo \"{\\\"a\\\": $i}\" > tmp/$i.json; done; jq -s 'map(.a) | add' tmp/*.json",
    "make": "printf 'all: a b\\na:\\n\\tcp docs/1.txt tmp/a\\nb:\\n\\tcp docs/2.txt tmp/b\\n' > Makefile && make -s && make -s -n",
}


def sandbox(seed):
    """A folder with some documents of its own."""
    r = random.Random(seed)
    d = Path(tempfile.mkdtemp(prefix="ordinary.", dir="/root"))
    for x in ("docs", "bak", "db", "tmp", "log"):
        (d / x).mkdir()
    for i in range(1, r.randint(4, 24) + 1):
        words = [r.choice(["alpha", "one", "two", "three", "delta"]) for _ in range(r.randint(50, 1500))]
        (d / "docs" / f"{i}.txt").write_text("\n".join(words) + "\n")
    return d, r


def processes_of(sensor, argv, cwd, places):
    """Run argv and return the recording of every process in it, each from its exec on."""
    from deadringer.processes import Processes
    p = subprocess.Popen(["/bin/bash", "-c", 'read -r _; exec "$0" "$@"', *argv], cwd=cwd, stdin=subprocess.PIPE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
    sensor.attach([p.pid])
    t = Processes(keep=20000, min_events=1, places=places)
    t.register([p.pid])
    p.stdin.write("go\n")
    p.stdin.close()
    rc = p.wait(300)
    t.add(sensor.stream())
    return rc, t.judge()


def record(out, group, n, first_seed, sizes=False):
    from deadringer.collect import need_root
    from deadringer.places import SECRETS, Places
    from deadringer.sensors import EbpfSensor, LostEvents
    need_root()
    http = subprocess.Popen([sys.executable, "-c", SERVER, str(HTTP), str(TCP)])
    todo, kept, failed = (TRAIN if group == "train" else TEST), 0, {}
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    try:
        with EbpfSensor(mmap=True, truncate=True, programs=True, sizes=sizes) as s, gzip.open(out, "wt") as f:
            places = Places(s, secrets=SECRETS)
            f.write(json.dumps({"meta": {"kernel": platform.release(), "group": group, "n": n, "first_seed": first_seed,
                                         "mmap": True, "truncate": True, "activities": todo}}) + "\n")
            for seed in range(first_seed, first_seed + n):
                for name, cmd in todo.items():
                    d, r = sandbox(seed)
                    try:
                        rc, procs = processes_of(s, ["/bin/bash", "-c", cmd.replace("{k}", str(r.randint(2, 12)))], d, places)
                    except LostEvents:
                        failed[name] = failed.get(name, 0) + 1
                        continue
                    finally:
                        shutil.rmtree(d, ignore_errors=True)
                    if rc:
                        failed[f"{name} (exit {rc})"] = failed.get(f"{name} (exit {rc})", 0) + 1
                    for p in procs:
                        f.write(json.dumps({"pair": f"{name}-{seed}", "path": "syscall", "label": 0, "segments": [name],
                                            "program": p.name, "forked": p.forked, "seed": seed, "exit": rc,
                                            "secrets": sorted(p.secrets), "sensor": "ebpf",
                                            **{"dirs": [], **p.episode()}}) + "\n")
                        kept += 1
                print(f"seed {seed}: {kept} processes", flush=True)
    finally:
        http.kill()
    print(f"-> {out}; failures: {failed}")


SERVER = r"""
import socketserver, sys, threading, http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        s.send_response(200); b = b"x" * 3000; s.send_header("Content-Length", str(len(b))); s.end_headers(); s.wfile.write(b)
    def do_PUT(s):
        s.rfile.read(int(s.headers.get("Content-Length", 0))); s.send_response(200); s.send_header("Content-Length", "0"); s.end_headers()
    do_POST = do_PUT
    def log_message(s, *a): pass
class T(socketserver.BaseRequestHandler):
    def handle(s):
        s.request.settimeout(2)
        try:
            s.request.recv(65536); s.request.sendall(b"ok\n")
        except OSError: pass
socketserver.ThreadingTCPServer.allow_reuse_address = http.server.ThreadingHTTPServer.allow_reuse_address = True
threading.Thread(target=socketserver.ThreadingTCPServer(("127.0.0.1", int(sys.argv[2])), T).serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("-o", "--out", required=True)
    a.add_argument("--group", choices=["train", "test"], required=True)
    a.add_argument("-n", type=int, default=12, help="seeds per activity")
    a.add_argument("--first-seed", type=int, default=1)
    a.add_argument("--sizes", action="store_true", help="record byte sizes too (EbpfSensor(sizes=True))")
    a = a.parse_args()
    record(a.out, a.group, a.n, a.first_seed, a.sizes)


if __name__ == "__main__":
    main()
