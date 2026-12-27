"""Convert LID-DS 2021 (Leipzig Intrusion Detection Data Set) into compact traces.

LID-DS 2021 is the best-known modern system-call dataset for Linux host intrusion
detection: 15 scenarios of real vulnerable services (CVEs, CWEs, Juice Shop and more),
each recorded with sysdig in containers, with normal users and real exploits.

    M. Grimmer, T. Kaelble, F. Nirsberger, E. Schulze, T. Rucks, J. Hoffmann, and E. Rahm,
    "Dataset report: LID-DS 2021," in Critical Information Infrastructures Security
    (CRITIS 2022), LNCS 13723, Springer, 2023, doi: 10.1007/978-3-031-35190-7_6.

It is downloaded from the authors' Nextcloud share named in the LID-DS wiki
(https://github.com/LID-DS/LID-DS/wiki), one archive at a time, converted, and deleted,
so the disk never holds more than one scenario.

    python experiments/lidds.py list
    python experiments/lidds.py convert -o ~/deadringer-data/lidds2021.jsonl.gz [--per-scenario 600]

A recording is a zip with <name>.sc (one system call event per line: timestamp, user id,
process id, process name, thread id, system call, direction, arguments), <name>.json
(metadata; "exploit": true marks an attack recording) and a pcap that is not read. Each
output row keeps the system call entries (direction ">") with their thread ids, the
recording's label, scenario and LID-DS split, like linuxhids26.py does.
"""

import argparse
import base64
import gzip
import io
import json
import os
import random
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree

HOST = "https://cloud.scadsai.uni-leipzig.de"
SHARE = "cRswswLo2QfLNYL"  # LID-DS 2021, from the LID-DS wiki
ALIAS = {"pread": "pread64", "pwrite": "pwrite64", "fstatat": "newfstatat"}
SPLITS = ("training", "validation", "test")


# ---------------------------------------------------------------- the share

def _request(url, method="GET", body=None, headers=None):
    h = {"Authorization": "Basic " + base64.b64encode(f"{SHARE}:".encode()).decode(),
         "User-Agent": "deadringer (research; lidds.py)", **(headers or {})}
    return urllib.request.Request(url, data=body, method=method, headers=h)


def _dav_roots():
    # Nextcloud 29+ serves public shares at public.php/dav/files/<token>; older ones at public.php/webdav
    return [f"{HOST}/public.php/dav/files/{SHARE}", f"{HOST}/public.php/webdav"]


def listing():
    """Every file in the share with its size: [(path, bytes, url)]. Walks folders with PROPFIND."""
    body = (b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getcontentlength/>'
            b'<d:resourcetype/></d:prop></d:propfind>')
    last = None
    for root in _dav_roots():
        try:
            out, todo, seen = [], [""], set()
            while todo:
                rel = todo.pop()
                url = root + "/" + urllib.request.quote(rel)
                with urllib.request.urlopen(_request(url, "PROPFIND", body, {"Depth": "1"}), timeout=120) as r:
                    tree = ElementTree.parse(r)
                for resp in tree.getroot().iter("{DAV:}response"):
                    href = urllib.request.unquote(resp.findtext("{DAV:}href"))
                    path = href.split(SHARE, 1)[1] if SHARE in href else href.split("/webdav", 1)[1]
                    path = path.strip("/")
                    if path == rel.strip("/") or path in seen:
                        continue
                    seen.add(path)
                    if resp.find(".//{DAV:}collection") is not None:
                        todo.append(path)
                    else:
                        size = int(resp.findtext(".//{DAV:}getcontentlength") or 0)
                        out.append((path, size, root + "/" + urllib.request.quote(path)))
            return sorted(out)
        except Exception as e:  # try the other address
            last = e
    raise SystemExit(f"could not list the LID-DS share at {HOST} ({last}). Is the host reachable from here?")


def download(url, dst):
    with urllib.request.urlopen(_request(url), timeout=600) as r, open(dst, "wb") as f:
        shutil.copyfileobj(r, f, 1 << 22)


# ---------------------------------------------------------------- recordings (tested)

def parse_sc(lines, keep):
    """System call entries of a .sc file: (tokens, thread ids), at most keep of them."""
    tok, tid = [], []
    for line in lines:
        f = line.split(" ", 7)
        if len(f) < 7 or f[6] != ">":
            continue
        t = ALIAS.get(f[5], f[5])
        tok.append(t)
        tid.append(int(f[4]) if f[4].isdigit() else 0)
        if len(tok) >= keep:
            break
    return tok, tid


def _open(data):
    z = zipfile.ZipFile(io.BytesIO(data))
    names = z.namelist()
    sc = next((n for n in names if n.endswith(".sc")), None)
    js = next((n for n in names if n.endswith(".json")), None)
    return z, sc, js


def recording_label(data):
    """1 for an attack recording, 0 for a normal one, None when it is not a recording."""
    z, sc, js = _open(data)
    with z:
        if not sc or not js:
            return None
        meta = json.loads(z.read(js).decode(errors="replace").replace("'", '"'))
    return int(bool(meta.get("exploit"))), meta.get("exploit_name") or ""


def recording_row(data, name, scenario, split, keep):
    """One recording zip (bytes) -> output row, or None when it has no .sc or .json."""
    z, sc, js = _open(data)
    with z:
        if not sc or not js:
            return None
        meta = json.loads(z.read(js).decode(errors="replace").replace("'", '"'))
        with z.open(sc) as h:
            tok, tid = parse_sc(io.TextIOWrapper(h, errors="replace"), keep)
    return {"file": f"{scenario}/{split}/{name}", "scenario": scenario, "split": split,
            "label": int(bool(meta.get("exploit"))), "exploit_name": meta.get("exploit_name") or "",
            "tokens": tok, "tids": tid}


def scenario_name(path):
    name = PurePosixPath(path).name
    for ext in (".tar.gz", ".tgz", ".zip"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def where(path):
    """(scenario, split) of a member path such as CVE-2017-7529/test/normal_and_attack/x.zip."""
    parts = [p for p in PurePosixPath(path).parts if p not in ("", ".")]
    split = next((p for p in parts if p in SPLITS), "")
    if split:
        i = parts.index(split)
        scenario = parts[i - 1] if i > 0 else ""
    else:
        scenario = parts[-2] if len(parts) > 1 else ""
    return scenario.replace(".zip", "").replace(".tar.gz", ""), split


def recordings(archive, outer_name):
    """Yield (member path, bytes) of every recording zip inside a scenario archive."""
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            members = z.namelist()
            if any(n.endswith(".sc") for n in members):  # the archive is itself one recording
                yield outer_name, Path(archive).read_bytes()
                return
            for n in members:
                if n.endswith(".zip"):
                    yield n, z.read(n)
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as t:
            for m in t:
                if m.isfile() and m.name.endswith(".zip"):
                    yield m.name, t.extractfile(m).read()


def pick(rows_meta, per_scenario, seed=0):
    """Keep every attack recording and up to per_scenario normal ones per scenario."""
    rng = random.Random(seed)
    normal = [m for m in rows_meta if not m[1]]
    rng.shuffle(normal)
    return {m[0] for m in rows_meta if m[1]} | {m[0] for m in normal[:per_scenario]}


# ---------------------------------------------------------------- convert

def convert(dst, keep, per_scenario, only=None, tmpdir=None):
    files = listing()
    archives = [f for f in files if f[0].endswith((".zip", ".tar.gz", ".tgz"))]
    if only:
        archives = [f for f in archives if any(o.lower() in f[0].lower() for o in only)]
    done = set()
    if dst.exists():
        with gzip.open(dst, "rt") as f:
            done = {json.loads(x)["scenario"] for x in f if x.strip()}
    singles = [f for f in archives if where(f[0])[1]]  # a share of loose recordings, scenario/split/x.zip
    if singles:
        archives = [f for f in archives if f not in singles]
    print(f"{len(archives)} archives and {len(singles)} loose recordings, "
          f"{sum(s for _, s, _ in archives + singles) / 1e9:.1f} GB; done before: {sorted(done)}")
    mode = "at" if dst.exists() else "wt"
    tmp = Path(tempfile.mkdtemp(prefix="lidds.", dir=tmpdir))
    t0 = time.time()
    try:
        with gzip.open(dst, mode) as out:
            for path, size, url in archives:
                guess = scenario_name(path)
                if guess in done:
                    continue
                local = tmp / "a"
                print(f"{time.time() - t0:7.0f}s download {path} ({size / 1e9:.2f} GB)", flush=True)
                download(url, local)
                meta = []  # first pass: labels only, so that the kept recordings alone are parsed
                for member, data in recordings(local, path):
                    lab = recording_label(data)
                    if lab is not None:
                        meta.append((member, lab[0]))
                keepers = pick(meta, per_scenario)
                n = attacks = 0
                for member, data in recordings(local, path):
                    if member not in keepers:
                        continue
                    scenario, split = where(member)
                    row = recording_row(data, PurePosixPath(member).stem, scenario or guess, split, keep)
                    if row:
                        out.write(json.dumps(row) + "\n")
                        n, attacks = n + 1, attacks + row["label"]
                out.flush()
                print(f"{time.time() - t0:7.0f}s {path}: {len(meta)} recordings, kept {n} ({attacks} attack)",
                      flush=True)
                local.unlink(missing_ok=True)
            by_scenario = {}
            for f in singles:
                by_scenario.setdefault(where(f[0])[0], []).append(f)
            for scenario, fs in sorted(by_scenario.items()):
                if scenario in done:
                    continue
                # the folder says what a recording is: attacks sit in test/normal_and_attack
                keepers = pick([(f[0], int("attack" in f[0])) for f in fs], per_scenario)
                n = attacks = 0
                for path, size, url in fs:
                    if path not in keepers:
                        continue
                    local = tmp / "r.zip"
                    download(url, local)
                    row = recording_row(local.read_bytes(), PurePosixPath(path).stem, scenario, where(path)[1], keep)
                    local.unlink(missing_ok=True)
                    if row:
                        out.write(json.dumps(row) + "\n")
                        n, attacks = n + 1, attacks + row["label"]
                out.flush()
                print(f"{time.time() - t0:7.0f}s {scenario}: {len(fs)} recordings, kept {n} ({attacks} attack)",
                      flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list the share's files and sizes")
    c = sub.add_parser("convert")
    c.add_argument("-o", "--out", type=Path, default=Path.home() / "deadringer-data" / "lidds2021.jsonl.gz")
    c.add_argument("--keep", type=int, default=50000, help="system call entries kept per recording")
    c.add_argument("--per-scenario", type=int, default=600, help="normal recordings kept per scenario (all attacks)")
    c.add_argument("--only", nargs="*", help="only archives whose path contains one of these words")
    c.add_argument("--tmp", default=os.environ.get("TMPDIR"))
    a = p.parse_args()
    if a.cmd == "list":
        files = listing()
        for path, size, _ in files:
            print(f"{size / 1e9:8.2f} GB  {path}")
        print(f"{len(files)} files, {sum(s for _, s, _ in files) / 1e9:.1f} GB")
    else:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        convert(a.out, a.keep, a.per_scenario, a.only, a.tmp)


if __name__ == "__main__":
    main()
