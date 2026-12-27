"""Convert LID-DS 2021 (Leipzig Intrusion Detection Data Set) into compact traces.

LID-DS 2021 is the best-known modern system-call dataset for Linux host intrusion
detection: 15 scenarios of real vulnerable services (CVEs, CWEs, Juice Shop and more),
each recorded with sysdig in containers, with normal users and real exploits.

    M. Grimmer, T. Kaelble, F. Nirsberger, E. Schulze, T. Rucks, J. Hoffmann, and E. Rahm,
    "Dataset report: LID-DS 2021," in Critical Information Infrastructures Security
    (CRITIS 2022), LNCS 13723, Springer, 2023, doi: 10.1007/978-3-031-35190-7_6.

The authors publish it as 15 archives (87 GB) in a Proton Drive folder that the README of
https://github.com/LID-DS/LID-DS links to; the university server named in older papers and in the
wiki no longer answers. Proton decrypts files in the browser and has no plain download address, so
this opens the public page in a Chromium without a window and presses "Download", as a visitor would:

    pip install playwright && playwright install --with-deps chromium
    python experiments/lidds.py list
    python experiments/lidds.py convert -o ~/deadringer-data/lidds2021.jsonl.gz [--per-scenario 600]

One archive is converted while the next one arrives, and each is deleted afterwards. To download by
hand instead, put any of the archives in a folder; they are left alone there:

    python experiments/lidds.py convert --from ~/Downloads/lidds

A recording is a zip with <name>.sc (one system call event per line: timestamp, user id,
process id, process name, thread id, system call, direction, arguments), <name>.json
(metadata; "exploit": true marks an attack recording) and a pcap that is not read. Each
output row keeps the system call entries (direction ">") with their thread ids, the
recording's label, scenario and LID-DS split, like linuxhids26.py does.
"""

import argparse
import asyncio
import gzip
import io
import json
import os
import queue
import random
import re
import shutil
import sys
import tarfile
import tempfile
import threading
import time
import zipfile
import zlib
from pathlib import Path, PurePosixPath

SHARE = "https://drive.proton.me/urls/BWKRGQK994#fCK9JKL93Sjm"  # LID-DS 2021, from the README of LID-DS/LID-DS
ALIAS = {"pread": "pread64", "pwrite": "pwrite64", "fstatat": "newfstatat"}
SPLITS = ("training", "validation", "test")
UNITS = {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9}


# ---------------------------------------------------------------- where the archives come from

class Folder:
    """Archives that somebody downloaded by hand. They stay where they are."""

    def __init__(self, folder):
        self.folder = Path(folder)

    def listing(self):
        return sorted((f.name, f.stat().st_size) for f in self.folder.iterdir() if f.suffix == ".zip")

    def fetch(self, names, tmp, until=None):
        for n in names:
            yield n, None if until and time.time() > until else self.folder / n


class Proton:
    """The authors' public Proton Drive folder, through a browser."""

    def __init__(self, url=SHARE, stall=300, tries=3, page_timeout=90):
        self.url, self.stall, self.tries, self.wait = url, stall, tries, 1000 * page_timeout

    def listing(self):
        return asyncio.run(self._listing())

    async def _browser(self, p, tmp=None):
        kw = {"downloads_path": str(tmp)} if tmp else {}
        try:
            return await p.chromium.launch(channel="chromium", **kw)
        except Exception as e:
            raise SystemExit(f"no browser: run  playwright install --with-deps chromium  first ({str(e).splitlines()[0]})")

    async def _open(self, browser):
        page = await (await browser.new_context(accept_downloads=True, viewport={"width": 1400, "height": 1600})).new_page()
        await page.goto(self.url, timeout=self.wait)
        await page.get_by_role("row").filter(has_text=".zip").first.wait_for(timeout=self.wait)
        await page.wait_for_timeout(2000)  # the names are decrypted one after the other
        return page

    async def _listing(self):
        from playwright.async_api import async_playwright
        async with async_playwright() as p:
            browser = await self._browser(p)
            try:
                page = await self._open(browser)
                found = {}
                for row in await page.get_by_role("row").all():
                    text = await row.inner_text()
                    name, size = re.search(r"[\w.-]+\.zip", text), re.search(r"([\d.]+)\s*([KMG]?B)\b", text)
                    if name:
                        found[name[0]] = int(float(size[1]) * UNITS[size[2]]) if size else 0
                return sorted(found.items())
            except Exception as e:
                raise SystemExit(f"could not read the LID-DS folder at {self.url} ({type(e).__name__}: {str(e).splitlines()[0]}). "
                                 "Open it in a browser; if it works there, download the archives and use --from FOLDER.")
            finally:
                await browser.close()

    def fetch(self, names, tmp, until=None):
        """Yields (name, file), (name, None) when time is up, or (name, exception). At most one finished archive
        waits while the caller works on the one before."""
        q = queue.Queue(maxsize=1)

        def work():
            for n in names:
                if until and time.time() > until:
                    q.put((n, None))
                    continue
                try:
                    q.put((n, asyncio.run(self._download(n, tmp))))
                except BaseException as e:  # SystemExit too: the caller must hear of it
                    q.put((n, e))
            q.put(None)
        threading.Thread(target=work, daemon=True).start()
        while (x := q.get()) is not None:
            yield x

    async def _download(self, name, tmp):
        from playwright.async_api import async_playwright
        for k in range(self.tries):
            part = Path(tempfile.mkdtemp(prefix="part.", dir=tmp))
            async with async_playwright() as p:
                browser = await self._browser(p, part)
                page = None
                try:
                    page = await self._open(browser)
                    row = page.get_by_role("row").filter(has=page.get_by_text(name, exact=True)).first
                    t0 = time.time()
                    async with page.expect_download(timeout=1000 * self.stall) as d:
                        await row.get_by_role("button", name="Download").first.click()
                    d = await d.value
                    done, size, moved = asyncio.ensure_future(d.path()), 0, time.time()
                    while not (await asyncio.wait({done}, timeout=5))[0]:
                        now = sum(f.stat().st_size for f in part.rglob("*") if f.is_file())
                        if now > size:
                            size, moved = now, time.time()
                        elif time.time() - moved > self.stall:
                            await d.cancel()
                            await asyncio.gather(done, return_exceptions=True)
                            raise OSError(f"nothing arrived for {self.stall} s, after {size / 1e9:.2f} GB")
                    out = Path(tmp) / name
                    shutil.move(done.result(), out)
                    if not zipfile.is_zipfile(out):  # its directory is at the end: a cut off file has none
                        raise OSError(f"{out.stat().st_size / 1e9:.2f} GB arrived, not a whole archive")
                    print(f"  got {name}: {out.stat().st_size / 1e9:.2f} GB, {out.stat().st_size / 1e6 / (time.time() - t0):.0f} MB/s", flush=True)
                    return out
                except Exception as e:
                    says = " | ".join((await page.inner_text("body")).split("\n"))[-300:] if page and not page.is_closed() else ""
                    print(f"  {name}, try {k + 1} of {self.tries}: {type(e).__name__}: {str(e).splitlines()[0]}\n  the page says: {says}", flush=True)
                    if k == self.tries - 1:
                        raise OSError(f"download failed {self.tries} times: {str(e).splitlines()[0]}") from e
                finally:
                    await browser.close()
                    shutil.rmtree(part, ignore_errors=True)


# ---------------------------------------------------------------- recordings (tested)

SPACED = re.compile(r"\S+ \S+ \S+ .+? (\d+) (\w+) >(?: |$)")  # a process name with spaces in it


def _meta(z, name):
    text = z.read(name).decode(errors="replace")
    try:
        return json.loads(text)
    except json.JSONDecodeError:  # some are written as Python dictionaries
        return json.loads(text.replace("'", '"'))


def parse_sc(lines, keep):
    """System call entries of a .sc file: (tokens, thread ids), at most keep of them."""
    tok, tid = [], []
    for line in lines:
        f = line.split(" ", 7)
        if len(f) < 7 or f[6] != ">":
            m = SPACED.match(line) if len(f) > 7 and f[6] not in ("<", ">") else None
            if not m:
                continue
            f = [None] * 4 + [m[1], m[2]]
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
        meta = _meta(z, js)
    return int(bool(meta.get("exploit"))), meta.get("exploit_name") or ""


def recording_row(data, name, scenario, split, keep):
    """One recording zip (bytes) -> output row, or None when it has no .sc or .json."""
    z, sc, js = _open(data)
    with z:
        if not sc or not js:
            return None
        meta = _meta(z, js)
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
    """Yield (member path, bytes) of every recording inside a scenario archive. A recording is a zip of its own, or
    loose files that share a name (x.sc, x.json), which are packed here."""
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            # macOS leaves __MACOSX/._x.zip beside x.zip: 4 KB of attributes, not a recording
            members = [n for n in z.namelist() if "__MACOSX" not in n and not PurePosixPath(n).name.startswith("._")]
            loose = {}
            for n in members:
                if n.endswith((".sc", ".json")):
                    loose.setdefault(str(PurePosixPath(n).with_suffix("")), []).append(n)
            loose = {k: v for k, v in loose.items() if any(n.endswith(".sc") for n in v)}
            if len(loose) == 1 and not any(n.endswith(".zip") for n in members):  # the archive is itself one recording
                yield outer_name, Path(archive).read_bytes()
                return
            for k, files in loose.items():
                b = io.BytesIO()
                with zipfile.ZipFile(b, "w") as one:
                    for n in files:
                        one.writestr(PurePosixPath(n).name, z.read(n))
                yield k + ".zip", b.getvalue()
            for n in members:
                if n.endswith(".zip"):
                    try:
                        data = z.read(n)
                    except (zipfile.BadZipFile, zlib.error):  # damaged inside the archive
                        data = b""
                    yield n, data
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

FEWEST = 100  # a scenario of LID-DS 2021 has more than a thousand recordings


def finished(dst):
    """Scenarios that dst holds completely. Each scenario is appended in one piece after it was converted, so
    only the last one can be cut off, by a session that ended while it was written: it is removed. So is a
    scenario with next to no recordings, which an earlier version wrote when it misread an archive."""
    if not dst.exists():
        return set()
    order, broken, few = [], False, []
    fixed = dst.with_suffix(".fixed")

    def close(name, block, g):
        if name is None:
            return
        if len(block) < FEWEST:
            few.append(name)
            print(f"{dst.name} holds only {len(block)} recordings of {name}: that scenario is converted again")
        else:
            g.writelines(block)
            order.append(name)

    with gzip.open(dst, "rt") as f, gzip.open(fixed, "wt") as g:
        block, name = [], None
        try:
            for line in f:
                s = json.loads(line)["scenario"]
                if s != name:
                    close(name, block, g)
                    block, name = [], s
                block.append(line)
        except (EOFError, OSError, zlib.error, json.JSONDecodeError):
            broken = True
            print(f"{dst.name} was cut off in {name}: that scenario is converted again")
        if not broken:
            close(name, block, g)
    if broken or few:
        shutil.move(fixed, dst)
    else:
        fixed.unlink()
    return set(order)


BROKEN = (zipfile.BadZipFile, zlib.error, EOFError, ValueError, KeyError, NotImplementedError, RuntimeError)


def one_archive(local, path, member_file, keep, per_scenario):
    """Convert one scenario archive into its own gzip member. A recording that cannot be read is skipped, as in the
    authors' own loader, and listed; many of them, or hardly any recording, are an error."""
    meta, bad = [], []  # first pass: labels only, so that the kept recordings alone are parsed
    for member, data in recordings(local, path):
        try:
            lab = recording_label(data)
            if lab is None:
                raise ValueError("no .sc or no .json in it")
            meta.append((member, lab[0]))
        except BROKEN as e:
            bad.append({"recording": member, "bytes": len(data), "starts": data[:8].hex(), "error": f"{type(e).__name__}: {e}"})
    if len(meta) < FEWEST or len(meta) <= 4 * len(bad):  # not a few broken files, but something not understood
        with zipfile.ZipFile(local) as z:
            seen = z.namelist()
        kinds = {}
        for n in seen:
            kinds[PurePosixPath(n).suffix] = kinds.get(PurePosixPath(n).suffix, 0) + 1
        raise ValueError(f"{len(meta)} recordings read, {len(bad)} not {bad[:2]}; {len(seen)} members {kinds}, such as {seen[:3] + seen[-3:]}")
    keepers, n, attacks = pick(meta, per_scenario), 0, 0
    with gzip.open(member_file, "wt") as out:
        for member, data in recordings(local, path):
            if member not in keepers:
                continue
            scenario, split = where(member)
            try:
                row = recording_row(data, PurePosixPath(member).stem, scenario or scenario_name(path), split, keep)
            except BROKEN as e:
                bad.append({"recording": member, "bytes": len(data), "starts": data[:8].hex(), "error": f"{type(e).__name__}: {e}"})
                continue
            out.write(json.dumps({**row, "archive": path}) + "\n")
            n, attacks = n + 1, attacks + row["label"]
    return {"recordings": len(meta) + sum(b["recording"] not in {m for m, _ in meta} for b in bad), "kept": n, "attacks": attacks,
            "unreadable": bad}


def append(member_file, dst):
    with open(member_file, "rb") as r, open(dst, "ab") as w:
        shutil.copyfileobj(r, w, 1 << 22)
        w.flush()
        os.fsync(w.fileno())


def convert(dst, keep, per_scenario, source, only=None, tmpdir=None, until=None):
    """Convert every scenario that dst lacks. One that fails is reported and does not stop the others."""
    archives = [f for f in source.listing() if not only or any(o.lower() in f[0].lower() for o in only)]
    if not archives:
        raise SystemExit("no .zip archives of LID-DS 2021 there")
    done, known = finished(dst), set()
    if done:
        with gzip.open(dst, "rt") as f:
            known = {json.loads(x).get("archive") for x in f}
    # smallest first: the first results, and the first errors, come soon
    todo = [n for n, _ in sorted(archives, key=lambda f: f[1]) if scenario_name(n) not in done and n not in known]
    sizes = dict(archives)
    print(f"{len(archives)} scenarios, {sum(sizes.values()) / 1e9:.1f} GB; to do: {len(todo)}, "
          f"{sum(sizes[n] for n in todo) / 1e9:.1f} GB; done before: {sorted(done)}", flush=True)
    report_file = dst.with_name(dst.name.split(".")[0] + "_report.json")
    report = json.loads(report_file.read_text()) if report_file.exists() else {}
    tmp, t0, failed, lost = Path(tempfile.mkdtemp(prefix="lidds.", dir=tmpdir)), time.time(), [], 0
    try:
        for name, file in source.fetch(todo, tmp, until):
            try:
                if file is None:
                    raise OSError("no time left")
                if isinstance(file, BaseException):
                    raise OSError(str(file))
                got = one_archive(file, name, tmp / "member", keep, per_scenario)
                append(tmp / "member", dst)
                report[name] = got
                report_file.write_text(json.dumps(report, indent=1))
                lost = 0
                print(f"{time.time() - t0:7.0f}s {name}: {got['recordings']} recordings, kept {got['kept']} ({got['attacks']} attack), "
                      f"{len(got['unreadable'])} unreadable", flush=True)
            except (OSError, ValueError, KeyError, EOFError, zipfile.BadZipFile, tarfile.TarError, zlib.error) as e:
                failed.append(name)
                lost += file is not None
                print(f"{time.time() - t0:7.0f}s {name} FAILED: {type(e).__name__}: {e}", flush=True)
            if file is not None and not isinstance(file, BaseException) and Path(file).parent == tmp:
                Path(file).unlink(missing_ok=True)
            if lost == 2:  # something is wrong with all of them: do not spend hours on the other thirteen
                failed += todo[todo.index(name) + 1:]
                print(f"{time.time() - t0:7.0f}s two archives in a row failed: stopped", flush=True)
                break
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if failed:
        raise SystemExit(f"not converted ({len(failed)} of {len(archives)}): {', '.join(failed)}. Run this again to continue.")
    print("LID-DS 2021 is complete." if len(archives) >= 15 or only else f"All {len(archives)} archives given are converted.")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list the archives and their sizes")
    c = sub.add_parser("convert")
    c.add_argument("-o", "--out", type=Path, default=Path.home() / "deadringer-data" / "lidds2021.jsonl.gz")
    c.add_argument("--from", dest="folder", type=Path, help="a folder with archives downloaded by hand")
    c.add_argument("--keep", type=int, default=50000, help="system call entries kept per recording")
    c.add_argument("--per-scenario", type=int, default=600, help="normal recordings kept per scenario (all attacks)")
    c.add_argument("--only", nargs="*", help="only archives whose path contains one of these words")
    c.add_argument("--tmp", default=os.environ.get("TMPDIR"))
    c.add_argument("--until", type=float, help="start no new scenario after this time (seconds since 1970)")
    a = p.parse_args()
    if a.cmd == "list":
        files = Proton().listing()
        for path, size in files:
            print(f"{size / 1e9:8.2f} GB  {path}")
        print(f"{len(files)} files, {sum(s for _, s in files) / 1e9:.1f} GB")
    else:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        convert(a.out, a.keep, a.per_scenario, Folder(a.folder) if a.folder else Proton(), a.only, a.tmp, a.until)


if __name__ == "__main__":
    main()
