"""Is this machine ready to record?"""

import ctypes.util
import os
import platform
import shutil
from pathlib import Path


def _read(p):
    try:
        return Path(p).read_text().strip()
    except OSError:
        return None


def _has(module):
    import importlib.util
    return importlib.util.find_spec(module) is not None


def check():
    rel = platform.release()
    ver = tuple(int(x) for x in rel.split("-")[0].split(".")[:2])
    lsm = _read("/sys/kernel/security/lsm") or ""
    disabled = _read("/proc/sys/kernel/io_uring_disabled")
    need = [
        ("x86_64", platform.machine() == "x86_64", platform.machine()),
        ("kernel >= 6.0", ver >= (6, 0), rel),
        ("io_uring enabled", disabled in (None, "0"), f"kernel.io_uring_disabled = {disabled}"),
        ("C compiler", bool(shutil.which("gcc") or shutil.which("cc")), "pacman -S base-devel"),
        ("build/workload", Path("build/workload").exists(), "make"),
    ]
    ebpf = [
        ("kernel BTF", Path("/sys/kernel/btf/vmlinux").exists(), "CONFIG_DEBUG_INFO_BTF"),
        ("BPF LSM active", "bpf" in lsm.split(","), lsm or "cannot read /sys/kernel/security/lsm"),
        ("clang", bool(shutil.which("clang")), "pacman -S clang"),
        ("bpftool", bool(shutil.which("bpftool")), "pacman -S bpf"),
        ("libbpf", bool(ctypes.util.find_library("bpf")), "pacman -S libbpf"),
        ("build/sensor", Path("build/sensor").exists(), "make sensor"),
    ]
    optional = [
        ("torch", _has("torch"), "GRU and Transformer: pip install torch, or use Colab"),
        ("py7zr", _has("py7zr") and _has("multivolumefile"), "2026 dataset: pip install py7zr multivolumefile"),
    ]
    ok = True
    for title, rows in (("required", need), ("eBPF sensor (recommended)", ebpf), ("optional", optional)):
        print(title)
        for name, good, info in rows:
            print(f"  [{'ok' if good else '--'}] {name:<18}" + ("" if good else f" {info}"))
            ok &= good or rows is not need
    if os.geteuid():
        print("note: collect and demo need root (sudo)")
    return 0 if ok else 1
