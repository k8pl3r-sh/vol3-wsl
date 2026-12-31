#!/usr/bin/env python3
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""carve_kallsyms.py — reconstruct a System.map from a raw x86-64 Linux memory image.

Pure Python, no external dependency. Thin CLI over the shared carver core in
``plugins/windows/kallsyms.py`` (the same code the ``windows.wsl2profile`` plugin
runs in-process against a ``WSL2Layer``). It anchors on ``kallsyms_token_index``,
validates the token table, decodes names + addresses (CONFIG_KALLSYMS_BASE_RELATIVE,
the x86-64 default), de-shifts KASLR to canonical link-time addresses, and appends
the 7 kallsyms table symbols.

    python carve_kallsyms.py [--shifted] <guest.raw> <out/System.map>

``--shifted`` keeps runtime (KASLR-shifted) addresses instead of canonical ones.
The guest image is what ``windows.wsl2extract`` produces (file offset == GPA), so
this closes the last gap for a fully from-dump ISF — no access to the live machine.
"""
import mmap
import os
import sys

# Import the shared, dependency-free core that lives with the plugin, so the CLI
# and the in-process plugin decode kallsyms with one implementation.
sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "plugins", "windows")
)
import kallsyms  # noqa: E402


def carve(path, out_path, deshift=True):
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    print(f"[*] image: {len(mm) / 1024**3:.1f} GiB")

    result = kallsyms.carve_image(mm, deshift=deshift)
    if result is None:
        print("[!] kallsyms not found / not decodable"); return 1
    records, info = result

    print(f"[+] token_index @ {info['ti_off']:#x}, token_table @ {info['tt_start']:#x}")
    print(f"[+] offsets @ {info['offsets_off']:#x} ; relative_base = {info['rbase']:#x} ; "
          f"num_syms = {info['num_syms']} ; names @ {info['names_start']:#x}")
    print(f"[+] init_task = {info['init_task']:#x} (type {info['init_task_type']})")
    if info["n_table_syms"]:
        print(f"[+] +{info['n_table_syms']} synthesized kallsyms table symbols")
    if info["slide"]:
        print(f"[+] KASLR slide = {info['slide']:#x} (de-shift -> canonical)")

    kallsyms.write_system_map(records, out_path)
    print(f"[+] System.map written: {out_path} ({info['n_records']} symbols)")
    return 0


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    deshift = "--shifted" not in sys.argv  # default: canonical (de-shifted)
    if len(args) != 2:
        print("usage: carve_kallsyms.py [--shifted] <guest.raw> <System.map>")
        sys.exit(2)
    sys.exit(carve(args[0], args[1], deshift=deshift))
