# vol3-wsl project — shared, dependency-free kallsyms carver core.
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""kallsyms carver core — reconstruct a System.map from an x86-64 Linux image.

Pure Python (only ``struct``); **no Volatility import**, so it works on any
bytes-like buffer: an ``mmap`` of a raw guest image (the ``tools/carve_kallsyms.py``
CLI) *or* a slice read from a ``WSL2Layer`` (the ``windows.wsl2profile`` plugin).

All offsets passed around are **buffer-relative**; decoded addresses are kernel
VAs (canonical when ``deshift=True``, else runtime/KASLR-shifted). The tables are
base-relative, in the modern order:

    num_syms | names | markers | [seqs] | token_table | token_index |
    offsets[num_syms] (32-bit) | relative_base (u64)

Two encodings of ``offsets`` exist on x86-64 (see ``_symbol_addresses``): signed with
absolute per-CPU symbols (e.g. 5.15, 6.6), and plain unsigned (seen on 6.18).
"""
import struct

KBASE_LO = 0xFFFFFFFF80000000    # kernel virtual space (x86-64)
CANON_TEXT = 0xFFFFFFFF81000000  # canonical _text base (x86-64, KASLR removed)


def validate_token_index(mm, ti_off):
    """If a valid kallsyms_token_index sits at ti_off, return (tt_start, tokens)."""
    raw = mm[ti_off:ti_off + 512]
    if len(raw) < 512:
        return None
    idx = struct.unpack("<256H", raw)
    if idx[0] != 0 or idx[1] == 0:
        return None
    for k in range(1, 256):
        if idx[k] <= idx[k - 1] or idx[k] - idx[k - 1] > 500:
            return None
    # token_table sits right before token_index; its size = idx[255] + len(last)+1.
    for last_len in range(0, 300):
        tt_start = ti_off - (idx[255] + last_len + 1)
        if tt_start < 0:
            continue
        tt = mm[tt_start:ti_off]
        off = 0
        ok = True
        for k in range(256):
            e = tt.find(b"\x00", off)
            if e < 0 or off != idx[k]:
                ok = False
                break
            off = e + 1
        if ok and off <= len(tt):
            toks = []
            start = 0
            for k in range(256):
                e = tt.find(b"\x00", start)
                toks.append(tt[start:e])
                start = e + 1
            # A real kallsyms_token_table holds ~450 chars of printable tokens;
            # reject null-heavy false positives (empty "tokens").
            total_chars = sum(len(t) for t in toks)
            printable = sum(1 for t in toks for c in t if 32 <= c < 127)
            if total_chars < 300 or printable < total_chars * 0.9:
                continue
            return tt_start, toks
    return None


def _find_kernel_btf(mm):
    """Return the buffer offset of the LARGEST BTF blob (the kernel, not a module)."""
    best_off = best_size = 0
    pos = 0
    while True:
        j = mm.find(b"\x9f\xeb\x01\x00", pos)
        if j < 0:
            break
        try:
            magic, ver, _fl, hdr_len, _t, _tl, s_off, s_len = struct.unpack_from(
                "<HBBIIIII", mm, j
            )
        except struct.error:
            break
        if magic == 0xEB9F and ver == 1 and hdr_len == 24 and s_len:
            total = hdr_len + s_off + s_len
            if 1024 < total < 64 * 1024 * 1024 and total > best_size:
                best_off, best_size = j, total
        pos = j + 4
    return best_off if best_size else -1


def find_token_anchor(mm):
    """Find kallsyms_token_index, bounding the search to the kernel region.

    The kernel image (with kallsyms) sits near the kernel BTF blob, so we scan a
    window around it instead of the whole (mostly-zero) guest image.
    """
    # Anchor on "swapper/0\0" (init_task.comm): a rare string that sits in the
    # kernel data region, right next to the kallsyms tables. Far more reliable than
    # the BTF, which can have duplicate copies elsewhere in guest RAM.
    refs = []
    p = 0
    while len(refs) < 8:
        j = mm.find(b"swapper/0\x00", p)
        if j < 0:
            break
        refs.append(j)
        p = j + 1
    kb = _find_kernel_btf(mm)
    if kb >= 0:
        refs.append(kb)
    banner = mm.find(b"Linux version ")
    if banner >= 0:
        refs.append(banner)

    # Small radius first: the kernel image is ~15 MB, so a tight window starts
    # inside committed kernel data (few zero holes to step over) and reaches the
    # token tables fast. Widen only if needed.
    for ref in refs:
        if ref < 0:
            continue
        for radius in (12 * 1024 * 1024, 64 * 1024 * 1024, 256 * 1024 * 1024):
            lo = max(0, ref - radius)
            hi = min(len(mm), ref + radius)
            win = mm[lo:hi]
            pos = 0
            while True:
                j = win.find(b"\x00\x00", pos)
                if j < 0:
                    break
                if j + 4 <= len(win) and (win[j + 2] or win[j + 3]):
                    r = validate_token_index(mm, lo + j)
                    if r:
                        return lo + j, r[0], r[1]
                # Step by 1, not 2: token_index starts with idx[0]==0 (a \x00\x00
                # pair) preceded by token_table's null terminators. Stepping by 2
                # is parity-locked and can skip the exact start offset inside that
                # zero run; +1 tests every offset.
                pos = j + 1
    return None


def decode_names(mm, names_start, num_syms, tokens):
    """Decode kallsyms_names → list of (type, name); returns (entries, end_off)."""
    entries = []
    pos = names_start
    for _ in range(num_syms):
        length = mm[pos]
        pos += 1
        if length & 0x80:  # extended length (large kernels)
            length = (length & 0x7F) | (mm[pos] << 7)
            pos += 1
        buf = bytearray()
        for _ in range(length):
            buf += tokens[mm[pos]]
            pos += 1
        if not buf:
            return None
        entries.append((chr(buf[0]), bytes(buf[1:])))
    return entries, pos


def _relative_base_off(offsets_off, num_syms):
    """Offset of kallsyms_relative_base: every kallsyms label is 8-aligned, so an
    odd num_syms leaves 4 bytes of padding after the s32 offsets array."""
    return offsets_off + ((4 * num_syms + 7) & ~7)


def _symbol_addresses(mm, offsets_off, num_syms, rbase):
    """Decode kallsyms_offsets into runtime addresses.

    With absolute per-CPU symbols, an offset >= 0 is an absolute value and a kernel
    address is stored as ``relative_base - 1 - offset``, so all kernel symbols are
    negative. Without any negative entry, the table is the plain unsigned form,
    ``relative_base + offset``.
    """
    offsets = struct.unpack_from(f"<{num_syms}i", mm, offsets_off)
    if min(offsets) >= 0:
        return [rbase + o for o in offsets]
    return [o if o >= 0 else rbase - 1 - o for o in offsets]


def find_symbol_tables(mm, ti_off, tokens):
    """Locate offsets[]/relative_base/num_syms/names for a base-relative kernel.

    ``kallsyms_offsets`` starts right after ``token_index`` (always 256 u16
    entries = 512 bytes), and ``relative_base`` is the 8-aligned u64 after the offset
    array. ``kallsyms_num_syms`` sits just before ``kallsyms_names``; the
    ``linux_banner`` string is placed right before num_syms, so we anchor on it
    and confirm each candidate structurally via relative_base.

    Returns (offsets_off, relative_base, num_syms, names_start, num_syms_off,
    banner_off) — the last two anchor the kallsyms table symbols later.
    """
    offsets_off = ti_off + 512  # token_index == 256 * u16

    # num_syms/names candidates: right after each linux_banner occurrence. Keep
    # each candidate's own banner offset — the dump holds several banner copies
    # (log buffers, etc.) and only the one abutting num_syms decodes cleanly.
    cands = []
    p = 0
    while True:
        b = mm.find(b"Linux version ", p)
        if b < 0:
            break
        p = b + 1
        z = mm.find(b"\x00", b, b + 4096)  # banner NUL terminator
        if z < 0:
            continue
        # num_syms is the next value past the NUL (4- or 8-byte aligned); names
        # follow it immediately (as a u32 slot or an 8-byte slot). Align relative
        # to token_index (8-aligned in the kernel), since the buffer base is not
        # necessarily aligned.
        for align in (4, 8):
            slot = z + 1 + (ti_off - z - 1) % align
            if slot + 4 > len(mm):
                continue
            n = struct.unpack_from("<I", mm, slot)[0]
            if 20000 <= n <= 4000000:
                for names_start in (slot + 4, slot + 8):
                    cands.append((n, names_start, slot, b))

    for num_syms, names_start, num_syms_off, banner_off in cands:
        rbase_off = _relative_base_off(offsets_off, num_syms)
        if rbase_off + 8 > len(mm):
            continue
        # relative_base must be a kernel pointer sitting right after offsets[].
        rbase = struct.unpack_from("<Q", mm, rbase_off)[0]
        if rbase < KBASE_LO:
            continue
        res = decode_names(mm, names_start, min(num_syms, 64), tokens)
        if res is None:
            continue
        entries, _ = res
        # sanity: the first names are printable identifiers.
        if all(0 < len(n) < 128 and all(32 <= c < 127 for c in n)
               for _t, n in entries):
            return offsets_off, rbase, num_syms, names_start, num_syms_off, banner_off
    return None


def carve_image(mm, deshift=True):
    """Carve kallsyms from a bytes-like buffer (mmap, or bytes read from a layer).

    Returns ``(records, info)`` or ``None`` on failure:
      * ``records`` — address-sorted list of ``((type_char, name_bytes), address)``,
        including the 7 synthesized kallsyms table symbols.
      * ``info`` — diagnostics dict (num_syms, init_task, slide, table symbol
        count, record count, and the buffer-relative table offsets).
    """
    anchor = find_token_anchor(mm)
    if not anchor:
        return None
    ti_off, tt_start, tokens = anchor
    tabs = find_symbol_tables(mm, ti_off, tokens)
    if not tabs:
        return None
    offsets_off, rbase, num_syms, names_start, num_syms_off, banner_off = tabs
    res = decode_names(mm, names_start, num_syms, tokens)
    if res is None:
        return None
    entries, names_end = res

    # kallsyms_offsets sits right after token_index.
    records = list(zip(entries, _symbol_addresses(mm, offsets_off, num_syms, rbase)))
    m = {n: (t, a) for (t, n), a in records}
    # validate: init_task must exist with a sane (runtime) kernel address.
    it = m.get(b"init_task")
    if not (it and it[1] >= KBASE_LO):
        return None

    # Synthesize the kallsyms table symbols themselves (kallsyms_num_syms, …):
    # absent from kallsyms_names, but volatility3's linux.kallsyms plugin needs
    # them. Their offsets are known; map offset->VA via the linux_banner bridge
    # (its offset and decoded VA are both known; the kernel image is contiguous
    # through this whole region).
    lb = m.get(b"linux_banner")
    n_table = 0
    if lb is not None:
        delta = lb[1] - banner_off               # buffer offset -> runtime VA
        # Each table symbol's VA = its buffer offset + delta. kallsyms_markers is
        # 8-aligned *in the kernel address space*, so round the VA — not the buffer
        # offset, whose base is arbitrary (a window's base need not be 8-congruent
        # to the kernel, which would misplace markers by a few bytes).
        table = {
            b"kallsyms_num_syms": num_syms_off + delta,
            b"kallsyms_names": names_start + delta,
            b"kallsyms_markers": (names_end + delta + 7) & ~7,
            b"kallsyms_token_table": tt_start + delta,
            b"kallsyms_token_index": ti_off + delta,
            b"kallsyms_offsets": offsets_off + delta,
            b"kallsyms_relative_base": _relative_base_off(offsets_off, num_syms) + delta,
        }
        for name, va in table.items():
            if name in m:  # newer kernels already list them
                continue
            records.append((("r", name), va))
            n_table += 1

    # Decoded addresses are runtime (KASLR-shifted). A conventional System.map
    # holds canonical (linked) addresses, like `nm vmlinux`, so de-shift by the
    # slide between the running _text and its canonical base. Absolute symbols
    # (percpu, addr < KBASE_LO) are KASLR-independent and left untouched.
    slide = 0
    if deshift:
        base = m.get(b"_stext") or m.get(b"_text")
        runtime_base = base[1] if base else rbase
        slide = runtime_base - CANON_TEXT

    def canon(a):
        return a - slide if a >= KBASE_LO else a

    records = [((t, n), canon(a)) for (t, n), a in records]
    records.sort(key=lambda r: r[1])  # a System.map is address-sorted
    info = {
        "ti_off": ti_off, "tt_start": tt_start, "offsets_off": offsets_off,
        "rbase": rbase, "num_syms": num_syms, "names_start": names_start,
        "init_task": it[1], "init_task_type": it[0], "slide": slide,
        "n_table_syms": n_table, "n_records": len(records),
    }
    return records, info


def format_system_map(records):
    """Yield ``System.map`` text lines (with trailing newline) for records."""
    for (t, n), a in records:
        yield f"{a:016x} {t} {n.decode('ascii', 'replace')}\n"


def write_system_map(records, out_path):
    """Write records ((type, name), addr) to a System.map file (ASCII, LF)."""
    # newline="" keeps the "\n" line endings (no CRLF translation on Windows) —
    # a System.map describes a Linux kernel and should stay LF-terminated.
    with open(out_path, "w", encoding="ascii", errors="replace", newline="") as o:
        o.writelines(format_system_map(records))
