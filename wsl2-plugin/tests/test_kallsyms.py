# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""kallsyms carver on a synthetic image built here from the documented layout."""

import random
import struct

import kallsyms
import pytest

SLIDE = 0x1200000
RBASE = kallsyms.CANON_TEXT + SLIDE
BANNER = b"Linux version 6.6.0-test (synthetic)\n\x00"
PAD = 0x4000
N_SYMS = 20100  # the carver rejects num_syms below 20000

# Tokens 0-127 are single characters (control codes become letters), the rest are
# three-letter tokens: enough printable text to pass the token-table sanity check.
TOKENS = [bytes([c]) if 32 < c < 127 else b"z" for c in range(128)]
TOKENS += [b"q%c%c" % (97 + i // 26, 97 + i % 26) for i in range(128)]


def align(buf, n):
    buf += b"\x00" * (-len(buf) % n)


def encode(name):
    """Kallsyms-encode b'<type><name>', using token 128 for each leading 'qaa'."""
    out = bytearray(name.replace(b"qaa", b"\x80"))
    if len(out) < 0x80:
        return bytes([len(out)]) + out
    return bytes([len(out) & 0x7F | 0x80, len(out) >> 7]) + out


def build_image(n_syms=N_SYMS, percpu=True):
    """Return (image, expected {name: (type, runtime VA)}, table offsets)."""
    symbols = [(b"A", b"percpu_abs", 0x1000)] if percpu else []
    symbols += [
        (b"T", b"_text", RBASE),
        (b"T", b"_stext", RBASE),
        (b"t", b"qaa_compressed", RBASE + 0x40),
        (b"D", b"init_task", RBASE + 0x1000000),
    ]
    symbols += [
        (b"t", b"fn_%d" % i, RBASE + 0x100 + 16 * i)
        for i in range(n_syms - len(symbols) - 2)
    ]
    # Longer than 127 encoded bytes, past the 64 names that get sanity-checked.
    symbols.append((b"t", b"L" * 200, RBASE + 0x900000))
    symbols.append((b"D", b"linux_banner", RBASE + PAD))

    # Non-zero filler keeps the zero-pair search fast; no marker can appear in it.
    rng = random.Random(0)
    img = bytearray(rng.choices(range(1, 32), k=PAD))
    where = {}
    img += BANNER
    align(img, 8)
    where["kallsyms_num_syms"] = len(img)
    img += struct.pack("<II", len(symbols), 0)
    where["kallsyms_names"] = len(img)
    for kind, name, _addr in symbols:
        img += encode(kind + name)
    align(img, 8)
    where["kallsyms_markers"] = len(img)
    img += struct.pack("<I", 0) * (len(symbols) // 256 + 1)
    align(img, 8)
    where["kallsyms_token_table"] = len(img)
    index = []
    for token in TOKENS:
        index.append(len(img) - where["kallsyms_token_table"])
        img += token + b"\x00"
    align(img, 8)
    where["kallsyms_token_index"] = len(img)
    img += struct.pack("<256H", *index)
    where["kallsyms_offsets"] = len(img)
    for _kind, _name, addr in symbols:
        if percpu:  # positive = absolute, negative = relative_base - 1 - offset
            img += struct.pack("<i", addr if addr < RBASE else RBASE - 1 - addr)
        else:  # recent kernels: unsigned offset from relative_base
            img += struct.pack("<I", addr - RBASE)
    align(img, 8)
    where["kallsyms_relative_base"] = len(img)
    img += struct.pack("<Q", RBASE)
    img += b"swapper/0\x00"
    img += bytes(rng.choices(range(1, 32), k=PAD))
    return bytes(img), {n: (k, a) for k, n, a in symbols}, where


# An odd num_syms leaves 4 bytes of padding before kallsyms_relative_base.
@pytest.fixture(
    scope="module",
    params=[(N_SYMS, True), (N_SYMS + 1, True), (N_SYMS, False), (N_SYMS + 1, False)],
    ids=["percpu-even", "percpu-odd", "unsigned-even", "unsigned-odd"],
)
def image(request):
    return build_image(*request.param)


def test_carve_runtime_addresses(image):
    img, expected, where = image
    records, info = kallsyms.carve_image(img, deshift=False)
    got = {name: (kind.encode(), addr) for (kind, name), addr in records}
    table = {n.decode(): got.pop(n)[1] for n in list(got) if n.startswith(b"kallsyms_")}
    assert got == expected
    assert table == {n: RBASE + off for n, off in where.items()}
    assert info["num_syms"] == len(expected)
    assert info["slide"] == 0


def test_carve_deshifts_kernel_symbols_only(image):
    img, expected, _where = image
    records, info = kallsyms.carve_image(img)
    got = {name: addr for (_kind, name), addr in records}
    assert info["slide"] == SLIDE
    assert got[b"_text"] == kallsyms.CANON_TEXT
    assert got[b"init_task"] == expected[b"init_task"][1] - SLIDE
    if b"percpu_abs" in expected:
        assert got[b"percpu_abs"] == 0x1000
    addrs = [addr for _entry, addr in records]
    assert addrs == sorted(addrs)


def test_system_map_format(tmp_path):
    out = tmp_path / "System.map"
    kallsyms.write_system_map([(("T", b"_text"), kallsyms.CANON_TEXT)], out)
    assert out.read_bytes() == b"ffffffff81000000 T _text\n"


def test_missing_init_task_is_rejected(image):
    img, _expected, _where = image
    assert (
        kallsyms.carve_image(img.replace(b"\x0aDinit_task", b"\x0aDinit_tusk")) is None
    )


@pytest.mark.parametrize("shift", [1, 4, 6])
def test_buffer_base_need_not_be_aligned(image, shift):
    img, _expected, _where = image
    assert kallsyms.carve_image(b"\x01" * shift + img)[0] == (
        kallsyms.carve_image(img)[0]
    )


def test_no_kallsyms():
    assert kallsyms.carve_image(b"\x01" * 0x10000) is None
    assert kallsyms.carve_image(b"") is None
