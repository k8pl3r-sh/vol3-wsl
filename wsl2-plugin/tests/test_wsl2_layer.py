# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""wsl2_layer: segment derivation and VM selection on fake kernel objects."""

from types import SimpleNamespace

import pytest
from volatility3.framework import contexts, exceptions
from volatility3.framework.automagic import linux
from volatility3.framework.layers import physical, scanners
from volatility3.plugins.windows import wsl2_layer

MIB = 1 << 20
GIB = 1 << 30
BASE = 0x1AB03440000  # low segment VA on the reference host
LOW = 0xF8000000  # low segment length on the reference host
HIGH_GPA = 4 * GIB
GUID = "459bcf75-0000-1111-2222-333344445555"


class FakeVad:
    def __init__(self, start, length, commit=1):
        self.start, self.length, self.commit = start, length, commit

    def get_start(self):
        return self.start

    def get_end(self):
        return self.start + self.length - 1

    def get_commit_charge(self):
        return self.commit


class SmearedVad(FakeVad):
    def get_start(self):
        raise exceptions.InvalidAddressException("fake", self.start, "smeared")


def derive(*vads):
    root = SimpleNamespace(traverse=lambda: iter(vads))
    proc = SimpleNamespace(get_vad_root=lambda: root)
    return wsl2_layer.guest_segments_from_vads(proc)


def test_validated_two_segment_layout(caplog):
    high = 0x2EB800000
    segments, raw = derive(
        FakeVad(BASE + LOW, high),
        FakeVad(BASE - 8 * GIB, 4 * GIB, commit=0),
        FakeVad(BASE + LOW + high, 128 * MIB),  # small neighbour stays out
        FakeVad(BASE, LOW),
    )
    assert segments == [(0, BASE, LOW), (HIGH_GPA, BASE + LOW, high)]
    assert raw == [(BASE, LOW), (BASE + LOW, high)]
    assert not caplog.records


@pytest.mark.parametrize("size", [3 * GIB, GIB, GIB - 16 * MIB, 512 * MIB])
def test_single_segment_is_silent(size, caplog):
    segments, _ = derive(FakeVad(BASE, size), FakeVad(0x7FF000000000, 2 * MIB))
    assert segments == [(0, BASE, size)]
    assert not caplog.records


def test_small_high_segment_goes_above_4g(caplog):
    segments, _ = derive(FakeVad(BASE, LOW), FakeVad(BASE + LOW, 128 * MIB))
    assert segments == [(0, BASE, LOW), (HIGH_GPA, BASE + LOW, 128 * MIB)]
    assert not caplog.records


def test_small_guest_ignores_noise(caplog):
    segments, _ = derive(
        FakeVad(BASE - 100 * MIB, 100 * MIB),  # touching from below: no GPA shift
        FakeVad(BASE, 1008 * MIB),
        FakeVad(BASE + 4 * GIB, 200 * MIB),
        FakeVad(BASE + 8 * GIB, 4 * GIB, commit=0),
    )
    assert segments == [(0, BASE, 1008 * MIB)]
    assert "Ignored committed vmmem VADs" in caplog.text


def test_small_split_guest_is_contiguous_and_flagged(caplog):
    segments, _ = derive(FakeVad(BASE, 600 * MIB), FakeVad(BASE + 600 * MIB, 400 * MIB))
    assert segments == [
        (0, BASE, 600 * MIB),
        (600 * MIB, BASE + 600 * MIB, 400 * MIB),
    ]
    assert "Unexpected guest-RAM layout" in caplog.text


def test_high_segment_at_lower_va_does_not_overlap():
    segments, _ = derive(FakeVad(BASE, 8 * GIB), FakeVad(BASE + 9 * GIB, LOW))
    assert segments == [(0, BASE + 9 * GIB, LOW), (HIGH_GPA, BASE, 8 * GIB)]


def test_three_big_vads_are_flagged(caplog):
    segments, _ = derive(
        FakeVad(BASE, LOW),
        FakeVad(BASE + LOW, 6 * GIB),
        FakeVad(BASE + 20 * GIB, 2 * GIB),
    )
    assert [s[0] for s in segments] == [0, HIGH_GPA, 10 * GIB]
    assert "Unexpected guest-RAM layout" in caplog.text


def test_smeared_vad_is_skipped():
    segments, _ = derive(SmearedVad(BASE - GIB, GIB), FakeVad(BASE, GIB))
    assert segments == [(0, BASE, GIB)]


def test_no_committed_ram():
    assert derive(FakeVad(BASE, 4 * GIB, commit=0), FakeVad(0, MIB)) == ([], [])


# --------------------------------------------------------------------------- #
# Process selection
# --------------------------------------------------------------------------- #


def fake_proc(pid, name, ppid=0, exited=0):
    return SimpleNamespace(
        UniqueProcessId=pid,
        ImageFileName=name,
        InheritedFromUniqueProcessId=ppid,
        ExitTime=SimpleNamespace(QuadPart=exited),
    )


@pytest.fixture
def find(monkeypatch):
    procs = [
        fake_proc(4, "System"),
        fake_proc(100, "vmwp.exe"),
        fake_proc(101, "vmmem", ppid=100),
        fake_proc(200, "vmmemWSL", ppid=999, exited=1),
        fake_proc(201, "vmmemWSL", ppid=999),
    ]
    monkeypatch.setattr(
        wsl2_layer.pslist.PsList, "list_processes", lambda *_a, **_k: iter(procs)
    )
    monkeypatch.setattr(wsl2_layer.utility, "array_to_string", str)
    monkeypatch.setattr(
        wsl2_layer.cmdline.CmdLine, "get_cmdline", lambda *_a: f"vmwp.exe {GUID}"
    )
    context = SimpleNamespace(modules={"k": SimpleNamespace(symbol_table_name="nt")})

    def _find(**kwargs):
        proc = wsl2_layer.find_vmmem_process(context, "k", **kwargs)
        return proc and proc.UniqueProcessId

    return _find


def test_default_selection_prefers_live_vmmemwsl(find):
    assert find() == 201


def test_selection_by_pid(find, caplog):
    assert find(pid=101) == 101
    assert not caplog.records
    assert find(pid=4) == 4
    assert "not a vmmem process" in caplog.text
    assert find(pid=12345) is None


def test_selection_by_vm_id(find):
    assert find(vm_id=GUID.upper()) == 101
    assert find(vm_id="00000000-0000-0000-0000-000000000000") is None
    assert find(vm_id="") is None


def test_partition_guid_is_none_when_cmdline_unreadable(monkeypatch):
    def unreadable(*_a):
        raise exceptions.InvalidAddressException("fake", 0, "paged out")

    monkeypatch.setattr(wsl2_layer.cmdline.CmdLine, "get_cmdline", unreadable)
    child = fake_proc(2, "vmmem", ppid=1)
    by_pid = {1: fake_proc(1, "vmwp.exe")}
    assert wsl2_layer._partition_guid(None, "nt", child, by_pid) is None


# --------------------------------------------------------------------------- #
# Layer and stacker
# --------------------------------------------------------------------------- #


@pytest.fixture
def guest():
    """(context, WSL2Layer) over a 0x3000-byte buffer, segments stored unsorted."""
    context = contexts.Context()
    data = b"A" * 0x1000 + b"B" * 0x1000 + b"C" * 0x1000
    context.layers.add_layer(physical.BufferDataLayer(context, "base", "base", data))
    context.config["wsl2_t.base_layer"] = "base"
    context.config["wsl2_t.segments"] = [HIGH_GPA, 0x1000, 0x1000, 0, 0x2000, 0x1000]
    return context, wsl2_layer.WSL2Layer(context, "wsl2_t", "wsl2_t")


def test_layer_translates_gpa(guest):
    _context, layer = guest
    assert layer.read(0, 4) == b"CCCC"
    assert layer.read(HIGH_GPA + 0xFFC, 4) == b"BBBB"
    assert not layer.is_valid(0x1000)


def test_scan_and_padded_read_survive_missing_pages():
    """One non-resident page must not hide the rest of a scanner chunk."""
    context = contexts.Context()
    data = b"\0" * 0xFF8 + b"needle__" + b"_needle_" + b"\0" * 0xFF8 + b"CC" + b"\0" * 0xFFE
    context.layers.add_layer(physical.BufferDataLayer(context, "phys", "phys", data))
    # "vmmem" address space: pages 0-1 and 3 are resident, page 2 is a hole.
    context.config["vmmem.base_layer"] = "phys"
    context.config["vmmem.segments"] = [0, 0, 0x1000, 0x1000, 0x1000, 0x1000]
    context.config["vmmem.segments"] += [0x3000, 0x2000, 0x1000]
    context.layers.add_layer(wsl2_layer.WSL2Layer(context, "vmmem", "vmmem"))
    context.config["wsl2_t.base_layer"] = "vmmem"
    context.config["wsl2_t.segments"] = [HIGH_GPA, 0, 0x4000]
    layer = wsl2_layer.WSL2Layer(context, "wsl2_t", "wsl2_t")
    context.layers.add_layer(layer)

    runs = [(m[0], m[1]) for m in layer.mapping(HIGH_GPA, 0x4000, ignore_errors=True)]
    assert runs == [(HIGH_GPA, 0x2000), (HIGH_GPA + 0x3000, 0x1000)]
    # The second pattern straddles two resident pages.
    assert list(layer.scan(context, scanners.BytesScanner(b"needle___n"))) == [
        HIGH_GPA + 0xFF8
    ]
    assert list(layer.scan(context, scanners.BytesScanner(b"CC"))) == [
        HIGH_GPA + 0x3000
    ]
    assert layer.read(HIGH_GPA + 0x2FFE, 4, pad=True) == b"\0\0CC"
    with pytest.raises(exceptions.InvalidAddressException):
        layer.read(HIGH_GPA + 0x2FFE, 4)


def test_stacker_fallback_layer_can_be_registered(guest, monkeypatch):
    context, layer = guest
    info = {"layer": layer, "layer_name": layer.name, "guid": None}
    monkeypatch.setattr(wsl2_layer, "_bootstrap_windows_kernel", lambda *_a: "k")
    monkeypatch.setattr(wsl2_layer, "build_wsl2_layer", lambda *_a, **_k: info)
    monkeypatch.setattr(linux.LinuxIntelStacker, "stack", lambda *_a: None)
    result = wsl2_layer.WSL2Stacker.stack(context, "base")
    assert result is layer
    context.layers.add_layer(result)  # what LayerStacker.stack_layer does
    assert result.read(0, 1) == b"C"
