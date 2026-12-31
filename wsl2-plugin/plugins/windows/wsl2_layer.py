# vol3-wsl project — Phase 1: translation layer
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""WSL2Layer — guest-physical (GPA) address space of a WSL2 utility VM.

Empirically (see WRITEUP.md §4.2), the WSL2 guest RAM is a large
contiguous **virtual** window inside the ``vmmemWSL`` process address space
(base VA ``0x1ab03440000`` on the reference host), split into the classic
below-4G / above-4G segments by the PCI hole. Windows backs that window with
*scattered* host physical pages, but ``vmmemWSL``'s own page tables already
encode the scatter — so Volatility's process layer resolves ``vmmem VA →
host physical → file`` for free.

Therefore GPA→file needs only a thin **segmented** map GPA→(vmmem VA) on top
of the ``vmmemWSL`` process layer. No EPT / ``vid.sys`` reversing required.

    LinuxIntel (guest VA → GPA)
      └─ WSL2Layer            GPA → vmmem VA        (this file, SegmentedLayer)
           └─ <vmmem proc layer>  vmmem VA → host phys   (Volatility, add_process_layer)
                └─ WindowsIntel32e → FileLayer

This module lives under ``plugins/windows/`` (not ``layers/``) so that the
out-of-tree ``--plugin-dirs`` import registers ``WSL2Layer`` as a
TranslationLayer subclass (needed for later stacker integration).
"""

import logging
import os
import re
from typing import Dict, Iterable, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import automagic as automagic_interface
from volatility3.framework.interfaces.configuration import path_join
from volatility3.framework.layers import intel, segmented
from volatility3.framework.objects import utility
from volatility3.plugins.windows import cmdline, pslist

vollog = logging.getLogger(__name__)

# A committed vmmem VAD this big is always taken as guest RAM.
_MIN_GUEST_SEGMENT = 0x4000_0000  # 1 GiB
# Smaller committed VADs are considered only when fewer than two big ones exist
# (small guest, or small high segment). The floor is a heuristic noise cut-off,
# not a documented Hyper-V value.
_MIN_SMALL_SEGMENT = 0x400_0000  # 64 MiB
# Standard PC guest-physical layout: low RAM at GPA 0, high RAM above the 4G hole.
_HIGH_RAM_GPA_BASE = 0x1_0000_0000
# Low RAM shorter than this did not reach the PCI hole, so nothing was pushed above
# 4 GiB. Heuristic: the split guests measured so far all have low RAM up to 0xF8000000.
_MIN_LOW_RAM_BEFORE_HOLE = 0xC000_0000  # 3 GiB

_GUID_RE = re.compile(
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
)


class WSL2Layer(segmented.SegmentedLayer):
    """A GPA→(vmmem VA) segmented translation layer for a WSL2 guest.

    Config:
      * ``base_layer`` — the vmmemWSL process layer name.
      * ``segments``   — flat ``[gpa, va, length]*`` list (ints), guest-physical
                         base, mapped vmmem VA, and length per segment.
    """

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.TranslationLayerRequirement(name="base_layer", optional=False),
            requirements.ListRequirement(
                name="segments",
                element_type=int,
                description="Flat [gpa, va, length] triples mapping GPA to vmmem VA",
                optional=False,
            ),
        ]

    def _load_segments(self) -> None:
        flat = list(self.config["segments"])
        if len(flat) % 3 != 0:
            raise ValueError("WSL2Layer 'segments' must be a flat list of [gpa,va,len]")
        segs: List[Tuple[int, int, int, int]] = []
        for i in range(0, len(flat), 3):
            gpa, va, length = flat[i], flat[i + 1], flat[i + 2]
            # (logical=GPA, mapped=vmmem VA, length, mapped_length) — linear.
            segs.append((gpa, va, length, length))
        segs.sort(key=lambda s: s[0])
        self._segments = segs

    def mapping(
        self, offset: int, length: int, ignore_errors: bool = False
    ) -> Iterable[Tuple[int, int, int, int, str]]:
        """Like SegmentedLayer.mapping, but honest about pages that are not resident.

        A segment is only an address range: the host backs guest RAM on demand, so a
        fresh guest is full of holes. Reporting a segment as fully present makes the
        scanner drop a whole 16 MiB chunk for a single missing page.
        """
        base = self.context.layers[self._base_layer]
        holes = ignore_errors and isinstance(
            base, interfaces.layers.TranslationLayerInterface
        )
        for gpa, size, va, _, name in super().mapping(offset, length, ignore_errors):
            if not holes:
                yield gpa, size, va, size, name
                continue
            start = end = va  # resident run, merged across scattered host pages
            for sub_va, sub_size, *_rest in base.mapping(va, size, ignore_errors=True):
                if sub_va != end:
                    if end > start:
                        yield gpa + start - va, end - start, start, end - start, name
                    start = sub_va
                end = sub_va + sub_size
            if end > start:
                yield gpa + start - va, end - start, start, end - start, name


# --------------------------------------------------------------------------- #
# Construction helpers (used by validation plugins and, later, the stacker).
# --------------------------------------------------------------------------- #


def _procs_by_pid(context, kernel_module_name) -> Dict[int, object]:
    result: Dict[int, object] = {}
    for p in pslist.PsList.list_processes(context, kernel_module_name):
        try:
            result[int(p.UniqueProcessId)] = p
        except exceptions.InvalidAddressException:
            continue
    return result


def find_vmmem_process(
    context: interfaces.context.ContextInterface,
    kernel_module_name: str,
    pid: Optional[int] = None,
    vm_id: Optional[str] = None,
):
    """Select the target vmmem EPROCESS.

    Priority: explicit ``pid`` > explicit ``vm_id`` (Hyper-V partition GUID) >
    ``vmmemWSL`` (the WSL2 utility VM) > any ``vmmem`` process. Returns None if an
    explicit selector (pid/vm_id) is given but matches nothing. Without a pid,
    exited processes are ignored: one can stay listed after a VM restart, but its
    address space, hence the guest RAM mapping, is gone.
    """
    kernel = context.modules[kernel_module_name]
    by_pid = _procs_by_pid(context, kernel_module_name) if vm_id is not None else None
    wsl = fallback = None
    for proc in pslist.PsList.list_processes(context, kernel_module_name):
        try:
            name = utility.array_to_string(proc.ImageFileName)
            is_vmmem = name.lower().startswith("vmmem")
            if pid is not None:
                if int(proc.UniqueProcessId) == pid:
                    if not is_vmmem:
                        vollog.warning(f"PID {pid} is '{name}', not a vmmem process.")
                    return proc
                continue
            if not is_vmmem or int(proc.ExitTime.QuadPart) != 0:
                continue
        except exceptions.InvalidAddressException:
            continue
        if vm_id is not None:
            guid = _partition_guid(context, kernel.symbol_table_name, proc, by_pid)
            if guid and guid.lower() == vm_id.lower():
                return proc
            continue
        if name.lower().startswith("vmmemwsl") and wsl is None:
            wsl = proc
        if fallback is None:
            fallback = proc
    if pid is not None or vm_id is not None:
        return None
    return wsl or fallback


def _select_ram_vads(vads: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Pick the guest-RAM VADs among committed [(va_start, length)], sorted by VA.

    Two or more VADs of at least 1 GiB are taken as they are (validated layout).
    Otherwise start from the largest VAD and add only smaller ones that directly
    follow it: in the guests measured so far the high segment starts where the low one
    ends. That adjacency is an observation, not a documented guarantee, so skipped
    VADs are reported. Never extend downwards: a wrong VAD in front would shift every
    guest-physical address, a wrong one behind only adds an unused range.
    """
    big = sorted(v for v in vads if v[1] >= _MIN_GUEST_SEGMENT)
    if len(big) >= 2 or not vads:
        return big

    seed = max(vads, key=lambda v: v[1])
    chosen = [seed]
    rest = sorted(v for v in vads if v != seed)
    for va, length in rest:
        if va == chosen[-1][0] + chosen[-1][1]:
            chosen.append((va, length))

    skipped = [v for v in rest if v not in chosen]
    if skipped:
        vollog.warning(
            "Ignored committed vmmem VADs that do not follow the main guest-RAM VAD: "
            + ", ".join(f"{va:#x} ({length >> 20} MiB)" for va, length in skipped)
        )
    return chosen


def guest_segments_from_vads(
    proc,
) -> Tuple[List[Tuple[int, int, int]], List[Tuple[int, int]]]:
    """Derive [(gpa, va, length)] guest-RAM segments from vmmem's largest VADs.

    Returns (segments, raw_vads) where raw_vads is [(va_start, length)] sorted by VA.
    """
    committed: List[Tuple[int, int]] = []
    for vad in proc.get_vad_root().traverse():
        try:
            start = int(vad.get_start())
            end = int(vad.get_end())
        except Exception:  # noqa: BLE001 - smeared vad
            continue
        length = end - start + 1
        if length < _MIN_SMALL_SEGMENT:
            continue
        # Guest RAM is committed & backed; the giant PAGE_NOACCESS reservation
        # (commit == 0) must be excluded — it is not guest memory.
        try:
            commit = int(vad.get_commit_charge())
        except Exception:  # noqa: BLE001
            commit = 0
        if commit <= 0:
            vollog.debug(f"Skipping uncommitted VAD {start:#x} ({length >> 20} MiB)")
            continue
        committed.append((start, length))
    ram = _select_ram_vads(committed)

    # A VAD longer than 4 GiB cannot be the low segment, whatever the VA order.
    if len(ram) == 2 and ram[0][1] > _HIGH_RAM_GPA_BASE >= ram[1][1]:
        ram.reverse()

    segments: List[Tuple[int, int, int]] = []
    for idx, (va, length) in enumerate(ram):
        # Standard PC guest-physical layout: first (lowest-VA) window = low RAM
        # at GPA 0; second = high RAM at 4 GiB (above the PCI hole).
        gpa = segments[-1][0] + segments[-1][2] if segments else 0
        if idx == 1 and (
            ram[0][1] >= _MIN_LOW_RAM_BEFORE_HOLE or length >= _MIN_GUEST_SEGMENT
        ):
            gpa = max(gpa, _HIGH_RAM_GPA_BASE)
        segments.append((gpa, va, length))

    # One segment (guest that fits below the PCI hole) and low/high are the expected
    # layouts; anything else is a guess worth flagging.
    if (
        len(segments) > 2
        or (len(segments) == 2 and segments[1][0] != _HIGH_RAM_GPA_BASE)
        or (len(segments) == 1 and segments[0][2] > _HIGH_RAM_GPA_BASE)
    ):
        vollog.warning(
            "Unexpected guest-RAM layout, GPA mapping may be approximate: "
            + ", ".join(f"GPA {g:#x} ({n >> 20} MiB)" for g, _, n in segments)
        )
    return segments, sorted(ram)


def _partition_guid(
    context: interfaces.context.ContextInterface,
    kernel_table_name: str,
    proc,
    by_pid: Dict[int, object],
) -> Optional[str]:
    """Recover the Hyper-V partition GUID from the parent vmwp.exe cmdline."""
    try:
        parent = by_pid.get(int(proc.InheritedFromUniqueProcessId))
        if parent is None:
            return None
        cl = cmdline.CmdLine.get_cmdline(context, kernel_table_name, parent) or ""
    except Exception as excp:  # noqa: BLE001 - best effort, e.g. paged-out PEB
        vollog.debug(f"Partition GUID not recovered: {excp}")
        return None
    m = _GUID_RE.search(cl)
    return m.group(1).lower() if m else None


def build_wsl2_layer(
    context: interfaces.context.ContextInterface,
    kernel_module_name: str,
    pid: Optional[int] = None,
    vm_id: Optional[str] = None,
) -> Optional[Dict]:
    """Build a WSL2Layer over the vmmem process layer.

    The returned layer is NOT added to ``context.layers`` — the caller (plugin or
    stacker) adds it (the stacker relies on returning an unregistered layer).

    Returns a dict with keys: layer, layer_name, base_layer, segments, guid, proc —
    or None if no vmmem process/guest segments were found.
    """
    kernel = context.modules[kernel_module_name]
    proc = find_vmmem_process(context, kernel_module_name, pid=pid, vm_id=vm_id)
    if proc is None:
        vollog.info("No vmmem process found; cannot build WSL2 layer.")
        return None

    # base layer = the vmmem process's own virtual address space
    base_layer = proc.add_process_layer()

    segments, _vads = guest_segments_from_vads(proc)
    if not segments:
        vollog.warning("vmmem process has no large guest-RAM VAD; cannot build layer.")
        return None

    # deterministic name from the partition GUID (falls back to a free name)
    by_pid = _procs_by_pid(context, kernel_module_name)
    guid = _partition_guid(context, kernel.symbol_table_name, proc, by_pid)
    layer_name = f"wsl2_{guid[:8]}" if guid else context.layers.free_layer_name("wsl2")
    if layer_name in context.layers:
        layer_name = context.layers.free_layer_name(layer_name)

    flat: List[int] = []
    for gpa, va, length in segments:
        flat += [gpa, va, length]

    context.config[path_join(layer_name, "base_layer")] = base_layer
    context.config[path_join(layer_name, "segments")] = flat

    layer = WSL2Layer(context, layer_name, layer_name)

    return {
        "layer": layer,
        "layer_name": layer_name,
        "base_layer": base_layer,
        "segments": segments,
        "guid": guid,
        "proc": proc,
    }


# --------------------------------------------------------------------------- #
# Automagic: build the whole stack so `linux.*` plugins run on the WSL2 guest.
# --------------------------------------------------------------------------- #

_NT_PDBS = [b"ntkrnlmp.pdb", b"ntoskrnl.pdb", b"ntkrnlpa.pdb", b"ntkrpamp.pdb"]
_NT_SYMBOL_CLASS = "volatility3.framework.symbols.windows.WindowsKernelIntermedSymbols"


def _bootstrap_windows_kernel(context, file_layer_name, progress_callback=None):
    """From a raw physical layer, build a Windows intel layer + nt symbols + module.

    Volatility excludes the Windows automagic when running a *linux* plugin, but our
    guest lives inside a Windows host — so we reproduce the minimal Windows bootstrap
    here. Returns the (registered) kernel module name, or None if this is not a
    suitable Windows image.
    """
    # Imported lazily to avoid import cost/cycles at module load.
    from volatility3.framework.automagic.windows import WindowsIntelStacker
    from volatility3.framework.symbols.windows import pdbutil

    win_layer = WindowsIntelStacker.stack(context, file_layer_name, progress_callback)
    if win_layer is None:
        return None
    context.layers.add_layer(win_layer)
    win_name = win_layer.name

    kernel = None
    for res in pdbutil.PDBUtility.pdbname_scan(
        context, win_name, 0x1000, _NT_PDBS, progress_callback=progress_callback
    ):
        if res.get("mz_offset") is not None:
            kernel = res
            break
    if kernel is None:
        vollog.debug("WSL2Stacker: no kernel PDB/MZ found on the Windows layer.")
        return None

    nt_table = pdbutil.PDBUtility.load_windows_symbol_table(
        context,
        kernel["GUID"],
        kernel["age"],
        kernel["pdb_name"],
        _NT_SYMBOL_CLASS,
        config_path=path_join("wsl2_bootstrap", "nt"),
        progress_callback=progress_callback,
    )
    if not nt_table:
        vollog.debug("WSL2Stacker: could not load nt symbols for the host kernel.")
        return None

    module = context.module(nt_table, layer_name=win_name, offset=kernel["mz_offset"])
    return module.name


class WSL2Stacker(automagic_interface.StackerLayerInterface):
    """Inserts the WSL2 guest-physical layer into the stack for ``linux.*`` plugins.

    From the raw file it bootstraps the Windows host (layer + nt symbols), locates
    the target vmmem utility VM and builds ``vmmem proc layer → WSL2Layer``. The
    built-in Linux stacker (order 34/35) then stacks ``LinuxIntel32e`` on top, so
    every ``linux.*`` plugin works against the guest.

    VM selection (when several VMs exist): env ``VOL_WSL2_PID`` or ``VOL_WSL2_VMID``
    (partition GUID); default is the WSL2 utility VM (``vmmemWSL``).
    """

    # Run before LinuxIntelVMCOREINFOStacker(34)/LinuxIntelStacker(35), after vmware(20).
    stack_order = 33
    # Build the guest layer only for linux plugins; never disturb windows/mac runs.
    exclusion_list = ["mac", "windows"]

    @classmethod
    def stack(cls, context, layer_name, progress_callback=None):
        base = context.layers[layer_name]
        # Only bootstrap from a raw physical file layer (never from a built layer).
        if isinstance(base, (intel.Intel, WSL2Layer)):
            return None
        if base.metadata.get("os", None) not in (None, "Unknown", "Windows"):
            return None

        try:
            kernel_module_name = _bootstrap_windows_kernel(
                context, layer_name, progress_callback
            )
        except Exception as excp:  # noqa: BLE001 - stacking must never hard-fail
            vollog.debug(f"WSL2Stacker: Windows bootstrap failed: {excp}")
            return None
        if kernel_module_name is None:
            return None

        pid = None
        env_pid = os.environ.get("VOL_WSL2_PID")
        if env_pid:
            try:
                pid = int(env_pid)
            except ValueError:
                vollog.warning(f"VOL_WSL2_PID is not an integer: {env_pid!r}")
        vm_id = os.environ.get("VOL_WSL2_VMID") or None

        try:
            info = build_wsl2_layer(context, kernel_module_name, pid=pid, vm_id=vm_id)
        except Exception as excp:  # noqa: BLE001
            vollog.debug(f"WSL2Stacker: building WSL2 layer failed: {excp}")
            return None
        if info is None:
            return None

        wsl2_layer = info["layer"]
        context.layers.add_layer(wsl2_layer)
        vollog.debug(
            f"WSL2Stacker: built '{info['layer_name']}' (guid={info['guid']}) "
            "for the WSL2 guest."
        )

        # Build LinuxIntel on top *ourselves* using the scan-based find_aslr, which
        # computes the KASLR shift RELATIVE to the ISF (so it works with a
        # kallsyms-derived ISF and across guest reboots). Doing it here also
        # pre-empts the built-in VMCOREINFO stacker, which assumes an *unrelocated*
        # ISF and would mis-shift our runtime-address symbols. Because the result is
        # an intel.Intel layer, the built-in linux stackers won't re-process it.
        from volatility3.framework.automagic.linux import LinuxIntelStacker

        try:
            linux_layer = LinuxIntelStacker.stack(
                context, wsl2_layer.name, progress_callback
            )
        except Exception as excp:  # noqa: BLE001
            vollog.debug(f"WSL2Stacker: LinuxIntel stacking failed: {excp}")
            linux_layer = None

        if linux_layer is not None:
            vollog.debug(
                f"WSL2Stacker: stacked LinuxIntel '{linux_layer.name}' on the guest."
            )
            return linux_layer

        vollog.warning(
            "WSL2Stacker: could not build LinuxIntel via find_aslr; returning the raw "
            "guest layer (a built-in linux stacker will try, results may be degraded)."
        )
        # The framework registers whatever we return and rejects duplicate names.
        context.layers.del_layer(wsl2_layer.name)
        return wsl2_layer
