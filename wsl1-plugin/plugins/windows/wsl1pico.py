# vol3-wsl / wsl1-plugin — Enumerate WSL1 pico processes (the Linux processes).
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""windows.wsl1pico — List the WSL1 **pico processes** (the Linux processes).

A pico process is a *minimal* NT process (``_EPROCESS`` with a non-NULL
``PicoContext``) whose syscalls are handled by the lxcore pico provider — this is
how WSL1 runs a Linux program **without** a Linux kernel. Because a pico process
*is* a real ``_EPROCESS``, most standard Windows plugins already work on it
(``windows.pslist``, ``windows.handles`` …) — the value here is to **identify**
them, present the NT process tree, and surface pico-specific attributes:

  * ``PicoContext``  — the pico provider's per-process context pointer (the marker).
  * ``PEB``          — normally NULL for a pico/minimal process (no user PEB/ntdll).
  * ``PicoCtx->EPROC`` — verified back-link: ``*(PicoContext+8) == EPROCESS``
    (an lxcore-structure invariant recovered by RE; a MISMATCH is suspicious).
  * NT ``PID/PPID/Parent`` — the Windows view. Note the NT parent is the *launcher*,
    **not** the Linux parent (lxcore re-parents pico processes) — the Linux
    process tree lives inside lxcore's undocumented structures (see WRITEUP.md §8).

Deliberately shares no mechanism with the WSL2 plugin — pure Windows-structure
reading, using the auto-loaded Windows ISF.

Usage::

    vol -p ./wsl1-plugin/plugins -f host.raw windows.wsl1pico.WSL1Pico
"""

import datetime
import logging
import struct
from typing import Dict, Iterator, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, wsl1

vollog = logging.getLogger(__name__)
_NA = renderers.NotApplicableValue
_ADDR_MASK = 0x0000_FFFF_FFFF_FFFF  # compare VAs ignoring sign-extension


class WSL1Pico(interfaces.plugins.PluginInterface):
    """Lists WSL1 pico processes (EPROCESS with a non-NULL PicoContext), as a tree."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 0, 2)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
        ]

    def _row(self, proc, allprocs: Dict[int, object], layer) -> Tuple:
        try:
            pid = int(proc.UniqueProcessId)
        except exceptions.InvalidAddressException:
            pid = 0
        try:
            ppid = int(proc.InheritedFromUniqueProcessId)
        except exceptions.InvalidAddressException:
            ppid = 0
        try:
            comm = utility.array_to_string(proc.ImageFileName)
        except exceptions.InvalidAddressException:
            comm = "-"

        # NT parent name (the launcher — not the Linux parent).
        parent = allprocs.get(ppid)
        if parent is not None:
            try:
                pname = utility.array_to_string(parent.ImageFileName)
            except exceptions.InvalidAddressException:
                pname = "?"
        else:
            pname = "?"
        parent_s = f"{ppid} ({pname})"

        pico_ctx = int(proc.PicoContext)

        # Verified lxcore invariant: *(PicoContext + 8) points back to the EPROCESS.
        link = "?"
        try:
            bp = struct.unpack_from("<Q", layer.read(pico_ctx + 8, 8, pad=True), 0)[0]
            link = "OK" if (bp & _ADDR_MASK) == (proc.vol.offset & _ADDR_MASK) \
                else f"MISMATCH {bp:#x}"
        except exceptions.InvalidAddressException:
            link = "unread"

        try:
            peb = int(proc.Peb)
            peb_s = "NULL (pico)" if peb == 0 else f"{peb:#x}"
        except exceptions.InvalidAddressException:
            peb_s = "NULL (pico)"

        try:
            threads = int(proc.ActiveThreads) if proc.has_member("ActiveThreads") else 0
        except exceptions.InvalidAddressException:
            threads = 0

        try:
            created = proc.get_create_time()
            if not isinstance(created, datetime.datetime):
                created = _NA()
        except Exception:  # noqa: BLE001
            created = _NA()

        try:
            active = bool(proc.ExitTime.QuadPart == 0)
        except Exception:  # noqa: BLE001
            active = True

        return (pid, parent_s, comm, format_hints.Hex(pico_ctx), link, peb_s,
                threads, created, active, format_hints.Hex(proc.vol.offset))

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        kname = self.config["kernel"]
        kernel = self.context.modules[kname]
        layer = self.context.layers[kernel.layer_name]

        # Full PID map (all processes) to resolve parent names.
        allprocs: Dict[int, object] = {}
        for p in pslist.PsList.list_processes(self.context, kname):
            try:
                allprocs[int(p.UniqueProcessId)] = p
            except exceptions.InvalidAddressException:
                continue

        pico = list(wsl1.list_pico_processes(self.context, kname))
        pico_pids = {int(p.UniqueProcessId) for p in pico
                     if _safe_pid(p) is not None}

        # Nest a pico under its parent when the parent is *also* pico (rare, e.g.
        # init under init); otherwise it is a root (its NT parent is a launcher).
        children: Dict[int, list] = {}
        roots = []
        for p in pico:
            pid = _safe_pid(p)
            ppid = _safe_ppid(p)
            if ppid in pico_pids and ppid != pid:
                children.setdefault(ppid, []).append(p)
            else:
                roots.append(p)

        def emit(proc, depth):
            yield (depth, self._row(proc, allprocs, layer))
            for child in children.get(_safe_pid(proc), []):
                yield from emit(child, depth + 1)

        n = 0
        for r in roots:
            for row in emit(r, 0):
                n += 1
                yield row

        if n == 0:
            vollog.info(
                "No pico process found (no EPROCESS with PicoContext != NULL). "
                "Either WSL1 never ran, or the kernel predates pico support."
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Parent (NT launcher)", str),
                ("COMM", str),
                ("PicoContext", format_hints.Hex),
                ("PicoCtx->EPROC", str),
                ("PEB", str),
                ("Threads", int),
                ("Created", datetime.datetime),
                ("Active", bool),
                ("EPROCESS", format_hints.Hex),
            ],
            self._generator(),
        )


def _safe_pid(p):
    try:
        return int(p.UniqueProcessId)
    except exceptions.InvalidAddressException:
        return None


def _safe_ppid(p):
    try:
        return int(p.InheritedFromUniqueProcessId)
    except exceptions.InvalidAddressException:
        return None
