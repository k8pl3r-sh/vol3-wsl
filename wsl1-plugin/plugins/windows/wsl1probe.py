# vol3-wsl / wsl1-plugin — Research/RE tool for the lxcore PicoContext structure.
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""windows.wsl1probe — **research tool** (not for routine triage): dump the raw
lxcore ``PicoContext`` region of each pico process for offline reverse-engineering,
and report the recovered structure invariants.

Why it exists: the Linux-specific state (Linux PID, fd table, VFS) lives in
lxcore's **undocumented** per-process structure, reachable from ``PicoContext``.
This dumps those regions (``-o <dir>`` -> ``<ntpid>_<comm>.picoctx.bin``) so the
layout can be reversed per Windows build. Confirmed so far (Win 26100-class):

  * ``PicoContext + 0x08`` -> back-pointer to the owning ``_EPROCESS`` (verified).
  * ``PicoContext + 0x00`` -> a **shared** lxcore object (identical for every pico
    process — the provider/global, not per-process state).

The per-process **Linux PID** is behind further per-process pointers and is not a
plain field in the first page; pinning it needs lxcore symbols or more RE per build.

Usage::  vol -o OUT -p ./wsl1-plugin/plugins -f dump windows.wsl1probe.WSL1Probe
"""

import logging
import struct
from typing import Iterator, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, wsl1

vollog = logging.getLogger(__name__)
_DUMP = 0x800          # bytes of PicoContext to dump per process
_ADDR_MASK = 0x0000_FFFF_FFFF_FFFF


class WSL1Probe(interfaces.plugins.PluginInterface):
    """Research: dump raw PicoContext regions + report recovered invariants."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 0, 3)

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

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        kname = self.config["kernel"]
        kernel = self.context.modules[kname]
        layer = self.context.layers[kernel.layer_name]

        for proc in wsl1.list_pico_processes(self.context, kname):
            ntpid = int(proc.UniqueProcessId)
            comm = utility.array_to_string(proc.ImageFileName)
            ctx = int(proc.PicoContext)
            try:
                data = layer.read(ctx, _DUMP, pad=True)
            except exceptions.InvalidAddressException:
                data = b""

            shared0 = struct.unpack_from("<Q", data, 0)[0] if len(data) >= 8 else 0
            bp = struct.unpack_from("<Q", data, 8)[0] if len(data) >= 16 else 0
            bp_ok = (bp & _ADDR_MASK) == (proc.vol.offset & _ADDR_MASK)

            fh = self.open(f"{ntpid}_{comm}.picoctx.bin")
            fh.write(data)
            fh.close()

            yield (0, (ntpid, comm, format_hints.Hex(ctx),
                       format_hints.Hex(shared0),          # +0x0 shared lxcore object
                       "OK" if bp_ok else f"NO ({bp:#x})",  # +0x8 EPROCESS backptr
                       fh.preferred_filename))

    def run(self):
        return renderers.TreeGrid(
            [("NTPID", int), ("COMM", str), ("PicoContext", format_hints.Hex),
             ("shared@+0x0", format_hints.Hex), ("EPROC backptr @+0x8", str),
             ("dump", str)],
            self._generator(),
        )
