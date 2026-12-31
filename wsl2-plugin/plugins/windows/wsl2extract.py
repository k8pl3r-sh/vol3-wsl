# vol3-wsl project — extract the WSL2 guest RAM into a standalone Linux .raw.
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""windows.wsl2extract — write the WSL2 guest physical memory to a new .raw file.

Produces a standalone **raw Linux memory image** (file offset == guest physical
address) so an analyst can then treat it as an ordinary Linux dump with native
Volatility — no Windows/WSL2 machinery needed downstream::

    vol -o out -p ./wsl2-plugin/plugins -f host.raw windows.wsl2extract.WSL2Extract
    # → out/wsl2-<guid>.raw   (a raw Linux physical image of the guest)
    vol -f out/wsl2-<guid>.raw -s <symbols> linux.pstree   # native Volatility, no plugin

It is also the input for full from-dump symbol reconstruction (BTF + kallsyms).
"""

import logging

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, wsl2_layer

vollog = logging.getLogger(__name__)


class WSL2Extract(interfaces.plugins.PluginInterface):
    """Extracts the WSL2 guest RAM to a standalone raw Linux memory image."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 0, 1)
    _CHUNK = 0x800000  # 8 MiB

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
            requirements.IntRequirement(
                name="pid", description="vmmem PID (default: auto vmmemWSL)",
                optional=True,
            ),
        ]

    def _generator(self):
        info = wsl2_layer.build_wsl2_layer(
            self.context, self.config["kernel"], pid=self.config.get("pid")
        )
        if info is None:
            vollog.warning("No WSL2 guest found.")
            return
        self.context.layers.add_layer(info["layer"])
        layer = self.context.layers[info["layer_name"]]
        tag = (info["guid"] or "wsl2")[:8]

        maxaddr = layer.maximum_address
        file_handle = self.open(f"wsl2-{tag}.raw")
        written = 0
        try:
            for i in range(0, maxaddr + 1, self._CHUNK):
                n = min(self._CHUNK, maxaddr + 1 - i)
                # pad=True: unmapped guest-physical holes are written as zeros so
                # that file offset stays equal to the guest physical address.
                file_handle.write(layer.read(i, n, pad=True))
                written += n
                if self._progress_callback:
                    self._progress_callback(
                        (i / maxaddr) * 100, f"Extracting WSL2 guest ({tag})"
                    )
        except BaseException:  # including KeyboardInterrupt
            # Volatility commits an unclosed file under its final name when the
            # handler is destroyed, so an interrupted export would look complete
            # while missing the high guest RAM (often the kernel itself).
            file_handle.preferred_filename = f"wsl2-{tag}.partial.raw"
            vollog.error(
                f"Export interrupted: {written:#x} of {maxaddr + 1:#x} bytes written; "
                f"{file_handle.preferred_filename} is truncated, do not analyse it."
            )
            raise
        file_handle.close()

        yield (0, (
            file_handle.preferred_filename,
            written,
            format_hints.Hex(maxaddr),
            "raw Linux physical image (file offset = GPA)",
        ))

    def run(self):
        return renderers.TreeGrid(
            [("File", str), ("Bytes written", int), ("Max GPA", format_hints.Hex),
             ("Note", str)],
            self._generator(),
        )
