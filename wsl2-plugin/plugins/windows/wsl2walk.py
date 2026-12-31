# vol3-wsl project — Phase 1: translation layer validation
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""windows.wsl2walk — validate the WSL2 translation layer from guest memory.

Builds the ``WSL2Layer`` (GPA space of the WSL2 utility VM) and scans it for a
byte pattern — by default the Linux kernel banner. This is the guest-physical
equivalent of ``banners.Banners``: if the banner shows up here, at *guest*
physical addresses read through ``WSL2Layer → vmmem proc layer → host → file``,
the whole GPA→file chain is proven (no ISF needed).

Usage::

    vol -p ./wsl2-plugin/plugins -f host.raw windows.wsl2walk.WSL2Walk
    vol ... windows.wsl2walk.WSL2Walk --needle "swapper" --max_hits 4
"""

import logging
from typing import Iterator, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers.scanners import BytesScanner
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, wsl2_layer

vollog = logging.getLogger(__name__)


class WSL2Walk(interfaces.plugins.PluginInterface):
    """Reads the WSL2 guest RAM through the WSL2 translation layer (validation)."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 0, 1)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
            requirements.IntRequirement(
                name="pid",
                description="vmmem PID to use (default: auto-detect vmmemWSL)",
                optional=True,
            ),
            requirements.StringRequirement(
                name="needle",
                description="Byte string to scan for in guest RAM",
                default="Linux version ",
                optional=True,
            ),
            requirements.IntRequirement(
                name="max_hits",
                description="Stop after this many hits",
                default=12,
                optional=True,
            ),
        ]

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        info = wsl2_layer.build_wsl2_layer(
            self.context, self.config["kernel"], pid=self.config.get("pid")
        )
        if info is None:
            vollog.warning("Could not build WSL2 layer (no vmmem/guest RAM found).")
            return

        self.context.layers.add_layer(info["layer"])
        layer = self.context.layers[info["layer_name"]]
        seg_repr = ", ".join(
            f"GPA {g:#x}->VA {v:#x} ({l/(1024**3):.2f} GiB)"
            for g, v, l in info["segments"]
        )
        vollog.info(
            f"Built layer '{info['layer_name']}' (guid={info['guid']}) over "
            f"'{info['base_layer']}'; segments: {seg_repr}"
        )

        needle = self.config.get("needle", "Linux version ").encode(
            "utf-8", errors="ignore"
        )
        max_hits = self.config.get("max_hits", 12)

        count = 0
        for offset in layer.scan(
            context=self.context, scanner=BytesScanner(needle)
        ):
            try:
                data = layer.read(offset, 160, pad=True)
            except exceptions.InvalidAddressException:
                continue
            # First line only, NUL-trimmed.
            line = data.split(b"\x00")[0].split(b"\n")[0]
            text = line.decode("utf-8", errors="replace")
            yield (0, (format_hints.Hex(offset), text))
            count += 1
            if count >= max_hits:
                break

    def run(self):
        return renderers.TreeGrid(
            [("Guest GPA", format_hints.Hex), ("Match (guest RAM)", str)],
            self._generator(),
        )
