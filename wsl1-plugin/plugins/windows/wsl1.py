# vol3-wsl / wsl1-plugin — Detection of the WSL1 (pico process) subsystem.
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""windows.wsl1 — Detect the WSL1 footprint in a Windows memory image.

WSL1 is **not** a VM (unlike WSL2). It is a **compatibility layer**: the
``lxcore.sys`` / ``lxss.sys`` drivers translate Linux syscalls into NT operations,
and each "Linux process" runs as a **pico process** — a *minimal* NT process
(no ntdll, no PEB) whose syscalls are dispatched to a **pico provider** (lxcore)
instead of the normal NT syscall path.

So — deliberately — this plugin shares **no mechanism** with the WSL2 plugin:
no guest-physical layer, no LinuxIntel, no BTF/kallsyms ISF. Everything is read
from **Windows kernel structures**, interpreted with the Windows ISF that
Volatility loads automatically (via the kernel PDB). Three independent signals:

1. **Drivers** — ``lxcore.sys`` (+ ``lxss.sys``) present in ``PsLoadedModuleList``.
2. **Pico processes** — ``_EPROCESS.PicoContext != NULL`` (the Linux processes).
   Minimal system processes (Registry, MemCompression, System) are *not* pico:
   they have a NULL ``PicoContext``, so this cleanly isolates WSL1.
3. **Registered WSL1 distros** — the ``…\\CurrentVersion\\Lxss`` registry key,
   filtered on the VM_MODE bit of ``Flags`` (clear for WSL1, set for WSL2).

The helpers here (``find_lxss_drivers``, ``list_pico_processes``) are reused by
``windows.wsl1pico``.

Usage::

    vol -p ./wsl1-plugin/plugins -f host.raw windows.wsl1.WSL1
"""

import logging
import re
from typing import Dict, Iterator, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import registry as registry_layer
from volatility3.plugins.windows import modules, pslist
from volatility3.plugins.windows.registry import hivelist, hivescan

vollog = logging.getLogger(__name__)

# The WSL1 kernel drivers (the pico provider + the subsystem front-end).
_LXSS_DRIVERS = ("lxcore.sys", "lxss.sys")

# Registry key (relative to a user hive root) holding registered WSL distros.
_LXSS_KEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Lxss"

# LXSS_DISTRO_FLAGS_VM_MODE in Microsoft's WSL sources (wslservice.idl).
_LXSS_FLAG_VM_MODE = 0x8


def wsl_generation(distro: Dict) -> int:
    """Return 1 or 2 for a registered distro.

    The generation is the VM_MODE bit of ``Flags``. The ``Version`` value is the
    registration format, not the generation: WSL1 distros carry ``Version == 2``
    too. An absent ``Flags`` means the WSL defaults, which do not set VM_MODE.
    """
    flags = distro.get("Flags")
    return 2 if isinstance(flags, int) and flags & _LXSS_FLAG_VM_MODE else 1


_GUID_RE = re.compile(
    r"\{?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}?"
)
_NA = renderers.NotApplicableValue


# --------------------------------------------------------------------------- #
# Shared helpers (also imported by windows.wsl1pico).
# --------------------------------------------------------------------------- #


def find_lxss_drivers(
    context: interfaces.context.ContextInterface, kernel_module_name: str
) -> Iterator[Tuple[str, int, int, str]]:
    """Yield (name, base, size, path) for each loaded WSL1 driver (lxcore/lxss)."""
    for mod in modules.Modules.list_modules(context, kernel_module_name):
        try:
            name = mod.BaseDllName.get_string()
        except exceptions.InvalidAddressException:
            continue
        if name.lower() not in _LXSS_DRIVERS:
            continue
        try:
            path = mod.FullDllName.get_string()
        except exceptions.InvalidAddressException:
            path = name
        try:
            yield name, int(mod.DllBase), int(mod.SizeOfImage), path
        except exceptions.InvalidAddressException:
            continue


def list_pico_processes(
    context: interfaces.context.ContextInterface, kernel_module_name: str
) -> Iterator[interfaces.objects.ObjectInterface]:
    """Yield every EPROCESS that is a **pico process** (``PicoContext != NULL``).

    This is the WSL1 marker: a non-NULL ``PicoContext`` means the process is
    managed by a pico provider (lxcore for WSL1). Kernels predating pico support
    have no such field — we then yield nothing.
    """
    for proc in pslist.PsList.list_processes(context, kernel_module_name):
        if not proc.has_member("PicoContext"):
            return  # type-wide: this kernel has no pico concept
        try:
            if int(proc.PicoContext) != 0:
                yield proc
        except exceptions.InvalidAddressException:
            continue


def _decode_value(value_node):
    """Return a registry value as a python int/str (or None)."""
    try:
        data = value_node.decode_data()
    except Exception as excp:  # noqa: BLE001
        vollog.debug(f"registry value decode failed: {excp}")
        return None
    if isinstance(data, int):
        return data
    if isinstance(data, bytes):
        return data.decode("utf-16-le", errors="replace").rstrip("\x00").strip()
    return data


def user_hives(
    context: interfaces.context.ContextInterface,
    config_path: str,
    kernel_module_name: str,
) -> Iterator[registry_layer.RegistryHive]:
    """Yield the ``ntuser.dat`` hives: the kernel's hive list, then a pool scan.

    On a live acquisition the hive list can change while memory is being read. The
    list walk then ends early without any error, and the user hives after the break
    are missed. The scan (big-pool table, a few seconds) recovers them.
    """
    seen: set = set()
    for hive in hivelist.HiveList.list_hives(
        context=context,
        base_config_path=config_path,
        kernel_module_name=kernel_module_name,
        filter_string="ntuser.dat",
    ):
        seen.add(hive.hive_offset)
        yield hive

    offsets = []
    try:
        for cmhive in hivescan.HiveScan.scan_hives(context, kernel_module_name):
            try:
                name = str(cmhive.get_name() or "") if cmhive.is_valid() else ""
            except exceptions.InvalidAddressException:
                continue
            if "ntuser.dat" in name.lower() and cmhive.vol.offset not in seen:
                seen.add(cmhive.vol.offset)
                offsets.append(cmhive.vol.offset)
    except Exception as excp:  # noqa: BLE001 - best effort, the list walk came first
        vollog.debug(f"Hive scan failed: {excp}")
    if offsets:
        vollog.info(f"{len(offsets)} user hive(s) recovered by scanning")
        yield from hivelist.HiveList.list_hives(
            context=context,
            base_config_path=config_path,
            kernel_module_name=kernel_module_name,
            hive_offsets=offsets,
        )


def list_wsl_distros(
    context: interfaces.context.ContextInterface,
    config_path: str,
    kernel_module_name: str,
) -> Iterator[Dict]:
    """Yield a dict per registered WSL distro found in any user hive's Lxss key.

    Includes every distro (WSL1 *and* WSL2); the caller filters with ``wsl_generation``.
    """
    seen: set = set()
    for hive in user_hives(context, config_path, kernel_module_name):
        try:
            node_path = hive.get_key(_LXSS_KEY, return_list=True)
        except (KeyError, exceptions.InvalidAddressException,
                registry_layer.RegistryException):
            continue
        except Exception as excp:  # noqa: BLE001
            vollog.debug(f"Lxss get_key failed: {excp}")
            continue

        lxss = node_path[-1]
        try:
            subkeys = list(lxss.get_subkeys())
        except Exception as excp:  # noqa: BLE001
            vollog.debug(f"Lxss get_subkeys failed: {excp}")
            continue

        for sub in subkeys:
            try:
                raw_name = sub.get_name()
            except Exception:  # noqa: BLE001
                continue
            m = _GUID_RE.fullmatch(raw_name or "") or _GUID_RE.search(raw_name or "")
            if not m:
                continue
            guid = m.group(1).lower()
            if guid in seen:
                continue
            values: Dict[str, object] = {}
            try:
                for v in sub.get_values():
                    try:
                        values[v.get_name()] = _decode_value(v)
                    except Exception:  # noqa: BLE001
                        continue
            except Exception as excp:  # noqa: BLE001
                vollog.debug(f"Lxss subkey values failed: {excp}")
            if "DistributionName" not in values:
                continue
            seen.add(guid)
            values["guid"] = guid
            yield values


# --------------------------------------------------------------------------- #
# The detection plugin.
# --------------------------------------------------------------------------- #


class WSL1(interfaces.plugins.PluginInterface):
    """Detects the WSL1 subsystem: lxcore/lxss drivers, pico processes, distros."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 0, 1)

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
            requirements.VersionRequirement(
                name="modules", component=modules.Modules, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="hivelist", component=hivelist.HiveList, version=(2, 0, 0)
            ),
            requirements.VersionRequirement(
                name="hivescan", component=hivescan.HiveScan, version=(2, 0, 0)
            ),
        ]

    @staticmethod
    def _distro_detail(d: Dict) -> str:
        parts = []
        bp = d.get("BasePath")
        if bp:
            parts.append(str(bp))
        if d.get("DefaultUid") is not None:
            parts.append(f"uid {d.get('DefaultUid')}")
        st = d.get("State")
        if st is not None:
            parts.append(f"state {st}")
        return ", ".join(parts) or "-"

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        kname = self.config["kernel"]
        found = False

        # 1) WSL1 drivers (the strongest, version-independent signal).
        for name, base, size, path in find_lxss_drivers(self.context, kname):
            found = True
            yield (0, (f"Driver {name}", "WSL1 subsystem",
                       "loaded (lxcore = pico provider)",
                       f"base {base:#x}, {size // 1024} KiB - {path}"))

        # 2) Pico processes = the Linux processes of WSL1.
        try:
            pico = list(list_pico_processes(self.context, kname))
        except Exception as excp:  # noqa: BLE001
            vollog.debug(f"pico enumeration failed: {excp}")
            pico = []
        if pico:
            found = True
            yield (0, ("Pico processes", "Linux processes (pico)",
                       f"{len(pico)} processes (PicoContext != NULL)",
                       "details: windows.wsl1pico.WSL1Pico"))
        else:
            yield (0, ("Pico processes", "Linux processes (pico)", "0 found",
                       "no EPROCESS with a non-NULL PicoContext"))

        # 3) Registered WSL1 distros (VM_MODE flag clear) from the registry.
        try:
            distros = list(list_wsl_distros(self.context, self.config_path, kname))
        except Exception as excp:  # noqa: BLE001
            vollog.debug(f"distro enumeration failed: {excp}")
            distros = []
        for d in distros:
            if wsl_generation(d) != 1:
                continue  # WSL2, handled by the wsl2-plugin
            found = True
            yield (0, (str(d.get("DistributionName") or d["guid"]),
                       "WSL1 distro (registered)", d["guid"],
                       self._distro_detail(d)))

        if not found:
            vollog.info(
                "No WSL1 footprint: no lxcore/lxss driver, no pico process, no "
                "registered WSL1 distro. This image likely never ran WSL1."
            )

    def run(self):
        return renderers.TreeGrid(
            [("Element", str), ("Type", str), ("Detail", str), ("Info", str)],
            self._generator(),
        )
