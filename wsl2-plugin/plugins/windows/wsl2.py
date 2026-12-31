# vol3-wsl project — Phase 0: detection
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""windows.wsl2 — Detect WSL2/Hyper-V utility VMs *and* the WSL distros in them.

Phase 0 of the vol3-wsl project. Host Windows symbols only — no Linux ISF.

Two levels are surfaced, as a parent/child TreeGrid:

* **Utility VMs** — the ``vmmem<VmName>`` backing processes (``vmmemWSL`` for the
  WSL2 lightweight VM, ``vmmemCmZygote`` for Docker Desktop, plain ``vmmem`` for a
  classic Hyper-V VM). The Hyper-V **partition GUID** is recovered from the parent
  ``vmwp.exe`` command line — a *stable* id we will reuse to name the WSL2 layer
  deterministically in Phase 1 (cf. glossary §13).
* **WSL distros** — read from the ``…\\CurrentVersion\\Lxss`` registry key of each
  user hive (name, version, flavor, base path, default uid). Several distros can be
  registered at once; the one(s) actually *running* are correlated to their VM via
  the ``wslhost.exe --distro-id {…} --vm-id {…}`` command lines. All WSL2 distros
  share a **single** utility VM, so running distros appear as children of ``vmmemWSL``.

Volatility concepts illustrated (cf. glossary):
  * RequirementInterface — declare needs (kernel, PsList/CmdLine/HiveList APIs).
  * Reuse over reinvention — PsList, CmdLine.get_cmdline, HiveList.list_hives.
  * TreeGrid — typed, hierarchical, renderer-agnostic output.

Usage::

    vol -p ./wsl2-plugin/plugins -f host.raw windows.wsl2.WSL2
"""

import logging
import re
from typing import Dict, Iterator, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import registry as registry_layer
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import cmdline, pslist
from volatility3.plugins.windows.registry import hivelist, hivescan

vollog = logging.getLogger(__name__)

# Matches a GUID with or without surrounding braces.
_GUID_RE = re.compile(
    r"\{?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}?"
)
_DISTRO_ID_RE = re.compile(r"--distro-id\s*\{?([0-9a-fA-F-]{36})\}?", re.IGNORECASE)
_VM_ID_RE = re.compile(r"--vm-id\s*\{?([0-9a-fA-F-]{36})\}?", re.IGNORECASE)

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


# Host-side control-plane processes whose command lines carry VM/distro GUIDs.
_PLUMBING = {"wslhost.exe", "wslrelay.exe", "vmwp.exe"}

_NA = renderers.NotApplicableValue


class WSL2(interfaces.plugins.PluginInterface):
    """Detects WSL2/Hyper-V utility VMs and the WSL distros running in them."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 0, 2)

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
            requirements.VersionRequirement(
                name="cmdline", component=cmdline.CmdLine, version=(1, 0, 0)
            ),
            requirements.VersionRequirement(
                name="hivelist", component=hivelist.HiveList, version=(2, 0, 0)
            ),
            requirements.VersionRequirement(
                name="hivescan", component=hivescan.HiveScan, version=(2, 0, 0)
            ),
        ]

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _classify(vmmem_name: str) -> Tuple[str, str]:
        """Map a ``vmmem<VmName>`` image name to (vm_name, vm_type)."""
        low = vmmem_name.lower()
        vm_name = vmmem_name[len("vmmem"):] or "(default)"
        if low.startswith("vmmemwsl"):
            return vm_name, "WSL2"
        if "cmzygote" in low:
            return vm_name, "Container VM (HCS)"
        if "docker" in low:
            return vm_name, "Docker (WSL2/HCS)"
        return vm_name, "Hyper-V VM"

    @classmethod
    def _cmdline_of(cls, context, kernel_table_name: str, proc) -> str:
        try:
            return cmdline.CmdLine.get_cmdline(context, kernel_table_name, proc) or ""
        except exceptions.InvalidAddressException:
            return ""
        except Exception as excp:  # noqa: BLE001 - best-effort, never fatal
            vollog.debug(f"cmdline extraction failed: {excp}")
            return ""

    @staticmethod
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
            # Windows registry strings are UTF-16-LE, NUL-terminated.
            return data.decode("utf-16-le", errors="replace").rstrip("\x00").strip()
        return data

    @classmethod
    def list_distros(
        cls,
        context: interfaces.context.ContextInterface,
        config_path: str,
        kernel_module_name: str,
    ) -> Iterator[Dict]:
        """Yield a dict per registered WSL distro found in any user hive's Lxss key."""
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
                    continue  # non-distro entries (values live elsewhere)
                guid = m.group(1).lower()
                if guid in seen:
                    continue

                values: Dict[str, object] = {}
                try:
                    for v in sub.get_values():
                        try:
                            values[v.get_name()] = cls._decode_value(v)
                        except Exception:  # noqa: BLE001
                            continue
                except Exception as excp:  # noqa: BLE001
                    vollog.debug(f"Lxss subkey values failed: {excp}")

                if "DistributionName" not in values:
                    continue
                seen.add(guid)
                values["guid"] = guid
                yield values

    @staticmethod
    def _distro_detail(d: Dict) -> str:
        flavor = str(d.get("Flavor") or "").strip()
        osver = str(d.get("OsVersion") or "").strip()
        head = " ".join(x for x in (flavor, osver) if x) or "linux"
        parts = [head]
        if d.get("DefaultUid") is not None:
            parts.append(f"uid {d.get('DefaultUid')}")
        if d.get("BasePath"):
            parts.append(str(d.get("BasePath")))
        return ", ".join(parts)

    # --------------------------------------------------------------- generator

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        kernel = self.context.modules[self.config["kernel"]]
        ktable = kernel.symbol_table_name
        kname = self.config["kernel"]

        procs = list(pslist.PsList.list_processes(self.context, kname))
        by_pid: Dict[int, interfaces.objects.ObjectInterface] = {}
        for p in procs:
            try:
                by_pid[int(p.UniqueProcessId)] = p
            except exceptions.InvalidAddressException:
                continue

        # 1) Correlate distro-id -> vm-id from host plumbing command lines.
        distro_to_vm: Dict[str, str] = {}
        for p in procs:
            try:
                pname = utility.array_to_string(p.ImageFileName).lower()
            except exceptions.InvalidAddressException:
                continue
            if pname not in _PLUMBING:
                continue
            cl = self._cmdline_of(self.context, ktable, p)
            if not cl:
                continue
            dmatch = _DISTRO_ID_RE.search(cl)
            vmatch = _VM_ID_RE.search(cl)
            if dmatch and vmatch:
                distro_to_vm[dmatch.group(1).lower()] = vmatch.group(1).lower()

        # 2) Registered distros from the registry, indexed by GUID.
        try:
            distros = list(self.list_distros(self.context, self.config_path, kname))
        except Exception as excp:  # noqa: BLE001 - registry is best-effort
            vollog.debug(f"distro enumeration failed: {excp}")
            distros = []
        distro_by_guid = {d["guid"]: d for d in distros}
        attached: set = set()

        # 3) Utility VMs (vmmem*) as depth-0 rows, distros as depth-1 children.
        any_vm = False
        for proc in procs:
            try:
                pname = utility.array_to_string(proc.ImageFileName)
            except exceptions.InvalidAddressException:
                continue
            if not pname.lower().startswith("vmmem"):
                continue
            any_vm = True

            vm_name, vm_type = self._classify(pname)
            ppid = int(proc.InheritedFromUniqueProcessId)
            parent = by_pid.get(ppid)
            worker = "-"
            vm_id: Optional[str] = None
            if parent is not None:
                try:
                    worker = utility.array_to_string(parent.ImageFileName)
                except exceptions.InvalidAddressException:
                    worker = "-"
                # The vmwp.exe worker's command line carries the partition GUID.
                m = _GUID_RE.search(self._cmdline_of(self.context, ktable, parent))
                if m:
                    vm_id = m.group(1).lower()

            running = bool(proc.ExitTime.QuadPart == 0)
            yield (
                0,
                (
                    f"{vm_type}: {vm_name}",
                    "Utility VM",
                    vm_id or _NA(),
                    int(proc.UniqueProcessId),
                    format_hints.Hex(proc.vol.offset),
                    f"{worker} (ppid {ppid})",
                    running,
                ),
            )

            # children: distros mapped to this VM's partition id
            if vm_id:
                for dguid, mapped_vm in distro_to_vm.items():
                    if mapped_vm != vm_id:
                        continue
                    attached.add(dguid)
                    d = distro_by_guid.get(dguid, {"guid": dguid})
                    dname = d.get("DistributionName") or dguid
                    # Mapped to a running VM: WSL2, whatever the registry says.
                    kind = "WSL2 distro"
                    yield (
                        1,
                        (
                            str(dname),
                            kind,
                            dguid,
                            _NA(),
                            _NA(),
                            self._distro_detail(d),
                            True,
                        ),
                    )

        # 4) Registered distros not attached to a running VM (depth-0, standalone).
        for d in distros:
            if d["guid"] in attached:
                continue
            kind = f"WSL{wsl_generation(d)} distro"
            running = d["guid"] in distro_to_vm
            yield (
                0,
                (
                    str(d.get("DistributionName") or d["guid"]),
                    f"{kind} (registered)",
                    d["guid"],
                    _NA(),
                    _NA(),
                    self._distro_detail(d),
                    running,
                ),
            )

        if not any_vm and not distros:
            vollog.info(
                "No vmmem* process and no Lxss distro found — no WSL2/Hyper-V "
                "footprint in this image (or the process list is smeared)."
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("Object", str),
                ("Kind", str),
                ("Id", str),
                ("PID", int),
                ("EPROCESS", format_hints.Hex),
                ("Detail", str),
                ("Running", bool),
            ],
            self._generator(),
        )
