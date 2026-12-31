# vol3-wsl project — extract btf2json inputs from a WSL2 guest, in-process.
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""windows.wsl2profile — carve **all** ISF inputs from the WSL2 guest, in-process.

Reads through the ``WSL2Layer`` (guest GPA space) **in memory** — no 17 GB export,
no external library for the extraction. Writes the three files btf2json needs:

  * ``<vm>.vmlinux.btf``  — the kernel BTF blob (types); the *content* is validated
    so a stray header over paged-out .rodata isn't mistaken for the real BTF
  * ``<vm>.banner.txt``   — the exact kernel banner (ISF matching key)
  * ``<vm>.System.map``   — kallsyms symbols+addresses, carved by the shared,
    dependency-free core in ``kallsyms.py`` (canonical/link-time addresses by
    default; ``--shifted`` keeps runtime/KASLR addresses)

``tools/make-isf.sh <outdir>`` then runs ``btf2json`` + ``fix_isf_metadata.py`` to
assemble a schema-valid Volatility 3 ISF from those three files — a fully
dump-only profile, no access to the live guest.

Usage::

    vol -o <outdir> -p ./wsl2-plugin/plugins -f host.raw windows.wsl2profile.WSL2Profile
    bash ./wsl2-plugin/tools/make-isf.sh <outdir>          # -> <outdir>/wsl2.isf.json
"""

import logging
import struct

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers.scanners import BytesScanner
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import kallsyms, pslist, wsl2_layer

vollog = logging.getLogger(__name__)

# BTF header magic 0xeB9F (LE) + version 1 + flags 0.
_BTF_SIG = b"\x9f\xeb\x01\x00"
_MAX_BTF = 64 * 1024 * 1024


class WSL2Profile(interfaces.plugins.PluginInterface):
    """Carves the BTF + banner (btf2json inputs) from the WSL2 guest, in-process."""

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
            requirements.IntRequirement(
                name="pid", description="vmmem PID (default: auto vmmemWSL)",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="shifted",
                description="Write System.map with runtime (KASLR-shifted) addresses "
                            "instead of canonical link-time ones (default)",
                default=False, optional=True,
            ),
        ]

    @staticmethod
    def _btf_looks_real(layer, off, hdr_len, str_off, str_len):
        """True if a BTF blob's string section decodes as real type names.

        A real kernel BTF string section is a run of NUL-separated ASCII type and
        member names ("long unsigned int\\0char\\0…"), so it is letter-dense. A BTF
        header sitting over paged-out .rodata yields binary garbage instead, which
        this rejects — keeping the plugin honest about incomplete acquisitions.
        """
        try:
            s = layer.read(off + hdr_len + str_off, min(16384, str_len), pad=True)
        except exceptions.InvalidAddressException:
            return False
        if not s or s[0] != 0:  # the section starts with the empty string (\0)
            return False
        letters = sum(1 for c in s if 65 <= c <= 90 or 97 <= c <= 122)
        return letters >= len(s) * 0.30  # real names ~0.7; garbage ~0.02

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

        # --- 1) banner (stop at the first full match) ---
        banner_off = None
        for off in layer.scan(context=self.context, scanner=BytesScanner(b"Linux version ")):
            try:
                data = layer.read(off, 256, pad=True)
            except exceptions.InvalidAddressException:
                continue
            line = data.split(b"\x00")[0].split(b"\n")[0]
            if b"-WSL2" in line and len(line) > 40:
                banner_off = off
                fh = self.open(f"{tag}.banner.txt")
                fh.write(line + b"\n")
                fh.close()
                yield (0, ("banner", format_hints.Hex(off), len(line) + 1,
                           fh.preferred_filename))
                break

        # --- 2) kernel BTF = the largest BTF blob whose *content* is real ---
        # Guest RAM holds several BTF headers; some sit over paged-out .rodata, so
        # the header is valid but the body is garbage. Prefer a blob whose string
        # section decodes as real type names (see _btf_looks_real).
        best_off = best_size = 0
        best_real = False
        for off in layer.scan(context=self.context, scanner=BytesScanner(_BTF_SIG)):
            try:
                hdr = layer.read(off, 24, pad=True)
            except exceptions.InvalidAddressException:
                continue
            magic, ver, _flags, hdr_len, _t_off, _t_len, str_off, str_len = struct.unpack(
                "<HBBIIIII", hdr
            )
            if magic != 0xEB9F or ver != 1 or hdr_len != 24 or str_len == 0:
                continue
            total = hdr_len + str_off + str_len   # str section is last
            if not (1024 < total < _MAX_BTF):
                continue
            real = self._btf_looks_real(layer, off, hdr_len, str_off, str_len)
            # Prefer real content; among equal validity, prefer the larger blob.
            if (real, total) > (best_real, best_size):
                best_off, best_size, best_real = off, total, real

        if best_size:
            fh = self.open(f"{tag}.vmlinux.btf")
            cur, remaining = best_off, best_size
            while remaining > 0:
                n = min(1 << 20, remaining)
                fh.write(layer.read(cur, n, pad=True))
                cur += n
                remaining -= n
            fh.close()
            note = fh.preferred_filename if best_real else (
                fh.preferred_filename + " - INVALID CONTENT (kernel .rodata "
                "not resident: incomplete acquisition)")
            yield (0, ("kernel BTF", format_hints.Hex(best_off), best_size, note))
        else:
            yield (0, ("kernel BTF", renderers.NotApplicableValue(), 0,
                       "not found (page not resident?)"))

        # --- 3) kallsyms -> System.map (in-process carve, shared core) ---
        # The kallsyms tables live in the kernel .rodata, next to the real kernel
        # BTF and init_task.comm ("swapper/0"). A ±11 MB window spans the whole
        # contiguous kernel image; pad=True zero-fills non-resident pages, exactly
        # like the sparse .raw the CLI carves. Try the *validated* BTF first (best
        # anchor — proven to be in the kernel image), then swapper/0 copies, then
        # the banner: the banner found in step 1 and low-GPA "swapper/0" copies can
        # be decoys (log buffers) far from the tables.
        MB = 1 << 20
        deshift = not bool(self.config.get("shifted"))

        def carve_around(anchor):
            lo = max(layer.minimum_address, anchor - 11 * MB)
            hi = min(layer.maximum_address, anchor + 11 * MB)
            try:
                buf = layer.read(lo, hi - lo, pad=True)
            except exceptions.InvalidAddressException:
                return None
            res = kallsyms.carve_image(buf, deshift=deshift)
            return (lo, res[0], res[1]) if res else None

        hit = None
        if best_size and best_real:
            hit = carve_around(best_off)               # validated kernel BTF
        if hit is None:                                # fall back to swapper/0
            n = 0
            for a in layer.scan(context=self.context,
                                scanner=BytesScanner(b"swapper/0\x00")):
                hit = carve_around(a)
                n += 1
                if hit is not None or n >= 6:
                    break
        if hit is None and banner_off is not None:
            hit = carve_around(banner_off)
        if hit is None and best_size and not best_real:
            hit = carve_around(best_off)               # last resort

        if hit is not None:
            lo, records, kinfo = hit
            fh = self.open(f"{tag}.System.map")
            for line in kallsyms.format_system_map(records):
                fh.write(line.encode("ascii", "replace"))
            fh.close()
            yield (0, ("System.map (kallsyms)",
                       format_hints.Hex(lo + kinfo["ti_off"]),
                       kinfo["n_records"], fh.preferred_filename))
        else:
            yield (0, ("System.map (kallsyms)", renderers.NotApplicableValue(), 0,
                       "kallsyms not decoded - provide the guest /proc/kallsyms"))

    def run(self):
        return renderers.TreeGrid(
            [("Artefact", str), ("GPA", format_hints.Hex), ("Size (bytes)", int),
             ("File / note", str)],
            self._generator(),
        )
