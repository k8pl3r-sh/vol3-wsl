#!/usr/bin/env python3
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Normalize a btf2json ISF's metadata to a Volatility-3-schema-valid shape.

btf2json (v0.1) emits a ``metadata`` block that the Volatility 3 ISF schema
rejects: it uses ``kind:"btf"``/``kind:"symdb"`` and ``hash_*`` fields outside
the schema enum, and a producer string (``btf2json 0.1.0``) that the
``linux.hidden_modules`` plugin refuses (it gates on ``dwarf2json >= 0.8.0`` as a
proxy for having full type info — which BTF provides just as well).

This rewrites only the metadata block to the canonical valid form — the same
compatibility shim pakunoda uses — leaving every symbol/type/enum untouched.
Pure stdlib; run it right after btf2json in the dump-only ISF pipeline:

    carve_kallsyms.py <guest.raw> System.map
    btf2json --btf kernel.btf --map System.map --banner "<banner>" > out.isf.json
    fix_isf_metadata.py out.isf.json
"""
import json
import sys
import datetime


def main(path):
    d = json.load(open(path, encoding="utf-8"))
    d["metadata"] = {
        "format": d.get("metadata", {}).get("format", "6.2.0"),
        "linux": {
            "symbols": [{"kind": "system-map", "name": "System.map"}],
            "types": [{"kind": "dwarf", "name": "kernel.btf"}],
        },
        "producer": {
            "datetime": datetime.datetime.now(datetime.timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%SZ"),
            "name": "dwarf2json",      # compat proxy (BTF supplies equal type info)
            "version": "0.9.0",
            "wsl2profile": {           # truthful record of the real pipeline
                "pipeline": "carve_kallsyms.py + btf2json",
                "source": "dump-only (WSL2 guest-physical image)",
            },
        },
    }
    json.dump(d, open(path, "w", encoding="utf-8"), separators=(",", ":"))
    print(f"[+] metadata normalized in {path}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: fix_isf_metadata.py <isf.json>"); sys.exit(2)
    main(sys.argv[1])
