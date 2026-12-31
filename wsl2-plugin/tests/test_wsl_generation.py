# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Registered distros: WSL1/WSL2 discrimination and user hive discovery."""

from types import SimpleNamespace

import pytest

from volatility3.plugins.windows import wsl2


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({"Version": 2, "Flags": 0x7}, 1),  # WSL1 distro on a current build
        ({"Version": 2, "Flags": 0xF}, 2),
        ({"Version": 2}, 1),  # Flags absent: WSL defaults, no VM_MODE
        ({"Flags": None}, 1),  # undecodable value
    ],
)
def test_generation_comes_from_flags(values, expected):
    assert wsl2.wsl_generation(values) == expected


def cmhive(offset, name, valid=True):
    return SimpleNamespace(
        vol=SimpleNamespace(offset=offset),
        is_valid=lambda: valid,
        get_name=lambda: name,
    )


def test_user_hives_missed_by_the_list_walk_are_scanned(monkeypatch):
    def list_hives(filter_string=None, hive_offsets=None, **_kwargs):
        # The walk (no explicit offsets) stops before the second user's hive.
        offsets = [0x1000] if hive_offsets is None else hive_offsets
        return [SimpleNamespace(hive_offset=offset) for offset in offsets]

    scanned = [
        cmhive(0x1000, "\\??\\C:\\Users\\a\\ntuser.dat"),  # already listed
        cmhive(0x2000, "\\SystemRoot\\System32\\Config\\SOFTWARE"),
        cmhive(0x3000, None),
        cmhive(0x4000, "\\??\\C:\\Users\\b\\NTUSER.DAT", valid=False),
        cmhive(0x5000, "\\??\\C:\\Users\\b\\NTUSER.DAT"),
    ]
    monkeypatch.setattr(wsl2.hivelist.HiveList, "list_hives", list_hives)
    monkeypatch.setattr(wsl2.hivescan.HiveScan, "scan_hives", lambda *_a: scanned)
    hives = wsl2.user_hives(None, "", "kernel")
    assert [hive.hive_offset for hive in hives] == [0x1000, 0x5000]


def test_user_hives_survive_a_failing_scan(monkeypatch):
    def scan_hives(*_args):
        raise ValueError("no pool tables")

    listed = [SimpleNamespace(hive_offset=0x1000)]
    monkeypatch.setattr(wsl2.hivelist.HiveList, "list_hives", lambda **_k: listed)
    monkeypatch.setattr(wsl2.hivescan.HiveScan, "scan_hives", scan_hives)
    assert list(wsl2.user_hives(None, "", "kernel")) == listed
