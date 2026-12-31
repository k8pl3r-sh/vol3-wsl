# SPDX-License-Identifier: MIT
"""WSL1/WSL2 discrimination from the Lxss registry values."""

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
