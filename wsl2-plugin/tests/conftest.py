# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Make the out-of-tree plugins importable, the same way ``vol -p`` does."""

import sys
from pathlib import Path

import volatility3.plugins

PLUGINS = Path(__file__).resolve().parents[1] / "plugins"

# kallsyms.py is Volatility-free: import it as a plain module.
sys.path.insert(0, str(PLUGINS / "windows"))
# wsl2_layer.py is imported as volatility3.plugins.windows.wsl2_layer.
volatility3.plugins.__path__.insert(0, str(PLUGINS))
