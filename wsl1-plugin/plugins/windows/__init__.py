# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Custom out-of-tree Windows plugins (vol3-wsl / wsl1-plugin).

REQUIRED override snippet (see Volatility3 docs, shipped plugins/windows/__init__.py):
it extends THIS subpackage's ``__path__`` across every plugins root — our
``--plugin-dirs`` entry *and* the built-in plugins directory — so that our
``windows.wsl1`` is importable *alongside* the shipped ``windows.*`` plugins
instead of shadowing them. Without it, an empty __init__ here would make
``volatility3.plugins.windows`` resolve to our directory only, hiding
``windows.pslist`` & friends and breaking the framework.
"""

import os
import sys

parent_module, module_name = (
    ".".join(__name__.split(".")[:-1]),
    __name__.split(".")[-1],
)
__path__ = [os.path.join(x, module_name) for x in sys.modules[parent_module].__path__]
