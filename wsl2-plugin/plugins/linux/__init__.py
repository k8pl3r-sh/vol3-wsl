# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Custom out-of-tree Linux plugins (vol3-wsl project).

Same REQUIRED override snippet as the windows subpackage: extends this
subpackage's ``__path__`` across every plugins root so future ``linux.*``
plugins here load alongside the shipped ones instead of shadowing them.
"""

import os
import sys

parent_module, module_name = (
    ".".join(__name__.split(".")[:-1]),
    __name__.split(".")[-1],
)
__path__ = [os.path.join(x, module_name) for x in sys.modules[parent_module].__path__]
