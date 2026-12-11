"""Native APFS support for the dualboot tool: container/volume reader, container creator, UDIF (DMG) reader,
decmpfs decompression and the ramdisk helpers built on top.

Pure Python (3.9+) with no macOS dependency, so the host-side APFS steps of dualboot.py run on Windows too.
The macOS code paths keep using hdiutil; these modules are used when it is absent."""
from . import util, lzvn, lzfse, decmpfs, dmg, reader, writer  # noqa: F401

__all__ = ['util', 'lzvn', 'lzfse', 'decmpfs', 'dmg', 'reader', 'writer']
