"""Shared APFS exception base.

Kept in its own module so the reader, the DMG layer and the decompressors can share one
exception hierarchy without importing each other (which would be circular).
"""


class APFSError(ValueError):
    """A malformed, unsupported or unreadable APFS image."""
