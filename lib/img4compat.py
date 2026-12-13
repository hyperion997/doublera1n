"""Pin pyimg4's LZFSE decoder before pyimg4 is imported - on macOS it picks the broken one.

pyimg4 chooses its decompressor at import time:

    if platform != 'darwin' or FORCE_LZFSE:  import lzfse
    else:                                    import apple_compress

`apple_compress.decompress()` needs the *decompressed* size, but pyimg4 passes the IM4P payload
size it read from the file (the compressed size). On Apple silicon / Python 3.15 that makes every
compressed payload come back as two bytes, so `im4p.payload.output()` raises
CompressionError: Failed to decompress data - and `chaincheck` calls the chain NOT SENDABLE on a
chain that is fine (the same files audit clean on Windows).

pyimg4 already honours PYIMG4_FORCE_LZFSE for exactly this: force the bundled `lzfse` decoder, the
one the Windows path uses, and the same bytes come out. Import this module *above* pyimg4, or the
choice is already made.
"""
import os
import sys

def force_lzfse_on_darwin():
    """Set PYIMG4_FORCE_LZFSE when the lzfse wheel is importable. No-op elsewhere: on Linux and
    Windows pyimg4 takes the lzfse path anyway, and an explicit value from the environment wins."""
    if sys.platform != 'darwin' or os.environ.get('PYIMG4_FORCE_LZFSE'):
        return False
    try:
        import lzfse  # noqa: F401  - the point is that it imports
    except ImportError:
        return False
    os.environ['PYIMG4_FORCE_LZFSE'] = '1'
    return True

force_lzfse_on_darwin()
