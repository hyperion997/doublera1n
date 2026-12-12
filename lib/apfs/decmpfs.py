"""Transparent file compression (decmpfs) as used by APFS: decode the `com.apple.decmpfs` attribute and,
for the resource-fork types, the `com.apple.ResourceFork` attribute back into the file's data.

The attribute header is 16 bytes little-endian: magic `cmpf`, compression type, uncompressed size.
Compression types (AppleFSCompression, reverse-engineered by apfs-fuse and libarchive):

    1  stored in the attribute               9  stored in the attribute (0xCC marker)
    3  zlib in the attribute                10  stored in the resource fork
    4  zlib in the resource fork            11  LZFSE in the attribute
    7  LZVN in the attribute                12  LZFSE in the resource fork
    8  LZVN in the resource fork            13/14  LZBITMAP (attribute / resource fork)

Resource-fork types store 64 KiB chunks. Type 4 keeps a fixed table at 0x104 (count, then offset/length pairs
relative to 0x104); types 8/10/12/14 keep a table of little-endian offsets at the start of the fork, each
chunk running to the next offset. A chunk that did not compress is stored behind a one-byte marker: 0xFF
(zlib/LZFSE), 0x06 (LZVN) or 0xCC (type 9/10). LZBITMAP chunks are either a complete ``ZBM\\x09`` stream or
a raw block behind a marker whose low nibble is 0xF.
"""
import struct
import zlib

from . import lzfse, lzvn, lzbitmap
from .errors import APFSError

MAGIC = 0x636d7066             # 'cmpf'
XATTR_NAME = 'com.apple.decmpfs'
RSRC_NAME = 'com.apple.ResourceFork'
CHUNK = 0x10000                # 64 KiB per resource-fork chunk
MAX_CHUNK = CHUNK + 1          # one marker byte plus a full stored chunk
HEADER = 16

TYPE_RAW_ATTR = 1
TYPE_ZLIB_ATTR = 3
TYPE_ZLIB_RSRC = 4
TYPE_LZVN_ATTR = 7
TYPE_LZVN_RSRC = 8
TYPE_RAW_ATTR_CC = 9
TYPE_RAW_RSRC = 10
TYPE_LZFSE_ATTR = 11
TYPE_LZFSE_RSRC = 12
TYPE_LZBITMAP_ATTR = 13
TYPE_LZBITMAP_RSRC = 14
TYPE_DATALESS_PKG = 0x80000001
TYPE_DATALESS_DIR = 0x80000002

RSRC_TYPES = frozenset((TYPE_ZLIB_RSRC, TYPE_LZVN_RSRC, TYPE_RAW_RSRC, TYPE_LZFSE_RSRC, TYPE_LZBITMAP_RSRC))


class DecmpfsError(APFSError):
    pass


class UnsupportedCompression(DecmpfsError):
    pass


def parse_header(xattr):
    """Return (compression_type, uncompressed_size) from a `com.apple.decmpfs` value, or None if it is not cmpf."""
    if len(xattr) < HEADER:
        return None
    magic, ctype, size = struct.unpack_from('<IIQ', xattr, 0)
    if magic != MAGIC:
        return None
    return ctype, size


def _zlib(data):
    try:
        return zlib.decompress(data)
    except zlib.error as exc:
        raise DecmpfsError("zlib chunk does not decode: %s" % exc)


def _chunk(payload, expected, kind):
    """Decode one 64 KiB chunk for the given compression type; `payload` excludes the fork's offset table."""
    if not payload:
        raise DecmpfsError("%s chunk is empty" % kind)
    first = payload[0]
    if kind == 'zlib':
        if first == 0x78:
            out = _zlib(payload)
        elif (first & 0x0F) == 0x0F:
            out = payload[1:]
        else:
            raise DecmpfsError("zlib chunk starts with 0x%02x, neither zlib nor a stored marker" % first)
    elif kind == 'lzvn':
        if first == 0x06:
            out = payload[1:]
        else:
            out = lzvn.decompress(payload, expected)
    elif kind == 'lzfse':
        out = lzfse.decompress(payload, expected)
    elif kind == 'raw':
        out = payload[1:]           # one marker byte; apfs-fuse treats it as 0xCC/0xFF
    elif kind == 'lzbitmap':
        if first == 0x5A:
            out = lzbitmap.decompress(payload, expected)
        elif (first & 0x0F) == 0x0F:
            out = payload[1:]
        else:
            raise DecmpfsError("LZBITMAP chunk starts with 0x%02x, neither ZBM nor a stored marker" % first)
    else:
        raise UnsupportedCompression("no decoder for %s chunks" % kind)
    if len(out) != expected:
        raise DecmpfsError("%s chunk decoded to %d bytes, expected %d" % (kind, len(out), expected))
    return out


def _decompress_attr(ctype, size, payload):
    if ctype == TYPE_RAW_ATTR:
        out = payload
    elif ctype == TYPE_RAW_ATTR_CC:
        if not payload or payload[0] != 0xCC:
            raise DecmpfsError("type 9 attribute does not start with the 0xCC marker")
        out = payload[1:]
    elif ctype == TYPE_ZLIB_ATTR:
        out = _chunk(payload, size, 'zlib') if size else b''
    elif ctype == TYPE_LZVN_ATTR:
        out = _chunk(payload, size, 'lzvn') if size else b''
    elif ctype == TYPE_LZFSE_ATTR:
        out = lzfse.decompress(payload, size) if size else b''
    elif ctype == TYPE_LZBITMAP_ATTR:
        out = _chunk(payload, size, 'lzbitmap') if size else b''
    else:
        raise UnsupportedCompression("unknown decmpfs compression type %d" % ctype)
    if len(out) != size:
        raise DecmpfsError("attribute decoded to %d bytes, expected %d" % (len(out), size))
    return out


def _chunk_table_offsets(fork, count):
    """Types 8/10/12: a little-endian offset for every chunk plus one for the end of the last chunk."""
    if len(fork) < 4 * (count + 1):
        raise DecmpfsError("resource fork table is truncated")
    offsets = struct.unpack_from('<%dI' % (count + 1), fork, 0)
    if offsets[0] < 4 * (count + 1):
        raise DecmpfsError("resource fork table overlaps the first chunk")
    for i in range(count):
        if offsets[i + 1] < offsets[i]:
            raise DecmpfsError("resource fork chunk offsets go backwards at %d" % i)
    if offsets[-1] > len(fork):
        raise DecmpfsError("resource fork chunk offsets run past the fork")
    return offsets


def _decompress_rsrc(ctype, size, fork):
    if not fork:
        raise DecmpfsError("compressed file has no resource fork")
    count = (size + CHUNK - 1) // CHUNK

    if ctype == TYPE_ZLIB_RSRC:
        data_offset = struct.unpack_from('>I', fork, 0)[0]
        base = data_offset + 4          # table base: the count field follows the big-endian data length
        if base + 4 > len(fork):
            raise DecmpfsError("resource fork data offset 0x%x is outside the fork" % data_offset)
        entries = struct.unpack_from('<I', fork, base)[0]
        if entries < count:
            raise DecmpfsError("resource fork has %d zlib chunks, the file needs %d" % (entries, count))
        if base + 4 + 8 * count > len(fork):
            raise DecmpfsError("resource fork table is truncated")
        out = bytearray(size)
        for k in range(count):
            off, length = struct.unpack_from('<II', fork, base + 4 + 8 * k)
            if length > MAX_CHUNK:
                raise DecmpfsError("zlib chunk %d is %d bytes, larger than one chunk" % (k, length))
            start = base + off
            if start + length > len(fork):
                raise DecmpfsError("zlib chunk %d runs past the fork" % k)
            expected = min(CHUNK, size - CHUNK * k)
            out[CHUNK * k:CHUNK * k + expected] = _chunk(fork[start:start + length], expected, 'zlib')
        return bytes(out)

    offsets = _chunk_table_offsets(fork, count)
    out = bytearray(size)
    if ctype == TYPE_LZVN_RSRC:
        kind = 'lzvn'
    elif ctype == TYPE_LZFSE_RSRC:
        kind = 'lzfse'
    elif ctype == TYPE_RAW_RSRC:
        kind = 'raw'
    else:
        kind = 'lzbitmap'

    for k in range(count):
        start, end = offsets[k], offsets[k + 1]
        if end - start > MAX_CHUNK:
            raise DecmpfsError("%s chunk %d is %d bytes, larger than one chunk" % (kind, k, end - start))
        expected = min(CHUNK, size - CHUNK * k)
        out[CHUNK * k:CHUNK * k + expected] = _chunk(fork[start:end], expected, kind)
    return bytes(out)


def decompress(xattr, resource_fork=None):
    """Return the file's uncompressed data from its `com.apple.decmpfs` value and, if needed, its resource fork.

    Returns b'' for the dataless placeholder types, whose header carries an entry count instead of a size.
    """
    header = parse_header(xattr)
    if header is None:
        raise DecmpfsError("not a decmpfs attribute")
    ctype, size = header
    if ctype in (TYPE_DATALESS_PKG, TYPE_DATALESS_DIR):
        return b''
    if ctype in RSRC_TYPES:
        return _decompress_rsrc(ctype, size, resource_fork)
    return _decompress_attr(ctype, size, xattr[HEADER:])
