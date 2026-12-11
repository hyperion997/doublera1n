"""APFS extended fields (`apfs_xf_blob`): a compact table of typed, variable-length fields appended to
inodes and directory records.

Layout: `u16 num_exts`, `u16 used_size`, then `num_exts` entries of `(u8 type, u8 flags, u16 size)`,
then the values packed in the same order. `used_size` counts the values only; the entry table sits
between the blob header and the values. Trailing zero padding is normal (structures are 8-byte aligned).
"""
import struct

XF_HEADER = 4
XF_ENTRY = 4

# Inode extended-field types.
INO_SNAP_XID = 1
INO_DELTA_TREE_OID = 2
INO_DOCUMENT_ID = 3
INO_NAME = 4
INO_PREV_FSIZE = 5
INO_RESERVED_6 = 6
INO_FINDER_INFO = 7
INO_DSTREAM = 8
INO_RESERVED_9 = 9
INO_DIR_STATS_KEY = 10
INO_FS_UUID = 11
INO_RESERVED_12 = 12
INO_SPARSE_BYTES = 13
INO_RDEV = 14
INO_PURGEABLE_FLAGS = 15
INO_ORIG_SYNC_ROOT_ID = 16

# Directory-entry extended-field types.
DREC_SIBLING_ID = 1

XF_DATA_DEPENDENT = 0x01
XF_DO_NOT_COPY = 0x02
XF_CHILDREN_INHERIT = 0x08
XF_USER_FIELD = 0x10
XF_SYSTEM_FIELD = 0x20

DSTREAM_SIZE = 40            # sizeof(apfs_dstream): five little-endian u64 fields


class XFieldError(ValueError):
    pass


def parse(blob):
    """Parse an xfield blob into {type: bytes}. Repeated types keep the first occurrence."""
    if not blob:
        return {}
    if len(blob) < XF_HEADER:
        raise XFieldError("xfield blob is shorter than its header")
    count, used = struct.unpack_from('<HH', blob, 0)
    if count == 0:
        return {}
    table_end = XF_HEADER + XF_ENTRY * count
    if table_end > len(blob):
        raise XFieldError("xfield entry table runs past the blob")
    if table_end + used > len(blob):
        raise XFieldError("xfield values run past the blob")
    fields = {}
    offset = table_end
    for i in range(count):
        ftype, _flags, size = struct.unpack_from('<BBH', blob, XF_HEADER + XF_ENTRY * i)
        if offset + size > table_end + used:
            raise XFieldError("xfield %d overruns the used-data region" % ftype)
        if ftype not in fields:
            fields[ftype] = bytes(blob[offset:offset + size])
        # Every xfield value is padded to an 8-byte boundary; xf_used_data
        # counts the padded area, not the sum of the declared sizes.
        offset += (size + 7) & ~7
    if offset > table_end + used:
        raise XFieldError("xfield sizes overrun the used-data length")
    # `used` covers the 8-byte-aligned value area; the final field may leave
    # zero padding before the blob ends.
    return fields


def dstream(value):
    """Parse the 40-byte `apfs_dstream` xfield value."""
    if len(value) < DSTREAM_SIZE:
        raise XFieldError("dstream xfield is %d bytes, expected %d" % (len(value), DSTREAM_SIZE))
    size, alloced, crypto_id, written, read = struct.unpack_from('<QQQQQ', value, 0)
    return {
        'size': size, 'alloced_size': alloced, 'crypto_id': crypto_id,
        'bytes_written': written, 'bytes_read': read,
    }


def name(value):
    """The name xfield of an inode is not NUL-terminated."""
    return bytes(value)
