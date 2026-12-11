"""APFS on-disk structures: the packed layout of the container, volume, object map and B-tree objects.

Offsets come from Apple's `apfs.h` as mirrored by linux-apfs-rw's `apfs_raw.h`; cross-checked against
sgan81/apfs-fuse's `DiskStruct.h`. Everything is little-endian and non-aligned except where noted.

Objects start with `apfs_obj_phys` (32 bytes): Fletcher checksum, object id, transaction id, type and
subtype. Physical objects live at block addresses; virtual objects are resolved through an object map
B-tree. The low 16 bits of `o_type` are the kind:

    0x01 superblock   0x02 btree   0x03 btree node   0x04 spaceman   0x05 omap
    0x08 checkpoint map   0x09 fs (volume superblock)   0x0b fext tree   0x0c snap meta tree

The high bits are flags: 0x40000000 physical, 0x80000000 ephemeral, 0x20000000 no header.
"""
import struct
from collections import namedtuple

BLOCK_SIZE = 4096
NX_MAGIC = 0x4253584E              # 'NXSB'
APFS_MAGIC = 0x42535041            # 'APSB'
OBJ_SIZE = 0x20
OBJ_TYPE_MASK = 0x0000FFFF

OBJ_SUPERBLOCK = 0x01
OBJ_BTREE = 0x02
OBJ_BTREE_NODE = 0x03
OBJ_SPACEMAN = 0x04
OBJ_OMAP = 0x05
OBJ_CHECKPOINT_MAP = 0x08
OBJ_FS = 0x09
OBJ_FEXT_TREE = 0x0B
OBJ_SNAP_META_TREE = 0x0C

OBJ_PHYSICAL = 0x40000000
OBJ_EPHEMERAL = 0x80000000
OBJ_NOHEADER = 0x20000000

# Catalog record types: the upper four bits of the key's `obj_id_and_type`.
TYPE_ANY = 0
TYPE_SNAP_METADATA = 1
TYPE_EXTENT = 2
TYPE_INODE = 3
TYPE_XATTR = 4
TYPE_SIBLING_LINK = 5
TYPE_DSTREAM_ID = 6
TYPE_CRYPTO_STATE = 7
TYPE_FILE_EXTENT = 8
TYPE_DIR_REC = 9
TYPE_DIR_STATS = 10
TYPE_SNAP_NAME = 11
TYPE_SIBLING_MAP = 12

OBJ_ID_MASK = 0x0FFFFFFFFFFFFFFF
OBJ_TYPE_SHIFT = 60

# Inode numbers with fixed meaning.
ROOT_DIR_PARENT = 1
ROOT_DIR_INO = 2
PRIV_DIR_INO = 3
SNAP_DIR_INO = 6

# B-tree node flags and locations.
BTNODE_ROOT = 0x0001
BTNODE_LEAF = 0x0002
BTNODE_FIXED_KV_SIZE = 0x0004
BTNODE_HASHED = 0x0008
BTNODE_NOHEADER = 0x0010
BTNODE_MASK = 0x001F
BTOFF_INVALID = 0xFFFF
BTREE_UINT64_KEYS = 0x0001
BTREE_KV_NONALIGNED = 0x0040

BTNODE_HEADER_SIZE = 0x38
BTREE_INFO_SIZE = 40

# File extent: 56-bit length plus flags in the top byte.
FILE_EXTENT_LEN_MASK = 0x00FFFFFFFFFFFFFF
FILE_EXTENT_FLAG_SHIFT = 56
FILE_EXTENT_PREALLOCATED = 0x02
FILE_EXTENT_CRYPTO = 0x01

XATTR_DATA_STREAM = 0x01
XATTR_DATA_EMBEDDED = 0x02
XATTR_FILE_SYSTEM_OWNED = 0x04

# Inode internal_flags bit: the uncompressed_size field is valid (compressed file).
INODE_HAS_UNCOMPRESSED_SIZE = 0x00040000

SNAP_NAME_OBJ_ID = OBJ_ID_MASK

ObjHeader = namedtuple('ObjHeader', 'cksum oid xid type subtype')


def read_obj(data, offset=0):
    """Parse the 32-byte object header at `offset`."""
    cksum, oid, xid, otype, subtype = struct.unpack_from('<QQQII', data, offset)
    return ObjHeader(cksum, oid, xid, otype, subtype)


def obj_kind(header):
    """The object kind, with the physical/ephemeral flags stripped."""
    return header.type & OBJ_TYPE_MASK


def catalog_key(key):
    """Split a catalog key's header into (record_type, object_id)."""
    raw = struct.unpack_from('<Q', key, 0)[0]
    return raw >> OBJ_TYPE_SHIFT, raw & OBJ_ID_MASK


class NXSuper:
    """Container superblock (NXSB)."""

    def __init__(self, data, offset=0):
        (self.obj,) = (read_obj(data, offset),)
        (self.magic, self.block_size, self.block_count) = struct.unpack_from('<IIQ', data, offset + 0x20)
        (self.features, self.readonly_compatible_features, self.incompatible_features) = \
            struct.unpack_from('<QQQ', data, offset + 0x30)
        self.uuid = bytes(data[offset + 0x48:offset + 0x58])
        self.next_oid, self.next_xid = struct.unpack_from('<QQ', data, offset + 0x58)
        (self.xp_desc_blocks, self.xp_data_blocks) = struct.unpack_from('<II', data, offset + 0x68)
        self.xp_desc_base, self.xp_data_base = struct.unpack_from('<QQ', data, offset + 0x70)
        (self.xp_desc_next, self.xp_data_next) = struct.unpack_from('<II', data, offset + 0x80)
        (self.xp_desc_index, self.xp_desc_len, self.xp_data_index, self.xp_data_len) = \
            struct.unpack_from('<IIII', data, offset + 0x88)
        self.spaceman_oid, self.omap_oid, self.reaper_oid = struct.unpack_from('<QQQ', data, offset + 0x98)
        self.max_file_systems = struct.unpack_from('<I', data, offset + 0xB4)[0]
        self.fs_oids = list(struct.unpack_from('<100Q', data, offset + 0xB8))

    def is_valid(self):
        return self.magic == NX_MAGIC and self.block_size >= 512 and self.block_size % 512 == 0


class CheckpointMap:
    """Checkpoint map (an ephemeral object mapping object ids to physical addresses)."""

    def __init__(self, data, offset=0):
        self.obj = read_obj(data, offset)
        self.flags, self.count = struct.unpack_from('<II', data, offset + 0x20)
        self.mappings = []
        for i in range(self.count):
            base = offset + 0x28 + 40 * i
            if base + 40 > len(data):
                break
            mtype, subtype, size, pad, fs_oid, oid, paddr = struct.unpack_from('<IIIIQQQ', data, base)
            self.mappings.append({
                'type': mtype, 'subtype': subtype, 'size': size, 'fs_oid': fs_oid,
                'oid': oid, 'paddr': paddr,
            })

    @property
    def last(self):
        return bool(self.flags & 1)


class Omap:
    """Object map physical object (`apfs_omap_phys`)."""

    def __init__(self, data, offset=0):
        self.obj = read_obj(data, offset)
        (self.flags, self.snap_count, self.tree_type, self.snapshot_tree_type) = \
            struct.unpack_from('<IIII', data, offset + 0x20)
        (self.tree_oid, self.snapshot_tree_oid) = struct.unpack_from('<QQ', data, offset + 0x30)
        (self.most_recent_snap, self.pending_revert_min, self.pending_revert_max) = \
            struct.unpack_from('<QQQ', data, offset + 0x40)


def omap_key(key):
    """(oid, xid) from a 16-byte object map key."""
    return struct.unpack_from('<QQ', key, 0)


def omap_val(val):
    """(flags, size, paddr) from a 16-byte object map value."""
    return struct.unpack_from('<IIQ', val, 0)


class VolumeSuper:
    """Volume superblock (APSB)."""

    def __init__(self, data, offset=0):
        self.obj = read_obj(data, offset)
        self.magic, self.fs_index = struct.unpack_from('<II', data, offset + 0x20)
        (self.features, self.readonly_compatible_features, self.incompatible_features) = \
            struct.unpack_from('<QQQ', data, offset + 0x28)
        self.unmount_time = struct.unpack_from('<Q', data, offset + 0x40)[0]
        (self.reserve_block_count, self.quota_block_count, self.alloc_count) = \
            struct.unpack_from('<QQQ', data, offset + 0x48)
        (self.root_tree_type, self.extentref_tree_type, self.snap_meta_tree_type) = \
            struct.unpack_from('<III', data, offset + 0x74)
        (self.omap_oid, self.root_tree_oid, self.extentref_tree_oid, self.snap_meta_tree_oid) = \
            struct.unpack_from('<QQQQ', data, offset + 0x80)
        self.revert_to_xid, self.revert_to_sblock_oid = struct.unpack_from('<QQ', data, offset + 0xA0)
        self.next_obj_id = struct.unpack_from('<Q', data, offset + 0xB0)[0]
        (self.num_files, self.num_directories, self.num_symlinks,
         self.num_other_fsobjects, self.num_snapshots) = struct.unpack_from('<QQQQQ', data, offset + 0xB8)
        self.total_blocks_alloced, self.total_blocks_freed = struct.unpack_from('<QQ', data, offset + 0xE0)
        self.uuid = bytes(data[offset + 0xF0:offset + 0x100])
        self.last_mod_time = struct.unpack_from('<Q', data, offset + 0x100)[0]
        self.fs_flags = struct.unpack_from('<Q', data, offset + 0x108)[0]
        self.volname = bytes(data[offset + 0x2C0:offset + 0x3C0]).split(b'\0', 1)[0]
        self.next_doc_id = struct.unpack_from('<I', data, offset + 0x3C0)[0]
        self.role = struct.unpack_from('<H', data, offset + 0x3C4)[0]
        self.snap_meta_ext_oid = struct.unpack_from('<Q', data, offset + 0x3E8)[0]
        self.integrity_meta_oid = struct.unpack_from('<Q', data, offset + 0x400)[0]
        self.fext_tree_oid = struct.unpack_from('<Q', data, offset + 0x408)[0]
        self.fext_tree_type = struct.unpack_from('<I', data, offset + 0x410)[0]

    @property
    def name(self):
        return self.volname.decode('utf-8', 'surrogateescape')

    def is_valid(self):
        return self.magic == APFS_MAGIC


class BTreeNode:
    """A B-tree node: header fields plus the table of contents, resolved to key/value spans.

    `keys` and `values` are memoryview slices of the node block. Offsets in the TOC are relative to
    `btn_data`, which is where the header ends (0x38).
    """

    def __init__(self, data, offset=0, block_size=BLOCK_SIZE):
        self.data = data
        self.offset = offset
        self.block_size = block_size
        self.obj = read_obj(data, offset)
        (self.flags, self.level, self.nkeys) = struct.unpack_from('<HHI', data, offset + 0x20)
        (self.table_off, self.table_len) = struct.unpack_from('<HH', data, offset + 0x28)
        (self.free_off, self.free_len) = struct.unpack_from('<HH', data, offset + 0x2C)
        (self.key_free_off, self.key_free_len) = struct.unpack_from('<HH', data, offset + 0x30)
        (self.val_free_off, self.val_free_len) = struct.unpack_from('<HH', data, offset + 0x34)
        self.data_off = offset + BTNODE_HEADER_SIZE
        self.toc_off = self.data_off + self.table_off
        # Keys live after the table-of-contents extent; TOC offsets are relative
        # to the end of that extent, not to the node header.
        self.key_base = self.data_off + self.table_off + self.table_len
        self._entry_spans = None

    @property
    def is_leaf(self):
        return bool(self.flags & BTNODE_LEAF)

    @property
    def is_root(self):
        return bool(self.flags & BTNODE_ROOT)

    @property
    def fixed_kv(self):
        return bool(self.flags & BTNODE_FIXED_KV_SIZE)

    @property
    def hashed(self):
        return bool(self.flags & BTNODE_HASHED)

    @property
    def no_header(self):
        return bool(self.flags & BTNODE_NOHEADER)

    def resolve_entries(self, key_size=None, val_size=None):
        """Return [(key span, value span)] for every record in the node.

        Key offsets are relative to the end of `btn_table_space`. Value offsets
        count backwards from the block end, or from the start of the 40-byte
        `apfs_btree_info` trailer when the node is a root. Fixed-key nodes take
        their key/value sizes from the tree info; an interior node's value is
        always an 8-byte child pointer.
        """
        end = self.offset + self.block_size
        if self.is_root:
            end -= BTREE_INFO_SIZE
        if self.nkeys > 0xFFFF:
            raise ValueError("B-tree node claims %d keys" % self.nkeys)
        spans = []
        if self.fixed_kv:
            if key_size is None or val_size is None:
                raise ValueError("fixed-key B-tree node needs key and value sizes")
            if self.toc_off + 4 * self.nkeys > self.offset + self.block_size:
                raise ValueError("B-tree table of contents runs past the node")
            for i in range(self.nkeys):
                koff, voff = struct.unpack_from('<HH', self.data, self.toc_off + 4 * i)
                kspan = None if koff == BTOFF_INVALID else (self.key_base + koff, key_size)
                vspan = None if voff == BTOFF_INVALID else (end - voff, val_size)
                spans.append((kspan, vspan))
        else:
            if self.toc_off + 8 * self.nkeys > self.offset + self.block_size:
                raise ValueError("B-tree table of contents runs past the node")
            for i in range(self.nkeys):
                koff, klen, voff, vlen = struct.unpack_from('<HHHH', self.data, self.toc_off + 8 * i)
                kspan = None if koff == BTOFF_INVALID else (self.key_base + koff, klen)
                vspan = None if voff == BTOFF_INVALID else (end - voff, vlen)
                spans.append((kspan, vspan))
        return spans

    def span_bytes(self, span):
        if span is None:
            return b''
        return self.data[span[0]:span[0] + span[1]]


def parse_btree_info(data, block_size):
    """The `apfs_btree_info` trailer at the end of a root node."""
    base = len(data) - 40 if len(data) >= block_size else block_size - 40
    flags, node_size, key_size, val_size = struct.unpack_from('<IIII', data, base)
    longest_key, longest_val, key_count, node_count = struct.unpack_from('<IIQQ', data, base + 16)
    return {
        'flags': flags, 'node_size': node_size, 'key_size': key_size, 'val_size': val_size,
        'longest_key': longest_key, 'longest_val': longest_val,
        'key_count': key_count, 'node_count': node_count,
    }


def parse_drec_val(val):
    """Directory entry value: file id, date added, flags, optional xfields."""
    file_id, date_added, flags = struct.unpack_from('<QQH', val, 0)
    return {'file_id': file_id, 'date_added': date_added, 'flags': flags, 'xfields': val[18:]}


def parse_inode_val(val):
    """The fixed part of an inode value (0x5C bytes) plus the xfield blob."""
    (parent_id, private_id, create_time, mod_time, change_time, access_time,
     internal_flags, nlink, protection, write_gen, bsd_flags, owner, group,
     mode, pad1, uncompressed_size) = struct.unpack_from('<QQQQQQQIIIIIIHHQ', val, 0)
    return {
        'parent_id': parent_id, 'private_id': private_id,
        'create_time': create_time, 'mod_time': mod_time, 'change_time': change_time,
        'access_time': access_time, 'internal_flags': internal_flags,
        'nlink': nlink, 'protection': protection, 'write_gen': write_gen,
        'bsd_flags': bsd_flags, 'owner': owner, 'group': group, 'mode': mode,
        'uncompressed_size': uncompressed_size, 'xfields': val[0x5C:],
    }


def parse_xattr_val(val):
    """Xattr value: flags, data length, then either embedded bytes or a data-stream descriptor."""
    flags, length = struct.unpack_from('<HH', val, 0)
    return {'flags': flags, 'length': length, 'data': val[4:4 + length]}


def parse_file_extent_val(val):
    """File extent value: 56-bit length plus flags, physical block number, optional crypto id.

    Unencrypted volumes store only the first two fields (16 bytes); encrypted ones append the
    crypto id (24 bytes).
    """
    if len(val) >= 24:
        len_and_flags, phys_block, crypto_id = struct.unpack_from('<QQQ', val, 0)
    elif len(val) >= 16:
        len_and_flags, phys_block = struct.unpack_from('<QQ', val, 0)
        crypto_id = 0
    else:
        raise struct.error("file extent value is %d bytes, expected 16 or 24" % len(val))
    return {
        'length': len_and_flags & FILE_EXTENT_LEN_MASK,
        'flags': (len_and_flags >> FILE_EXTENT_FLAG_SHIFT) & 0xFF,
        'phys_block': phys_block,
        'crypto_id': crypto_id,
    }


def parse_key_name(key, header_size):
    """A name-bearing key: u16 length at `header_size`, then UTF-8 bytes."""
    length = struct.unpack_from('<H', key, header_size)[0]
    return bytes(key[header_size + 2:header_size + 2 + length])


def parse_drec_key_name(key):
    """Directory entry keys come both hashed and unhashed; the name is the tail either way."""
    raw = struct.unpack_from('<I', key, 8)[0]
    if key[0:1] and len(key) >= 12:
        low = raw & 0x3FF
        # A md5-normalized volume stores name_len_and_hash as a u32; accept either shape.
        if 0 < low <= len(key) - 12:
            return bytes(key[12:12 + low])
        length = struct.unpack_from('<H', key, 8)[0]
        return bytes(key[10:10 + length])
    return b''
