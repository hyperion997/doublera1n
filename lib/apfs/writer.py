"""Pure-Python APFS container writer.

This is a port of the MIT-licensed `pkg/apfswrite` package from
github.com/deploymenttheory/go-apfs-v2 (v0.18.0), restricted to the layout the
dualboot host-side rebuilds need: one or more volumes in a single static
checkpoint, case-sensitive/unhashed directory records, regular files,
directories, symbolic links, extended attributes (including streamed resource
forks and preserved decmpfs payloads) and no snapshots.

The container is written top-down in one pass.  Every object is placed at its
final block address before anything is written, so there is no copy-on-write
mutation to model.

Only 4096-byte blocks are emitted.  That is not an arbitrary restriction: the
Go writer documents that every other block size either fails verification or
spins `fsck_apfs`, and APFS's own formatter uses 4096.
"""
import os
import stat
import struct
import uuid as _uuid

from . import util, structs

BLOCK_SIZE = 4096
MIN_CONTAINER_BYTES = 512 * 1024

# Object storage classes / types.
OBJ_VIRTUAL = 0x00000000
OBJ_EPHEMERAL = 0x80000000
OBJ_PHYSICAL = 0x40000000

OBJ_NX_SUPERBLOCK = 0x00000001
OBJ_BTREE = 0x00000002
OBJ_BTREE_NODE = 0x00000003
OBJ_SPACEMAN = 0x00000005
OBJ_SPACEMAN_CIB = 0x00000007
OBJ_SPACEMAN_FREE_QUEUE = 0x00000009
OBJ_OMAP = 0x0000000b
OBJ_CHECKPOINT_MAP = 0x0000000c
OBJ_FS = 0x0000000d
OBJ_FS_TREE = 0x0000000e
OBJ_BLOCKREF_TREE = 0x0000000f
OBJ_SNAP_META_TREE = 0x00000010
OBJ_NX_REAPER = 0x00000011
OBJ_INVALID = 0x00000000

# B-tree node / info flags.
BTNODE_ROOT = 0x0001
BTNODE_LEAF = 0x0002
BTNODE_FIXED_KV_SIZE = 0x0004
BTOFF_INVALID = 0xffff
BTREE_PHYSICAL = 0x00000010
BTREE_KV_NONALIGNED = 0x00000040

# Object ids reserved by the format.
OID_NX_SUPERBLOCK = 1
OID_RESERVED_COUNT = 1024
SPACEMAN_OID = OID_RESERVED_COUNT
REAPER_OID = SPACEMAN_OID + 1
IP_FREE_QUEUE_OID = REAPER_OID + 1
MAIN_FREE_QUEUE_OID = IP_FREE_QUEUE_OID + 1
FIRST_VOL_OID_BASE = MAIN_FREE_QUEUE_OID + 1
VOL_RESERVED_NODE_OIDS = 64
VOL_OID_STRIDE = 2 + VOL_RESERVED_NODE_OIDS

# File-system record types.
TYPE_SNAP_METADATA = 1
TYPE_EXTENT = 2
TYPE_INODE = 3
TYPE_XATTR = 4
TYPE_SIBLING_LINK = 5
TYPE_DSTREAM_ID = 6
TYPE_FILE_EXTENT = 8
TYPE_DIR_REC = 9
TYPE_SIBLING_MAP = 12

# Inode / dir-entry / xattr constants.
S_IFDIR = 0o040000
S_IFREG = 0o100000
S_IFLNK = 0o120000
DT_REG = S_IFREG >> 12
DT_DIR = S_IFDIR >> 12
DT_LNK = S_IFLNK >> 12

INODE_NO_RSRC_FORK = 0x00008000
INODE_HAS_RSRC_FORK = 0x00004000
INODE_HAS_SECURITY_EA = 0x00000040
INODE_HAS_FINDER_INFO = 0x00000100
INODE_HAS_UNCOMPRESSED_SIZE = 0x00040000
INODE_MAINTAIN_DIR_STATS = 0x00000002
INODE_DIR_STATS_ORIGIN = 0x00000004
BSD_COMPRESSED = 0x00000020

# Internal flags the writer derives from the xattr set, plus the harmless
# directory-statistics markers it can carry over.  Transient flags
# (BEING_TRUNCATED, ALLOCATION_SPILLEDOVER, IS_SPARSE, ...) are dropped because
# the rewritten file layout no longer matches them.
INODE_MANAGED_FLAGS = (INODE_NO_RSRC_FORK | INODE_HAS_RSRC_FORK |
                       INODE_HAS_SECURITY_EA | INODE_HAS_FINDER_INFO |
                       INODE_HAS_UNCOMPRESSED_SIZE)
INODE_PRESERVED_FLAGS = INODE_MAINTAIN_DIR_STATS | INODE_DIR_STATS_ORIGIN

XF_DO_NOT_COPY = 0x02
XF_SYSTEM_FIELD = 0x20

XATTR_DATA_STREAM = 0x0001
XATTR_DATA_EMBEDDED = 0x0002
XATTR_FILE_SYSTEM_OWNED = 0x0004
XATTR_MAX_EMBEDDED_SIZE = 3804

SYMLINK_XATTR = 'com.apple.fs.symlink'
DECMPFS_XATTR = 'com.apple.decmpfs'
RSRC_FORK_XATTR = 'com.apple.ResourceFork'
SECURITY_XATTR = 'com.apple.system.Security'
FINDER_INFO_XATTR = 'com.apple.FinderInfo'

ROOT_DIR_PARENT = 1
ROOT_DIR_INO = 2
PRIVATE_DIR_INO = 3
MIN_USER_INO = 16

NX_MAGIC = 0x4253584e
APFS_MAGIC = 0x42535041
NX_INCOMPAT_VERSION2 = 0x0000000000000002
APFS_FS_UNENCRYPTED = 0x00000001
APFS_INCOMPAT_CASE_INSENSITIVE = 0x00000001
APFS_INCOMPAT_NORMALIZATION_INSENSITIVE = 0x00000008
APFS_FEATURE_HARDLINK_MAP_RECORDS = 0x00000002
APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE = 0x00000010

DEFAULT_CONTAINER_UUID = bytes.fromhex('00112233445546778899aabbccddeeff')
DEFAULT_VOLUME_UUID = bytes.fromhex('ffeeddccbbaa49887766554433221100')
DEFAULT_TIMESTAMP = 1704067200000000000  # 2024-01-01T00:00:00Z in nanoseconds

FORMATTER_ID = b'doublera1n apfs'


class APFSWriteError(ValueError):
    pass


def _round_up(value, multiple):
    return ((value + multiple - 1) // multiple) * multiple


def _div_round_up(value, divisor):
    return (value + divisor - 1) // divisor


class DataSource(object):
    """Random-access byte source used for file contents and large xattrs."""

    size = 0

    def read_at(self, offset, size):
        raise NotImplementedError


class BytesSource(DataSource):
    def __init__(self, data):
        self.data = bytes(data)
        self.size = len(self.data)

    def read_at(self, offset, size):
        return self.data[offset:offset + size]


class ExtentSource(DataSource):
    """Reads a file's raw data fork directly from an existing reader Volume.

    It deliberately does not go through `Volume.read_inode`, so a compressed
    file's decmpfs payload is copied verbatim instead of being decompressed.
    Holes read as zeroes.
    """

    def __init__(self, volume, extents, size):
        self.volume = volume
        self.extents = list(extents)
        self.size = int(size)

    def read_at(self, offset, size):
        if offset >= self.size or size <= 0:
            return b''
        size = min(size, self.size - offset)
        out = bytearray(size)
        end = offset + size
        block_size = self.volume.block_size
        for ext in self.extents:
            logical = int(ext['logical'])
            length = int(ext['length'])
            if length <= 0 or logical >= end or logical + length <= offset:
                continue
            if ext.get('flags', 0) & structs.FILE_EXTENT_PREALLOCATED:
                continue
            start = max(offset, logical)
            stop = min(end, logical + length)
            physical = int(ext['phys_block']) * block_size + (start - logical)
            chunk = self.volume.container.read_at(physical, stop - start)
            out[start - offset:stop - offset] = chunk
        return bytes(out)


class Entry(object):
    """One node of the directory tree written into a volume.

    `mode` is a Unix st_mode word.  When its type bits are zero, a non-empty
    `children` list makes the entry a directory and anything else a regular
    file.  A symbolic link uses S_IFLNK and carries its target in `data`.
    `data` may be bytes or a DataSource; `times` is (birth, modify, change,
    access) in nanoseconds since the epoch.  `has_stream` overrides whether a
    regular file gets a data stream: None (the default) infers it from `data`,
    False keeps a decmpfs file whose payload lives in an xattr stream-less.
    """

    def __init__(self, name='', mode=0, uid=0, gid=0, times=None,
                 xattrs=None, children=None, data=b'', bsd_flags=0,
                 internal_flags=0, uncompressed_size=None, has_stream=None):
        self.name = name
        self.mode = mode
        self.uid = uid
        self.gid = gid
        self.times = tuple(times) if times is not None else None
        self.xattrs = dict(xattrs or {})
        self.children = list(children or [])
        self.data = data
        self.bsd_flags = bsd_flags
        self.internal_flags = internal_flags
        self.uncompressed_size = uncompressed_size
        self.has_stream = has_stream

    @property
    def is_dir(self):
        if self.mode & 0o170000:
            return (self.mode & 0o170000) == S_IFDIR
        return bool(self.children)

    @property
    def is_symlink(self):
        return (self.mode & 0o170000) == S_IFLNK


class VolumeSpec(object):
    def __init__(self, name='untitled', uuid=None, role=0, group_uuid=None,
                 case_sensitive=True, root=None):
        self.name = name
        self.uuid = uuid
        self.role = role
        self.group_uuid = group_uuid
        self.case_sensitive = case_sensitive
        self.root = root


class _Record(object):
    __slots__ = ('id', 'typ', 'name', 'logical', 'key', 'val', 'hash')

    def __init__(self, id=0, typ=0, name=b'', logical=0, key=b'', val=b'', hash=0):
        self.id = id
        self.typ = typ
        self.name = name
        self.logical = logical
        self.key = key
        self.val = val
        self.hash = hash

    def sort_key(self):
        extra = b''
        if self.typ in (TYPE_DIR_REC, TYPE_XATTR):
            extra = self.name
        elif self.typ in (TYPE_FILE_EXTENT, TYPE_SIBLING_LINK):
            extra = self.logical
        return (self.id, self.typ, extra)


class _BuilderEntry(object):
    __slots__ = ('name', 'oid', 'parent', 'mode', 'uid', 'gid', 'times',
                 'is_dir', 'is_symlink', 'has_stream', 'link_target',
                 'xattrs', 'streamed_xattrs', 'xattr_flags', 'bsd_flags',
                 'internal_flags', 'uncompressed_size', 'data', 'size',
                 'blocks', 'alloced_size', 'data_block', 'nchildren',
                 'synthetic')

    def __init__(self):
        self.name = ''
        self.oid = 0
        self.parent = 0
        self.mode = 0
        self.uid = 0
        self.gid = 0
        self.times = (DEFAULT_TIMESTAMP,) * 4
        self.is_dir = False
        self.is_symlink = False
        self.has_stream = False
        self.link_target = b''
        self.xattrs = {}
        self.streamed_xattrs = {}
        self.xattr_flags = 0
        self.bsd_flags = 0
        self.internal_flags = 0
        self.uncompressed_size = None
        self.data = None
        self.size = 0
        self.blocks = 0
        self.alloced_size = 0
        self.data_block = 0
        self.nchildren = 0
        self.synthetic = False


class _VolumeBuilder(object):
    def __init__(self, builder, spec, index):
        self.b = builder
        self.bs = builder.block_size
        self.index = index
        self.label = spec.name or 'untitled'
        if len(self.label.encode('utf-8')) + 1 > 256:
            raise APFSWriteError('volume label is too long')
        self.uuid = spec.uuid or _default_volume_uuid(index)
        self.role = spec.role
        self.group_uuid = spec.group_uuid or b'\0' * 16
        self.case_sensitive = spec.case_sensitive
        self.next_oid = MIN_USER_INO
        self.root = None
        self.entries = []
        self.stream_files = []
        self.xattr_streams = []
        self.num_files = 0
        self.num_dirs = 0
        self.num_symlinks = 0
        self.fs_tree_nodes = 0
        self.extentref_nodes = 0
        self.omap_nodes = 0
        self.fs_tree_overflow_oid = 0
        self.fs_tree_node_base = 0
        self.extentref_node_base = 0
        self.omap_node_base = 0
        self.file_data_base = 0
        self.file_data_blocks = 0
        self.owned_blocks = 0
        self.vol_paddr = 0
        self.omap_paddr = 0
        self.omap_root_paddr = 0
        self.fs_tree_root_paddr = 0
        self.extentref_root_paddr = 0
        self.snap_root_paddr = 0
        self._build(spec)

    # -- object ids ------------------------------------------------------

    @property
    def oid(self):
        return _volume_oid(self.index)

    @property
    def fs_tree_root_oid(self):
        return self.oid + 1

    def fs_tree_node_oid(self, j):
        if j < VOL_RESERVED_NODE_OIDS:
            return self.oid + 2 + j
        return self.fs_tree_overflow_oid + j - VOL_RESERVED_NODE_OIDS

    def first_user_ino(self):
        return MIN_USER_INO

    def next_obj_id(self):
        highest = self.first_user_ino()
        for e in self.entries:
            highest = max(highest, e.oid + 1)
        for e in self.xattr_streams:
            highest = max(highest, e.oid + 1)
        if self.root is not None:
            highest = max(highest, self.root.oid + 1)
        return highest

    # -- tree construction ----------------------------------------------

    def _build(self, spec):
        top = list(spec.root.children) if spec.root is not None else []
        if top:
            self._walk(ROOT_DIR_INO, top)
        self._set_root(spec.root)
        self._compute_shapes()

    def _walk(self, parent, children):
        seen = set()
        for e in sorted(children, key=lambda x: x.name):
            name = e.name
            if not name or '/' in name or '\0' in name:
                raise APFSWriteError('invalid entry name %r' % name)
            name_bytes = name.encode('utf-8', 'surrogateescape')
            if len(name_bytes) + 1 > 0x3FF:
                raise APFSWriteError('entry name %r is too long' % name)
            if name in seen:
                raise APFSWriteError('duplicate name %r in one directory' % name)
            seen.add(name)

            be = _BuilderEntry()
            be.name = name
            be.oid = self.next_oid
            be.parent = parent
            be.uid = e.uid
            be.gid = e.gid
            be.mode = _resolved_mode(e)
            be.bsd_flags = e.bsd_flags & 0xFFFFFFFF
            be.internal_flags = int(e.internal_flags or 0)
            be.uncompressed_size = e.uncompressed_size
            if e.times is not None:
                be.times = tuple(int(x) for x in e.times)
                if len(be.times) != 4:
                    raise APFSWriteError('entry %r needs four timestamps' % name)
            else:
                be.times = (self.b.timestamp,) * 4
            embedded, streamed, xflags, bsd, usize = self._prepare_xattrs(e)
            be.xattrs = embedded
            be.xattr_flags = xflags
            be.bsd_flags = bsd
            be.uncompressed_size = usize
            self.entries.append(be)
            self.next_oid += 1
            self.next_oid = self._add_xattr_streams(be, streamed, self.next_oid)

            if e.is_dir:
                be.is_dir = True
                be.nchildren = self._walk(be.oid, e.children)
                self.num_dirs += 1
            elif e.is_symlink:
                be.is_symlink = True
                be.link_target = _data_bytes(e.data)
                self.num_symlinks += 1
            else:
                be.has_stream = e.has_stream is not False
                if be.has_stream:
                    be.data = _as_source(e.data)
                    be.size = be.data.size
                    be.blocks = _div_round_up(be.size, self.bs)
                    be.alloced_size = be.blocks * self.bs
                    self.stream_files.append(be)
                self.num_files += 1
        return len(children)

    def _set_root(self, source):
        be = _BuilderEntry()
        be.name = 'root'
        be.oid = ROOT_DIR_INO
        be.parent = ROOT_DIR_PARENT
        be.is_dir = True
        be.uid = 0
        be.gid = 0
        mode = S_IFDIR | 0o755
        xattrs = {}
        data = b''
        bsd = 0
        internal = 0
        usize = None
        if source is not None:
            be.uid = source.uid
            be.gid = source.gid
            mode = _resolved_mode(source)
            mode = (mode & ~0o170000) | S_IFDIR
            if source.times is not None:
                be.times = tuple(int(x) for x in source.times)
                if len(be.times) != 4:
                    raise APFSWriteError('volume root needs four timestamps')
            else:
                be.times = (self.b.timestamp,) * 4
            xattrs = source.xattrs
            bsd = source.bsd_flags & 0xFFFFFFFF
            internal = int(source.internal_flags or 0)
            usize = source.uncompressed_size
            data = source.data
        be.mode = mode
        be.bsd_flags = bsd
        fake = Entry(name='root', mode=mode, xattrs=xattrs, data=data,
                     bsd_flags=bsd, internal_flags=internal,
                     uncompressed_size=usize)
        embedded, streamed, xflags, bsd, usize = self._prepare_xattrs(fake)
        be.xattrs = embedded
        be.xattr_flags = xflags
        be.bsd_flags = bsd
        be.uncompressed_size = usize
        be.nchildren = sum(1 for entry in self.entries if entry.parent == ROOT_DIR_INO)
        self.root = be
        self.next_oid = self._add_xattr_streams(be, streamed, self.next_oid)

    def _prepare_xattrs(self, entry):
        values = {}
        for name, value in entry.xattrs.items():
            if name == SYMLINK_XATTR:
                continue
            values[name] = _as_source(value)
        compressed = DECMPFS_XATTR in values
        bsd = int(entry.bsd_flags or 0) & 0xFFFFFFFF
        if compressed:
            bsd |= BSD_COMPRESSED
        else:
            bsd &= ~BSD_COMPRESSED
        internal = INODE_NO_RSRC_FORK | int(entry.internal_flags or 0)
        uncompressed = entry.uncompressed_size
        if uncompressed is None and compressed:
            header = values[DECMPFS_XATTR].read_at(0, 16)
            if len(header) >= 16:
                magic, _ctype, size = struct.unpack('<IIQ', header)
                if magic == 0x636d7066:          # 'cmpf'
                    uncompressed = size
        if uncompressed is not None:
            internal |= INODE_HAS_UNCOMPRESSED_SIZE
        embedded = {}
        streamed = {}
        for name in sorted(values):
            value = values[name]
            raw_name = name.encode('utf-8', 'surrogateescape')
            if not raw_name or b'\0' in raw_name:
                raise APFSWriteError('invalid extended attribute name %r' % name)
            if name == RSRC_FORK_XATTR:
                internal = (internal & ~INODE_NO_RSRC_FORK) | INODE_HAS_RSRC_FORK
            elif name == SECURITY_XATTR:
                internal |= INODE_HAS_SECURITY_EA
            elif name == FINDER_INFO_XATTR:
                internal |= INODE_HAS_FINDER_INFO
            if name == RSRC_FORK_XATTR or value.size > XATTR_MAX_EMBEDDED_SIZE:
                streamed[name] = value
            else:
                embedded[name] = value.read_at(0, value.size)
        return embedded, streamed, internal, bsd, uncompressed

    def _add_xattr_streams(self, be, streamed, next_oid):
        for name in sorted(streamed):
            value = streamed[name]
            stream = _BuilderEntry()
            stream.name = be.name + ':' + name
            stream.oid = next_oid
            stream.data = _as_source(value)
            stream.size = stream.data.size
            stream.has_stream = True
            stream.blocks = _div_round_up(stream.size, self.bs)
            stream.alloced_size = stream.blocks * self.bs
            stream.synthetic = True
            be.streamed_xattrs[name] = stream
            self.stream_files.append(stream)
            self.xattr_streams.append(stream)
            next_oid += 1
        return next_oid

    def _compute_shapes(self):
        recs = self.build_fs_records()
        levels = _var_tree_levels(recs, self.bs)
        self.fs_tree_nodes = _tree_node_count(levels) - 1
        phys = self.phys_files()
        if phys:
            blank = [_Record(key=b'\0' * 8, val=b'\0' * 20) for _ in phys]
            levels = _var_tree_levels(blank, self.bs)
            self.extentref_nodes = _tree_node_count(levels) - 1
        else:
            self.extentref_nodes = 0
        self.omap_nodes = _omap_node_count(1 + self.fs_tree_nodes) - 1
        self.file_data_blocks = sum(f.blocks for f in self.stream_files)

    def phys_files(self):
        return [f for f in self.stream_files if f.blocks > 0]

    # -- records ---------------------------------------------------------

    def build_fs_records(self):
        recs = []
        recs.append(self._dentry_record(ROOT_DIR_PARENT, 'root', ROOT_DIR_INO, DT_DIR))
        recs.append(self._dentry_record(ROOT_DIR_PARENT, 'private-dir', PRIVATE_DIR_INO, DT_DIR))
        root = self.root
        if root is None:
            root = _BuilderEntry()
            root.name = 'root'
            root.oid = ROOT_DIR_INO
            root.parent = ROOT_DIR_PARENT
            root.is_dir = True
        recs.append(self._inode_record(root))
        recs.extend(self._attribute_records(root))
        private = _BuilderEntry()
        private.name = 'private-dir'
        private.oid = PRIVATE_DIR_INO
        private.parent = ROOT_DIR_PARENT
        private.is_dir = True
        private.mode = S_IFDIR | 0o755
        private.times = (self.b.timestamp,) * 4
        recs.append(self._inode_record(private))

        for e in self.entries:
            if e.is_dir:
                dt = DT_DIR
            elif e.is_symlink:
                dt = DT_LNK
            else:
                dt = DT_REG
            recs.append(self._dentry_record(e.parent, e.name, e.oid, dt))
            recs.append(self._inode_record(e))
            if e.is_symlink:
                recs.append(self._symlink_xattr_record(e))
            recs.extend(self._attribute_records(e))
            if e.has_stream:
                recs.append(self._dstream_id_record(e))
                if e.blocks > 0:
                    recs.append(self._file_extent_record(e))
        recs.sort(key=lambda r: r.sort_key())
        return recs

    def _dentry_record(self, parent, name, child_id, dt):
        raw = name.encode('utf-8', 'surrogateescape')
        key = struct.pack('<QH', _key_header(parent, TYPE_DIR_REC), len(raw) + 1)
        key += raw + b'\0'
        val = struct.pack('<QQH', child_id, self.b.timestamp, dt)
        return _Record(id=parent, typ=TYPE_DIR_REC, name=raw, key=key, val=val)

    def _inode_record(self, e):
        key = struct.pack('<Q', _key_header(e.oid, TYPE_INODE))
        return _Record(id=e.oid, typ=TYPE_INODE, key=key, val=self._inode_value(e))

    def _inode_value(self, e):
        raw_name = e.name.encode('utf-8', 'surrogateescape')
        name_len = len(raw_name) + 1
        padded_name = _round_up(name_len, 8)
        num_fields = 1
        extra = padded_name
        if e.has_stream:
            num_fields = 2
            extra += 40
        val = bytearray(92 + 4 + num_fields * 4 + extra)
        struct.pack_into('<QQ', val, 0, e.parent, e.oid)
        struct.pack_into('<QQQQ', val, 16, *e.times)
        struct.pack_into('<Q', val, 48, e.xattr_flags or INODE_NO_RSRC_FORK)
        if e.is_dir:
            struct.pack_into('<II', val, 56, e.nchildren, 0)
        else:
            struct.pack_into('<I', val, 56, 1)
        struct.pack_into('<I', val, 68, e.bsd_flags & 0xFFFFFFFF)
        struct.pack_into('<II', val, 72, e.uid & 0xFFFFFFFF, e.gid & 0xFFFFFFFF)
        struct.pack_into('<H', val, 80, e.mode & 0xFFFF)
        # 82:84 pad; uncompressed_size is only meaningful with the matching flag.
        if e.uncompressed_size is not None:
            struct.pack_into('<Q', val, 84, e.uncompressed_size & 0xFFFFFFFFFFFFFFFF)

        struct.pack_into('<HH', val, 92, num_fields, extra)
        field0 = 96
        val[field0] = 4             # INO_EXT_TYPE_NAME
        val[field0 + 1] = XF_DO_NOT_COPY
        struct.pack_into('<H', val, field0 + 2, name_len)
        if e.has_stream:
            field1 = field0 + 4
            val[field1] = 8         # INO_EXT_TYPE_DSTREAM
            val[field1 + 1] = XF_SYSTEM_FIELD
            struct.pack_into('<H', val, field1 + 2, 40)
            name_at = field1 + 4
            ds_at = name_at + padded_name
        else:
            name_at = field0 + 4
            ds_at = 0
        val[name_at:name_at + len(raw_name)] = raw_name
        if e.has_stream:
            struct.pack_into('<QQ', val, ds_at, e.size, e.alloced_size)
            struct.pack_into('<Q', val, ds_at + 24, e.size)
        return bytes(val)

    def _attribute_records(self, e):
        records = []
        for name in sorted(e.xattrs):
            records.append(self._xattr_record(e.oid, name, e.xattrs[name],
                                              XATTR_DATA_EMBEDDED))
        for name in sorted(e.streamed_xattrs):
            stream = e.streamed_xattrs[name]
            data = bytearray(48)
            struct.pack_into('<Q', data, 0, stream.oid)
            struct.pack_into('<QQ', data, 8, stream.size, stream.alloced_size)
            struct.pack_into('<Q', data, 32, stream.size)
            records.append(self._xattr_record(e.oid, name, bytes(data),
                                              XATTR_DATA_STREAM))
            if stream.blocks > 0:
                records.append(self._file_extent_record(stream))
        return records

    def _xattr_record(self, oid, name, data, flags):
        raw = name.encode('utf-8', 'surrogateescape')
        key = struct.pack('<QH', _key_header(oid, TYPE_XATTR), len(raw) + 1)
        key += raw + b'\0'
        val = struct.pack('<HH', flags, len(data)) + data
        return _Record(id=oid, typ=TYPE_XATTR, name=raw, key=key, val=val)

    def _symlink_xattr_record(self, e):
        target = e.link_target + b'\0'
        return self._xattr_record(e.oid, SYMLINK_XATTR, target,
                                  XATTR_DATA_EMBEDDED | XATTR_FILE_SYSTEM_OWNED)

    def _dstream_id_record(self, e):
        key = struct.pack('<Q', _key_header(e.oid, TYPE_DSTREAM_ID))
        return _Record(id=e.oid, typ=TYPE_DSTREAM_ID, key=key,
                       val=struct.pack('<I', 1))

    def _file_extent_record(self, e):
        key = struct.pack('<QQ', _key_header(e.oid, TYPE_FILE_EXTENT), 0)
        val = struct.pack('<QQQ', e.alloced_size, e.data_block, 0)
        return _Record(id=e.oid, typ=TYPE_FILE_EXTENT, logical=0,
                       key=key, val=val)

    def make_extentref_records(self):
        files = sorted(self.phys_files(), key=lambda f: f.data_block)
        out = []
        for f in files:
            key = struct.pack('<Q', _key_header(f.data_block, TYPE_EXTENT))
            val = struct.pack('<QQI', (1 << 60) | f.blocks, f.oid, 1)
            out.append(_Record(id=f.data_block, typ=TYPE_EXTENT, key=key, val=val))
        return out

    # -- writing ---------------------------------------------------------

    def layout_volume_blocks(self):
        base = self.b.vol_fixed_base() + 6 * self.index
        self.vol_paddr = base
        self.omap_paddr = base + 1
        self.omap_root_paddr = base + 2
        self.fs_tree_root_paddr = base + 3
        self.extentref_root_paddr = base + 4
        self.snap_root_paddr = base + 5

    def place_post_pool(self, base):
        self.fs_tree_node_base = base
        self.extentref_node_base = self.fs_tree_node_base + self.fs_tree_nodes
        self.omap_node_base = self.extentref_node_base + self.extentref_nodes
        self.file_data_base = self.omap_node_base + self.omap_nodes
        self.owned_blocks = (self.fs_tree_nodes + self.extentref_nodes +
                             self.omap_nodes + self.file_data_blocks)
        block = self.file_data_base
        for f in self.stream_files:
            if f.blocks == 0:
                continue
            f.data_block = block
            block += f.blocks
        return base + self.owned_blocks

    def write_volume(self):
        self._write_object_map()
        self._write_fs_tree()
        self._write_extentref_tree()
        self.b._write_empty_tree(self.snap_root_paddr, self.snap_root_paddr,
                                 OBJ_SNAP_META_TREE)
        self._write_file_data()
        self._write_superblock()

    def _write_object_map(self):
        entries = [(_omap_key(self.fs_tree_root_oid, 1),
                    _omap_val(0, self.bs, self.fs_tree_root_paddr))]
        for j in range(self.fs_tree_nodes):
            entries.append((_omap_key(self.fs_tree_node_oid(j), 1),
                            _omap_val(0, self.bs, self.fs_tree_node_base + j)))
        entries.sort(key=lambda item: item[0])
        self.b._write_omap_tree(self.omap_root_paddr,
                                lambda j: self.omap_node_base + j,
                                entries, 1)
        block = bytearray(self.bs)
        struct.pack_into('<IIIIQQQQQ', block, 32,
                         0,                              # flags
                         0,                              # snap_count
                         OBJ_BTREE | OBJ_PHYSICAL,       # tree_type
                         OBJ_BTREE | OBJ_PHYSICAL,       # snapshot_tree_type
                         self.omap_root_paddr,           # tree_oid
                         0, 0, 0, 0)
        self.b._finish(block, self.omap_paddr, 1,
                       OBJ_PHYSICAL | OBJ_OMAP, OBJ_INVALID)
        self.b._write_block(block, self.omap_paddr)

    def _write_fs_tree(self):
        recs = self.build_fs_records()
        levels = _var_tree_levels(recs, self.bs)
        if _tree_node_count(levels) - 1 != self.fs_tree_nodes:
            raise APFSWriteError('file-system tree shape changed during write')
        longest_key = max([len(r.key) for r in recs] or [0])
        longest_val = max([len(r.val) for r in recs] or [0])
        longest_key = max(longest_key, 10 + len('private-dir') + 1)
        key_count = len(recs)
        node_count = _tree_node_count(levels)

        def footer(info):
            struct.pack_into('<IIIIIIQQ', info, 0,
                             BTREE_KV_NONALIGNED, self.bs, 0, 0,
                             longest_key, longest_val, key_count, node_count)

        self.b._write_var_tree(
            levels,
            root_paddr=self.fs_tree_root_paddr,
            root_oid=self.fs_tree_root_oid,
            node_paddr=lambda j: self.fs_tree_node_base + j,
            node_oid=self.fs_tree_node_oid,
            child_ptr=self.fs_tree_node_oid,
            storage=OBJ_VIRTUAL,
            subtype=OBJ_FS_TREE,
            footer=footer)

    def _write_extentref_tree(self):
        recs = self.make_extentref_records()
        if not recs:
            self.b._write_empty_tree(self.extentref_root_paddr,
                                     self.extentref_root_paddr,
                                     OBJ_BLOCKREF_TREE)
            return
        levels = _var_tree_levels(recs, self.bs)
        if _tree_node_count(levels) - 1 != self.extentref_nodes:
            raise APFSWriteError('extent-reference tree shape changed during write')

        def footer(info):
            struct.pack_into('<IIIIIIQQ', info, 0,
                             BTREE_PHYSICAL | BTREE_KV_NONALIGNED, self.bs,
                             0, 0, 8, 20, len(recs), _tree_node_count(levels))

        def node_paddr(j):
            return self.extentref_node_base + j

        self.b._write_var_tree(
            levels,
            root_paddr=self.extentref_root_paddr,
            root_oid=self.extentref_root_paddr,
            node_paddr=node_paddr,
            node_oid=node_paddr,
            child_ptr=node_paddr,
            storage=OBJ_PHYSICAL,
            subtype=OBJ_BLOCKREF_TREE,
            footer=footer)

    def _write_file_data(self):
        window_blocks = 1024
        for f in self.stream_files:
            if f.blocks == 0:
                continue
            done = 0
            while done < f.blocks:
                count = min(f.blocks - done, window_blocks)
                size = count * self.bs
                offset = done * self.bs
                chunk = bytearray(f.data.read_at(offset, size))
                if len(chunk) < size:
                    chunk.extend(b'\0' * (size - len(chunk)))
                self.b._write_blocks(bytes(chunk), f.data_block + done)
                done += count

    def _write_superblock(self):
        block = bytearray(self.bs)
        o = 32
        struct.pack_into('<II', block, o, APFS_MAGIC, self.index)
        o += 8
        features = APFS_FEATURE_HARDLINK_MAP_RECORDS
        if self.group_uuid != b'\0' * 16:
            features |= APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE
        struct.pack_into('<QQQ', block, o,
                         features, 0,
                         0 if self.case_sensitive else APFS_INCOMPAT_CASE_INSENSITIVE)
        o += 24
        # unmount_time, reserve, quota, alloc_count
        struct.pack_into('<QQQQ', block, o, 0, 0, 0, 5 + self.owned_blocks)
        o += 32
        # wrapped_meta_crypto_state: version, no protection class
        struct.pack_into('<HHIIIHH', block, o, 5, 0, 0, 6, 0, 1, 0)
        o += 20
        struct.pack_into('<III', block, o,
                         OBJ_VIRTUAL | OBJ_BTREE,
                         OBJ_PHYSICAL | OBJ_BTREE,
                         OBJ_PHYSICAL | OBJ_BTREE)
        o += 12
        struct.pack_into('<QQQQ', block, o,
                         self.omap_paddr,
                         self.fs_tree_root_oid,
                         self.extentref_root_paddr,
                         self.snap_root_paddr)
        o += 32
        # revert_to_xid, revert_to_sblock_oid
        struct.pack_into('<QQ', block, o, 0, 0)
        o += 16
        struct.pack_into('<QQQQQQQQ', block, o,
                         self.next_obj_id(), self.num_files, self.num_dirs,
                         self.num_symlinks, 0, 0,
                         self.b.post_ip_blocks, 0)
        o += 64
        block[o:o + 16] = self.uuid
        o += 16
        # last_mod_time, fs_flags
        struct.pack_into('<QQ', block, o, self.b.timestamp, APFS_FS_UNENCRYPTED)
        o += 16
        formatted = FORMATTER_ID[:32].ljust(32, b'\0')
        formatted += struct.pack('<QQ', self.b.timestamp, 1)
        block[o:o + 48] = formatted
        o += 48
        o += 8 * 48
        name = self.label.encode('utf-8')[:255]
        block[o:o + 256] = name.ljust(256, b'\0')
        o += 256
        struct.pack_into('<IHH', block, o, 3, self.role, 0)
        o += 8
        struct.pack_into('<QQQQQ', block, o, 0, 0, 0, 0, 0)
        o += 40
        block[o:o + 16] = self.group_uuid
        o += 16
        struct.pack_into('<QQIIIQQQQQ', block, o, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        # The trailing fields are zero; only their presence matters.
        self.b._finish(block, self.oid, 1,
                       OBJ_VIRTUAL | OBJ_FS, OBJ_INVALID)
        self.b._write_block(block, self.vol_paddr)


class _Builder(object):
    def __init__(self, block_size, container_uuid, timestamp):
        if block_size != BLOCK_SIZE:
            raise APFSWriteError('only 4096-byte APFS blocks are supported')
        self.block_size = block_size
        self.main_uuid = container_uuid or DEFAULT_CONTAINER_UUID
        self.timestamp = timestamp
        self.vols = []
        self.main_block_count = 0
        self.block_count = 0
        self.xp_desc_base = 0
        self.xp_desc_blocks = 0
        self.xp_data_base = 0
        self.xp_data_blocks = 0
        self.xp_end = 0
        self.xp_map_paddr = 0
        self.xp_super_paddr = 0
        self.main_omap_paddr = 0
        self.main_omap_root_paddr = 0
        self.ip_bmap_base = 0
        self.reaper_paddr = 0
        self.spaceman_paddr = 0
        self.spaceman_sz = 0
        self.spaceman_block_count = 0
        self.ip_free_queue_paddr = 0
        self.main_free_queue_paddr = 0
        self.total_block_count = 0
        self.post_ip_base = 0
        self.post_ip_blocks = 0
        self.live_xid = 1
        self.sm = None
        self.dev = None

    def add_volume(self, spec):
        self.vols.append(_VolumeBuilder(self, spec, len(self.vols)))

    def vol(self, index):
        return self.vols[index]

    def vol_fixed_base(self):
        return self.xp_end + 2

    def layout_fixed_blocks(self):
        self.xp_desc_base = 1
        self.xp_data_base = self.xp_desc_base + self.xp_desc_blocks
        self.xp_end = self.xp_data_base + self.xp_data_blocks
        self.xp_map_paddr = self.xp_desc_base
        self.xp_super_paddr = self.xp_map_paddr + 1
        self.main_omap_paddr = self.xp_end
        self.main_omap_root_paddr = self.xp_end + 1
        for v in self.vols:
            v.layout_volume_blocks()
        self.ip_bmap_base = (self.vol_fixed_base() +
                             6 * len(self.vols) + 2)

    # -- geometry --------------------------------------------------------

    @staticmethod
    def blocks_per_chunk():
        return 8 * BLOCK_SIZE

    @staticmethod
    def chunks_per_cib():
        return (BLOCK_SIZE - 40) // 32

    @staticmethod
    def cibs_per_cab():
        return (BLOCK_SIZE - 40) // 8

    def spaceman_geometry(self):
        self.dev = _DeviceLayout(self.main_block_count)
        tier2 = _DeviceLayout(0)
        self.sm = _SpacemanLayout(self.dev, tier2)
        self.spaceman_sz = self.sm.spaceman_byte_size(BLOCK_SIZE)
        self.spaceman_block_count = self.spaceman_sz // BLOCK_SIZE
        self.total_block_count = self.spaceman_block_count + 3

    def size_checkpoint_areas(self):
        self.xp_desc_blocks = 8
        self.xp_data_blocks = max(self.total_block_count, 8)

    def ip_free_queue_node_limit(self):
        chunks = self.sm.total_chunk_count
        n = (3 * (chunks + 751)) // 1127 - 1
        return self._avoid_node_limit_2(n)

    def main_free_queue_node_limit(self):
        blocks = self.main_block_count
        if blocks < 0x40000:
            n = 1 + (blocks - 1) // 4544
        elif blocks < 0x100000:
            n = 116 + (blocks - 261281) // 2272
        else:
            n = 512
        return self._avoid_node_limit_2(n)

    @staticmethod
    def _avoid_node_limit_2(n):
        return 3 if n == 2 else n

    def spaceman_placement(self):
        self.reaper_paddr = self.xp_data_base
        self.spaceman_paddr = self.reaper_paddr + 1
        self.ip_free_queue_paddr = self.spaceman_paddr + self.spaceman_block_count
        self.main_free_queue_paddr = self.ip_free_queue_paddr + 1
        self.sm.ip_base = self.ip_bmap_base + self.sm.ip_bmap_blocks
        self.post_ip_base = self.sm.ip_base + self.sm.ip_blocks
        nxt = self.post_ip_base
        for v in self.vols:
            nxt = v.place_post_pool(nxt)
        self.post_ip_blocks = nxt - self.post_ip_base
        if nxt > self.main_block_count:
            raise APFSWriteError('contents need %d blocks but the container has %d'
                                 % (nxt, self.main_block_count))
        main = self.sm.main
        tier2 = self.sm.tier2
        main.used_blocks_end = self.post_ip_base + self.post_ip_blocks
        main.used_chunks_end = _div_round_up(main.used_blocks_end,
                                             self.blocks_per_chunk())
        tier2.used_blocks_end = 0
        tier2.used_chunks_end = 0
        main.first_chunk_bmap = self.sm.ip_base
        main.first_cib = main.first_chunk_bmap + main.used_chunks_end
        main.first_cab = main.first_cib + main.cib_count
        tier2.first_chunk_bmap = main.first_cab + main.cab_count
        tier2.first_cib = tier2.first_chunk_bmap + tier2.used_chunks_end
        tier2.first_cab = tier2.first_cib + tier2.cib_count

    # -- block writing ---------------------------------------------------

    def _write_block(self, data, paddr):
        if len(data) != self.block_size:
            raise APFSWriteError('block %d has length %d' % (paddr, len(data)))
        self.writer.write(paddr, data)

    def _write_blocks(self, data, paddr):
        if len(data) % self.block_size:
            raise APFSWriteError('multi-block write is not block aligned')
        self.writer.write(paddr, data)

    def _zeroed_block(self):
        return bytearray(self.block_size)

    def _finish(self, block, oid, xid, obj_type, subtype):
        struct.pack_into('<QQII', block, 8, oid, xid, obj_type, subtype)
        struct.pack_into('<Q', block, 0, util.fletcher64(bytes(block[8:])))

    # -- generic B-trees -------------------------------------------------

    def _write_var_tree(self, levels, root_paddr, root_oid, node_paddr,
                        node_oid, child_ptr, storage, subtype, footer):
        node_count = _tree_node_count(levels)
        j = 0
        below = []
        for li, level in enumerate(levels):
            is_root = li == len(levels) - 1
            here = []
            child = 0
            for recs in level:
                if li > 0:
                    for rec in recs:
                        rec.val = struct.pack('<Q', child_ptr(below[child]))
                        child += 1
                if is_root:
                    paddr, oid = root_paddr, root_oid
                else:
                    paddr, oid = node_paddr(j), node_oid(j)
                    here.append(j)
                    j += 1
                self._write_var_node(paddr, oid, recs, li,
                                     footer if is_root else None,
                                     storage, subtype)
            below = here

    def _write_var_node(self, paddr, oid, recs, level, footer, storage, subtype):
        block = self._zeroed_block()
        info_len = 40 if footer is not None else 0
        flags = BTNODE_LEAF if level == 0 else 0
        if footer is not None:
            flags |= BTNODE_ROOT
        struct.pack_into('<HHI', block, 32, flags, level, len(recs))
        toc_len = _toc_bytes_for(len(recs))
        struct.pack_into('<HH', block, 40, 0, toc_len)
        toc_off = 56
        key_area = 56 + toc_len
        key_off = key_area
        val_area_end = self.block_size - info_len
        val_end = val_area_end
        for rec in recs:
            key = rec.key
            val = rec.val
            start = key_off
            block[key_off:key_off + len(key)] = key
            key_off += len(key)
            val_off = val_end - len(val)
            block[val_off:val_off + len(val)] = val
            v_off = val_area_end - val_end + len(val)
            struct.pack_into('<HHHH', block, toc_off,
                             start - key_area, len(key), v_off, len(val))
            toc_off += 8
            val_end = val_off
        key_len = key_off - key_area
        val_len = val_area_end - val_end
        free_len = self.block_size - 56 - toc_len - key_len - val_len - info_len
        struct.pack_into('<HH', block, 44, key_len, free_len)
        struct.pack_into('<HH', block, 48, BTOFF_INVALID, 0)
        struct.pack_into('<HH', block, 52, BTOFF_INVALID, 0)
        obj_type = (OBJ_BTREE if footer is not None else OBJ_BTREE_NODE) | storage
        if footer is not None:
            footer(memoryview(block)[self.block_size - info_len:])
        self._finish(block, oid, 1, obj_type, subtype)
        self._write_block(block, paddr)

    def _write_empty_tree(self, paddr, oid, subtype):
        block = self._zeroed_block()
        fixed = _fixed_kv_sizes(subtype)
        flags = BTNODE_ROOT | BTNODE_LEAF
        if fixed is not None:
            flags |= BTNODE_FIXED_KV_SIZE
            body = self.block_size - 56
            key_size, val_size = fixed
            toc_len = (body // (key_size + val_size + 4)) * 4
        else:
            toc_len = 16 * 8
        struct.pack_into('<HHIHH', block, 32, flags, 0, 0, 0, toc_len)
        free_len = self.block_size - 56 - toc_len - 40
        struct.pack_into('<HH', block, 44, 0, free_len)
        struct.pack_into('<HH', block, 48, BTOFF_INVALID, 0)
        struct.pack_into('<HH', block, 52, BTOFF_INVALID, 0)
        info = memoryview(block)[self.block_size - 40:]
        info_flags = (0x00000008 | 0x00000004) if subtype == OBJ_SPACEMAN_FREE_QUEUE else 0x50
        struct.pack_into('<II', info, 0, info_flags, self.block_size)
        if fixed is not None:
            struct.pack_into('<IIII', info, 8, fixed[0], fixed[1], fixed[0], fixed[1])
        struct.pack_into('<Q', info, 32, 1)
        if subtype == OBJ_SPACEMAN_FREE_QUEUE:
            obj_type = OBJ_EPHEMERAL | OBJ_BTREE
        else:
            obj_type = OBJ_PHYSICAL | OBJ_BTREE
        self._finish(block, oid, 1, obj_type, subtype)
        self._write_block(block, paddr)

    # -- object maps -----------------------------------------------------

    def _write_omap_tree(self, root_paddr, node_paddr, entries, xid):
        sizes = _omap_level_sizes(len(entries), self.block_size)
        node_count = sum(sizes)
        recs = list(entries)
        j = 0
        for li, nodes in enumerate(sizes):
            leaf = li == 0
            root = li == len(sizes) - 1
            capacity = _omap_layout(leaf, root, self.block_size)[1]
            upper = []
            for n in range(nodes):
                chunk = recs[n * capacity:min((n + 1) * capacity, len(recs))]
                if not chunk:
                    raise APFSWriteError('empty object-map node')
                paddr = root_paddr if root else node_paddr(j)
                if not root:
                    j += 1
                self._write_omap_node(paddr, li, root, chunk, len(entries),
                                      node_count, xid)
                upper.append((chunk[0][0], struct.pack('<Q', paddr)))
            recs = upper

    def _write_omap_node(self, paddr, level, root, recs, key_count,
                         node_count, xid):
        leaf = level == 0
        toc_len, capacity = _omap_layout(leaf, root, self.block_size)
        if len(recs) > capacity:
            raise APFSWriteError('object-map node overflow')
        val_size = 16 if leaf else 8
        block = self._zeroed_block()
        info_len = 40 if root else 0
        flags = BTNODE_FIXED_KV_SIZE | (BTNODE_LEAF if leaf else 0)
        if root:
            flags |= BTNODE_ROOT
        key_area = 56 + toc_len
        val_area_end = self.block_size - info_len
        for i, (key, val) in enumerate(recs):
            key_off = key_area + i * 16
            val_off = val_area_end - (i + 1) * val_size
            struct.pack_into('<HH', block, 56 + i * 4,
                             key_off - key_area, val_area_end - val_off)
            block[key_off:key_off + 16] = key
            block[val_off:val_off + len(val)] = val
        used_keys = len(recs) * 16
        used_vals = len(recs) * val_size
        free_len = self.block_size - 56 - toc_len - used_keys - used_vals - info_len
        struct.pack_into('<HHIHH', block, 32, flags, 0, len(recs), 0, toc_len)
        struct.pack_into('<HH', block, 44, used_keys, free_len)
        struct.pack_into('<HH', block, 48, BTOFF_INVALID, 0)
        struct.pack_into('<HH', block, 52, BTOFF_INVALID, 0)
        struct.pack_into('<H', block, 34, level)
        if root:
            info = memoryview(block)[self.block_size - 40:]
            struct.pack_into('<IIIIIIQQ', info, 0,
                             0x10, self.block_size, 16, 16, 16, 16,
                             key_count, node_count)
        obj_type = (OBJ_BTREE if root else OBJ_BTREE_NODE) | OBJ_PHYSICAL
        self._finish(block, paddr, xid, obj_type, OBJ_OMAP)
        self._write_block(block, paddr)

    # -- space manager ---------------------------------------------------

    def _write_spaceman(self):
        size = self.sm.spaceman_byte_size(self.block_size)
        sm = bytearray(size)
        struct.pack_into('<IIII', sm, 32, self.block_size,
                         self.blocks_per_chunk(), self.chunks_per_cib(),
                         self.cibs_per_cab())
        self._write_device(sm, 0)
        # Tier-2 is empty but its device record and zero counts stay present.
        self._write_device(sm, 1)
        self._init_free_queue(sm, 0, self.ip_free_queue_paddr,
                              IP_FREE_QUEUE_OID, self.ip_free_queue_node_limit())
        self._init_free_queue(sm, 1, self.main_free_queue_paddr,
                              MAIN_FREE_QUEUE_OID, self.main_free_queue_node_limit())
        self._write_internal_pool(sm)
        self._write_alloc_bitmap()
        self._finish(sm, SPACEMAN_OID, 1,
                     OBJ_EPHEMERAL | OBJ_SPACEMAN, OBJ_INVALID)
        self._write_blocks(bytes(sm), self.spaceman_paddr)

    def _write_device(self, sm, which):
        d = self.sm.main if which == 0 else self.sm.tier2
        rec = 0x30 + which * 48
        used = self._device_used_blocks(d)
        struct.pack_into('<QQIIQI', sm, rec,
                         d.block_count, d.chunk_count, d.cib_count,
                         d.cab_count, d.block_count - used, d.addr_array_off)
        if d.cab_count != 0:
            raise APFSWriteError('containers with CIB address blocks are not supported')
        start = 0
        for i in range(d.cib_count):
            cib_paddr = d.first_cib + i
            struct.pack_into('<Q', sm, d.addr_array_off + i * 8, cib_paddr)
            start = self._write_chunk_info_block(d, cib_paddr, i, start)

    def _write_chunk_info_block(self, d, paddr, index, start):
        cib = self._zeroed_block()
        struct.pack_into('<II', cib, 32, index, 0)
        placed = 0
        while placed < self.chunks_per_cib() and start < d.block_count:
            chunk = 40 + placed * 32
            chunkno = start // self.blocks_per_chunk()
            count = min(self.blocks_per_chunk(), d.block_count - start)
            used = self._used_in_chunk(d, chunkno)
            struct.pack_into('<QQIIQ', cib, chunk,
                             1, start, count, count - used,
                             d.first_chunk_bmap + chunkno
                             if start < d.used_blocks_end else 0)
            # ci_xid, ci_addr, ci_block_count, ci_free_count, ci_bitmap_addr.
            start += count
            placed += 1
        struct.pack_into('<I', cib, 36, placed)
        self._finish(cib, paddr, 1, OBJ_PHYSICAL | OBJ_SPACEMAN_CIB, OBJ_INVALID)
        self._write_block(cib, paddr)
        return start

    def _init_free_queue(self, sm, which, paddr, oid, node_limit):
        fq = 0xc8 + which * 40
        struct.pack_into('<Q', sm, fq + 8, oid)
        struct.pack_into('<H', sm, fq + 24, node_limit)
        self._write_empty_tree(paddr, oid, OBJ_SPACEMAN_FREE_QUEUE)

    def _write_internal_pool(self, sm):
        struct.pack_into('<I', sm, 0x94, 16)
        struct.pack_into('<Q', sm, 0x98, self.sm.ip_blocks)
        struct.pack_into('<I', sm, 0xa0, self.sm.ip_bm_size)
        struct.pack_into('<I', sm, 0xa4, self.sm.ip_bmap_blocks)
        struct.pack_into('<Q', sm, 0xa8, self.ip_bmap_base)
        struct.pack_into('<Q', sm, 0xb0, self.sm.ip_base)
        struct.pack_into('<I', sm, 0x148, self.sm.bm_addr_off)
        for i in range(self.sm.ip_bm_size):
            struct.pack_into('<H', sm, self.sm.bm_addr_off + i * 2, i)
        struct.pack_into('<H', sm, 0x140, self.sm.ip_bm_size)
        struct.pack_into('<H', sm, 0x142, self.sm.ip_bmap_blocks - 1)
        struct.pack_into('<I', sm, 0x144, 0x150)
        for i in range(self.sm.ip_bm_size):
            struct.pack_into('<Q', sm, 0x150 + i * 8, 1)
        struct.pack_into('<I', sm, 0x14c, self.sm.bm_free_next_off)
        ring = self.sm.bm_free_next_off
        for i in range(self.sm.ip_bm_size):
            struct.pack_into('<H', sm, ring + i * 2, 0xffff)
        for i in range(self.sm.ip_bm_size, self.sm.ip_bmap_blocks - 1):
            struct.pack_into('<H', sm, ring + i * 2, i + 1)
        struct.pack_into('<H', sm, ring + (self.sm.ip_bmap_blocks - 1) * 2, 0xffff)

        zero = self._zeroed_block()
        for i in range(self.sm.ip_bmap_blocks):
            self._write_block(zero, self.ip_bmap_base + i)
        self._write_ip_bitmap()

    def _write_ip_bitmap(self):
        bmap = bytearray(self.sm.ip_bm_size * self.block_size)
        base = self.sm.ip_base

        def mark(absolute, length):
            for i in range(absolute, absolute + length):
                rel = i - base
                if rel < 0 or rel >= len(bmap) * 8:
                    raise APFSWriteError('internal-pool bitmap index out of range')
                bmap[rel // 8] |= 1 << (rel % 8)

        mark(self.sm.main.first_cab, self.sm.main.cab_count)
        mark(self.sm.tier2.first_cab, self.sm.tier2.cab_count)
        mark(self.sm.main.first_cib, self.sm.main.cib_count)
        mark(self.sm.tier2.first_cib, self.sm.tier2.cib_count)
        mark(self.sm.main.first_chunk_bmap, self.sm.main.used_chunks_end)
        mark(self.sm.tier2.first_chunk_bmap, self.sm.tier2.used_chunks_end)
        self._write_blocks(bytes(bmap), self.ip_bmap_base)

    def _write_alloc_bitmap(self):
        d = self.dev
        bmap = bytearray(d.used_chunks_end * self.block_size)

        def mark(start, length):
            for i in range(start, start + length):
                bmap[i // 8] |= 1 << (i % 8)

        mark(0, 1)
        mark(self.xp_desc_base, self.xp_desc_blocks)
        mark(self.xp_data_base, self.xp_data_blocks)
        mark(self.main_omap_paddr, 2)
        mark(self.vol_fixed_base(), 6 * len(self.vols))
        mark(self.ip_bmap_base, self.sm.ip_bmap_blocks)
        mark(self.sm.ip_base, self.sm.ip_blocks)
        if self.post_ip_blocks:
            mark(self.post_ip_base, self.post_ip_blocks)
        self._write_blocks(bytes(bmap), d.first_chunk_bmap)

    def _used_in_chunk(self, d, chunkno):
        if chunkno >= d.used_chunks_end:
            return 0
        if d.used_blocks_end == 1:
            return 1
        start = chunkno * self.blocks_per_chunk()
        end = min(start + self.blocks_per_chunk(), d.block_count)
        low_end = self.vol_fixed_base() + 6 * len(self.vols)
        used = max(0, min(end, low_end) - max(start, 0))
        used += max(0, min(end, d.used_blocks_end) - max(start, self.ip_bmap_base))
        return used

    def _device_used_blocks(self, d):
        total = 0
        for chunkno in range(d.used_chunks_end):
            total += self._used_in_chunk(d, chunkno)
        return total

    # -- container objects ----------------------------------------------

    def _next_container_oid(self):
        nxt = _volume_oid(max(0, len(self.vols) - 1)) + 2
        for v in self.vols:
            if v.fs_tree_nodes:
                nxt = max(nxt, v.fs_tree_node_oid(v.fs_tree_nodes - 1) + 1)
        return nxt

    def _write_object_map(self):
        entries = []
        for i, v in enumerate(self.vols):
            entries.append((_omap_key(_volume_oid(i), 1),
                            _omap_val(0, self.block_size, v.vol_paddr)))
        entries.sort(key=lambda item: item[0])
        if _omap_node_count(len(entries)) != 1:
            raise APFSWriteError('container object map needs more than one node')
        self._write_omap_tree(self.main_omap_root_paddr, None, entries, 1)
        block = bytearray(self.block_size)
        struct.pack_into('<IIIIQQQQQ', block, 32,
                         1,                              # manually managed
                         0,
                         OBJ_BTREE | OBJ_PHYSICAL,
                         OBJ_BTREE | OBJ_PHYSICAL,
                         self.main_omap_root_paddr,
                         0, 0, 0, 0)
        self._finish(block, self.main_omap_paddr, 1,
                     OBJ_PHYSICAL | OBJ_OMAP, OBJ_INVALID)
        self._write_block(block, self.main_omap_paddr)

    def _write_reaper(self):
        block = bytearray(self.block_size)
        struct.pack_into('<QQQQIIIIQQQII', block, 32,
                         1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
                         self.block_size - 112)
        self._finish(block, REAPER_OID, 1,
                     OBJ_EPHEMERAL | OBJ_NX_REAPER, OBJ_INVALID)
        self._write_block(block, self.reaper_paddr)

    def _fill_checkpoint_areas(self, sb):
        struct.pack_into('<II', sb, 0x68,
                         self.xp_desc_blocks, self.xp_data_blocks)
        struct.pack_into('<QQ', sb, 0x70, self.xp_desc_base, self.xp_data_base)
        # xp_desc_next, xp_data_next, xp_desc_index, xp_desc_len,
        # xp_data_index, xp_data_len.  With no snapshots the live checkpoint is
        # the only one, at descriptor index zero.
        struct.pack_into('<IIIIII', sb, 0x80,
                         2, self.total_block_count,
                         0, 2,
                         0, self.total_block_count)

    def _build_container_superblock(self):
        sb = bytearray(self.block_size)
        struct.pack_into('<IIQ', sb, 0x20, NX_MAGIC, self.block_size,
                         self.block_count)
        struct.pack_into('<QQQ', sb, 0x30, 0, 0, NX_INCOMPAT_VERSION2)
        sb[0x48:0x58] = self.main_uuid
        struct.pack_into('<QQ', sb, 0x58, self._next_container_oid(), 2)
        self._fill_checkpoint_areas(sb)
        struct.pack_into('<QQQ', sb, 0x98, SPACEMAN_OID,
                         self.main_omap_paddr, REAPER_OID)
        struct.pack_into('<II', sb, 0xb0, 0, self._max_volumes())
        for i, v in enumerate(self.vols):
            struct.pack_into('<Q', sb, 0xb8 + i * 8, _volume_oid(i))
        size = self.block_count * self.block_size
        min_blocks = 8 if size >= 128 * 1024 * 1024 else self.main_free_queue_node_limit()
        struct.pack_into('<Q', sb, 0x520,
                         (min_blocks << 32) | (4 << 16) | 1)
        return sb

    def _max_volumes(self):
        return min(_div_round_up(self.block_count * self.block_size,
                                 512 * 1024 * 1024), 100)

    def _write_checkpoint_map(self, paddr, xid):
        block = bytearray(self.block_size)
        struct.pack_into('<II', block, 32, 1, 4)
        mappings = [
            (OBJ_EPHEMERAL | OBJ_NX_REAPER, OBJ_INVALID,
             self.block_size, REAPER_OID, self.reaper_paddr),
            (OBJ_EPHEMERAL | OBJ_SPACEMAN, OBJ_INVALID,
             self.spaceman_sz, SPACEMAN_OID, self.spaceman_paddr),
            (OBJ_EPHEMERAL | OBJ_BTREE, OBJ_SPACEMAN_FREE_QUEUE,
             self.block_size, IP_FREE_QUEUE_OID, self.ip_free_queue_paddr),
            (OBJ_EPHEMERAL | OBJ_BTREE, OBJ_SPACEMAN_FREE_QUEUE,
             self.block_size, MAIN_FREE_QUEUE_OID, self.main_free_queue_paddr),
        ]
        for i, (typ, subtype, size, oid, paddr2) in enumerate(mappings):
            base = 40 + i * 40
            struct.pack_into('<III', block, base, typ, subtype, size)
            struct.pack_into('<QQ', block, base + 24, oid, paddr2)
        self._finish(block, paddr, xid,
                     OBJ_PHYSICAL | OBJ_CHECKPOINT_MAP, OBJ_INVALID)
        self._write_block(block, paddr)

    def assemble(self):
        self._write_spaceman()
        self._write_reaper()
        self._write_object_map()
        for v in self.vols:
            v.write_volume()
        sb = self._build_container_superblock()
        self._finish(sb, OID_NX_SUPERBLOCK, 1,
                     OBJ_EPHEMERAL | OBJ_NX_SUPERBLOCK, OBJ_INVALID)
        zero = self._zeroed_block()
        for paddr in range(self.xp_desc_base,
                           self.xp_desc_base + self.xp_desc_blocks):
            self._write_block(zero, paddr)
        self._write_checkpoint_map(self.xp_map_paddr, 1)
        self._write_block(sb, self.xp_super_paddr)
        self._write_block(sb, 0)


class _DeviceLayout(object):
    def __init__(self, block_count):
        self.block_count = block_count
        self.chunk_count = 0
        self.cib_count = 0
        self.cab_count = 0
        self.addr_array_off = 0
        self.first_cib = 0
        self.first_cab = 0
        self.used_blocks_end = 0
        self.used_chunks_end = 0
        self.first_chunk_bmap = 0


class _SpacemanLayout(object):
    def __init__(self, main, tier2):
        self.main = main
        self.tier2 = tier2
        for d, which in ((main, 0), (tier2, 1)):
            if which == 0:
                d.block_count = main.block_count
            else:
                d.block_count = 0
            d.chunk_count = _div_round_up(d.block_count, 8 * BLOCK_SIZE)
            d.cib_count = _div_round_up(d.chunk_count, (BLOCK_SIZE - 40) // 32)
            d.cab_count = _div_round_up(d.cib_count, (BLOCK_SIZE - 40) // 8)
            if d.cab_count == 1:
                d.cab_count = 0
            if d.cab_count > 1000:
                raise APFSWriteError('container is too large for the spaceman layout')
        self.total_chunk_count = main.chunk_count + tier2.chunk_count
        self.total_cib_count = main.cib_count + tier2.cib_count
        self.total_cab_count = main.cab_count + tier2.cab_count
        self.ip_blocks = (self.total_chunk_count + self.total_cib_count +
                          self.total_cab_count) * 3
        if self.ip_blocks > main.block_count // 2:
            raise APFSWriteError('container is too small for its internal pool')
        self.ip_bm_size = _div_round_up(self.ip_blocks, 8 * BLOCK_SIZE)
        self.ip_bmap_blocks = 16 * self.ip_bm_size
        self.bm_addr_off = 0x150 + 8 * self.ip_bm_size
        self.bm_free_next_off = self.bm_addr_off + _round_up(2 * self.ip_bm_size, 8)
        main.addr_array_off = self.bm_free_next_off + self.ip_bmap_blocks * 2
        tier2.addr_array_off = main.addr_array_off + main.cib_count * 8

    def spaceman_byte_size(self, block_size):
        entries = self.main.cib_count + self.tier2.cib_count
        need = self.main.addr_array_off + entries * 8
        return _round_up(need, block_size)


def _default_volume_uuid(index):
    data = bytearray(DEFAULT_VOLUME_UUID)
    if index:
        data[15] = index & 0xFF
    return bytes(data)


def _volume_oid(index):
    return FIRST_VOL_OID_BASE + index * VOL_OID_STRIDE


def _key_header(oid, typ):
    return (typ << 60) | (oid & 0x0FFFFFFFFFFFFFFF)


def _omap_key(oid, xid):
    return struct.pack('<QQ', oid, xid)


def _omap_val(flags, size, paddr):
    return struct.pack('<IIQ', flags, size, paddr)


def _fixed_kv_sizes(subtype):
    if subtype == OBJ_OMAP:
        return (16, 16)
    if subtype == OBJ_SPACEMAN_FREE_QUEUE:
        return (16, 8)
    return None


def _toc_bytes_for(nkeys):
    entries = _round_up(max(nkeys, 1), 8)
    entries = max(entries, 16)
    return entries * 8


def _var_node_bytes(recs, footer):
    return (56 + _toc_bytes_for(len(recs)) + footer +
            sum(len(r.key) + len(r.val) for r in recs))


def _pack_fs_tree_leaves(recs, block_size, footer):
    leaves = []
    cur = []
    keys = vals = 0
    for rec in recs:
        n = len(cur) + 1
        used = (56 + _toc_bytes_for(n) + keys + len(rec.key) +
                vals + len(rec.val) + footer)
        if used > block_size and cur:
            leaves.append(cur)
            cur, keys, vals = [], 0, 0
        cur.append(rec)
        keys += len(rec.key)
        vals += len(rec.val)
    if cur:
        leaves.append(cur)
    return leaves


def _var_tree_levels(recs, block_size):
    levels = []
    while True:
        if _var_node_bytes(recs, 40) <= block_size:
            levels.append([recs])
            return levels
        nodes = _pack_fs_tree_leaves(recs, block_size, 0)
        for node in nodes:
            if _var_node_bytes(node, 0) > block_size:
                raise APFSWriteError('a B-tree record is larger than one node')
        if levels and len(nodes) >= len(recs):
            raise APFSWriteError('B-tree index level does not shrink')
        levels.append(nodes)
        index = []
        for node in nodes:
            first = node[0]
            index.append(_Record(id=first.id, typ=first.typ, name=first.name,
                                 logical=first.logical, key=first.key,
                                 val=b'\0' * 8, hash=first.hash))
        recs = index


def _tree_node_count(levels):
    return sum(len(level) for level in levels)


def _omap_layout(leaf, root, block_size):
    val_size = 16 if leaf else 8
    body = block_size - 56
    toc_len = (body // (16 + val_size + 4)) * 4
    footer = 40 if root else 0
    capacity = min(toc_len // 4, (body - toc_len - footer) // (16 + val_size))
    return toc_len, capacity


def _omap_level_sizes(n, block_size):
    sizes = []
    leaf = True
    while True:
        _, root_cap = _omap_layout(leaf, True, block_size)
        if n <= root_cap:
            sizes.append(1)
            return sizes
        _, capacity = _omap_layout(leaf, False, block_size)
        nodes = _div_round_up(n, capacity)
        sizes.append(nodes)
        n = nodes
        leaf = False


def _omap_node_count(n):
    return sum(_omap_level_sizes(n, BLOCK_SIZE))


def _omap_node_count_of_tree(builder, _recs):
    # Footer node_count is the total number of nodes in this object map.
    return _omap_node_count_of_entries(builder._omap_entry_count)


def _omap_node_count_of_entries(n):
    return sum(_omap_level_sizes(n, BLOCK_SIZE))


def _resolved_mode(entry):
    mode = entry.mode
    if mode & 0o170000:
        perm = mode & 0o7777
        kind = mode & 0o170000
    else:
        perm = mode or (0o755 if entry.is_dir else 0o644)
        kind = S_IFDIR if entry.is_dir else (S_IFLNK if entry.is_symlink else S_IFREG)
    return int(kind) | int(perm)


def _as_source(data):
    if isinstance(data, DataSource):
        return data
    if isinstance(data, (bytes, bytearray, memoryview)):
        return BytesSource(data)
    if data is None:
        return BytesSource(b'')
    raise APFSWriteError('data must be bytes or a DataSource')


def _data_bytes(data):
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, DataSource):
        return data.read_at(0, data.size)
    if data is None:
        return b''
    raise APFSWriteError('link target must be bytes')


def _entry_from_volume(volume, inode, name, seen_dirs=None):
    info = volume.stat(inode)
    if info is None:
        raise APFSWriteError('source inode %d is missing' % inode)
    if seen_dirs is None:
        seen_dirs = set()
    times = (info.create_time, info.mod_time, info.change_time, info.access_time)
    xattrs = {}
    for attr in volume.list_xattrs(inode):
        if attr == SYMLINK_XATTR:
            continue
        xattrs[attr] = volume.xattr(inode, attr)
    bsd = int(info.bsd_flags)
    internal = int(info.internal_flags) & INODE_PRESERVED_FLAGS
    uncompressed = None
    if info.internal_flags & INODE_HAS_UNCOMPRESSED_SIZE:
        uncompressed = int(info.uncompressed_size)
    if info.is_dir:
        children = []
        if inode not in seen_dirs:
            seen_dirs.add(inode)
            for drec in sorted(volume.list_dir(inode), key=lambda d: d.name):
                children.append(_entry_from_volume(volume, drec.inode, drec.name,
                                                   seen_dirs))
        return Entry(name=name, mode=info.mode, uid=info.uid, gid=info.gid,
                     times=times, xattrs=xattrs, children=children,
                     bsd_flags=bsd, internal_flags=internal,
                     uncompressed_size=uncompressed)
    if info.is_symlink:
        target = volume.xattr(inode, SYMLINK_XATTR) or b''
        return Entry(name=name, mode=info.mode, uid=info.uid, gid=info.gid,
                     times=times, xattrs=xattrs, data=target.split(b'\0', 1)[0],
                     bsd_flags=bsd, internal_flags=internal,
                     uncompressed_size=uncompressed)
    size = 0
    if info.dstream is not None:
        size = int(info.dstream.get('size', 0))
    extents = volume.catalog.extents.get(info.private_id, [])
    if not extents:
        extents = volume.catalog.extents.get(info.inode, [])
    if info.dstream is None and extents:
        size = max(int(e['logical']) + int(e['length']) for e in extents)
    # A decmpfs file whose payload lives entirely in the com.apple.decmpfs (and
    # optionally ResourceFork) xattr has neither a dstream nor data extents.  Do
    # not invent an empty data stream for it: that would override the valid
    # uncompressed_size with zero.
    has_stream = info.dstream is not None or bool(extents)
    source = ExtentSource(volume, extents, size)
    return Entry(name=name, mode=info.mode, uid=info.uid, gid=info.gid,
                 times=times, xattrs=xattrs, data=source, bsd_flags=bsd,
                 internal_flags=internal, uncompressed_size=uncompressed,
                 has_stream=has_stream)


def entry_from_volume(volume, inode=ROOT_DIR_INO, name=''):
    """Convert a reader Volume subtree into writer Entry objects."""
    return _entry_from_volume(volume, inode, name)


def _host_times(st):
    birth = getattr(st, 'st_birthtime_ns', None)
    if birth is None:
        birth = st.st_ctime_ns
    return (int(birth), int(st.st_mtime_ns), int(st.st_ctime_ns), int(st.st_atime_ns))


def _host_xattrs(path):
    if not hasattr(os, 'listxattr') or not hasattr(os, 'getxattr'):
        return {}
    try:
        names = os.listxattr(path)
    except OSError:
        return {}
    out = {}
    for name in names:
        if name.startswith(('security.', 'system.', 'trusted.')):
            continue
        try:
            out[name] = os.getxattr(path, name)
        except OSError:
            continue
    return out


def _host_entry(path, name, rel, mode_for, uid, gid, with_xattrs):
    st = os.lstat(path)
    times = _host_times(st)
    owner = getattr(st, 'st_uid', 0) if uid is None else uid
    group = getattr(st, 'st_gid', 0) if gid is None else gid
    if stat.S_ISLNK(st.st_mode):
        target = os.readlink(path)
        if isinstance(target, str):
            target = os.fsencode(target)
        return Entry(name=name, mode=S_IFLNK | 0o777, uid=owner, gid=group,
                     times=times, data=target)
    is_dir = stat.S_ISDIR(st.st_mode)
    if mode_for is not None:
        perms = mode_for(rel, st, is_dir)
    elif os.name == 'posix':
        perms = stat.S_IMODE(st.st_mode) or (0o755 if is_dir else 0o644)
    else:
        perms = 0o755 if is_dir else 0o644
    perms &= 0o7777
    xattrs = _host_xattrs(path) if with_xattrs else {}
    if is_dir:
        children = []
        with os.scandir(path) as entries:
            for de in sorted(entries, key=lambda d: d.name):
                child = de.name if not rel else rel + '/' + de.name
                children.append(_host_entry(de.path, de.name, child, mode_for,
                                            uid, gid, with_xattrs))
        return Entry(name=name, mode=S_IFDIR | perms, uid=owner, gid=group,
                     times=times, xattrs=xattrs, children=children)
    if not stat.S_ISREG(st.st_mode):
        raise APFSWriteError('cannot store special file %r' % path)
    with open(path, 'rb') as f:
        data = f.read()
    return Entry(name=name, mode=S_IFREG | perms, uid=owner, gid=group,
                 times=times, xattrs=xattrs, data=data)


def entry_from_directory(path, name='', mode_for=None, uid=None, gid=None,
                         xattrs=True):
    """Convert a host directory tree into Entry objects for create_container.

    `mode_for(relpath, stat_result, is_dir)` returns permission bits; `relpath`
    uses '/'.  The default takes the source mode on POSIX and 0755/0644 on
    Windows.  Files are read into memory (the images this builds are small),
    symlinks stay symlinks, and xattrs are copied where the host exposes them.
    """
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise APFSWriteError('%r is not a directory' % path)
    perms = mode_for('', st, True) if mode_for is not None else 0o755
    owner = getattr(st, 'st_uid', 0) if uid is None else uid
    group = getattr(st, 'st_gid', 0) if gid is None else gid
    children = []
    with os.scandir(path) as entries:
        for de in sorted(entries, key=lambda d: d.name):
            children.append(_host_entry(de.path, de.name, de.name, mode_for,
                                        uid, gid, xattrs))
    return Entry(name=name, mode=S_IFDIR | (perms & 0o7777), uid=owner, gid=group,
                 times=_host_times(st), xattrs=_host_xattrs(path) if xattrs else {},
                 children=children)


def create_container(target, size_bytes=0, volume=None, volumes=None,
                     block_size=BLOCK_SIZE, uuid=None, timestamp=None):
    """Write a single-checkpoint APFS container to `target`.

    `target` is a path or a writable file object.  `size_bytes` of zero sizes
    the image to fit its contents with headroom.  Either pass one `VolumeSpec`
    as `volume` or a list as `volumes`.
    """
    if volumes is None:
        volumes = [volume] if volume is not None else [VolumeSpec()]
    if not volumes:
        raise APFSWriteError('at least one volume is required')
    if len(volumes) > 100:
        raise APFSWriteError('APFS allows at most 100 volumes')
    stamp = DEFAULT_TIMESTAMP if timestamp is None else int(timestamp)
    builder = _Builder(block_size, uuid, stamp)
    for spec in volumes:
        builder.add_volume(spec)

    # File-system tree nodes past each volume's reserved oid range are numbered
    # after every volume's reservation.
    overflow = _volume_oid(len(builder.vols))
    for v in builder.vols:
        v.fs_tree_overflow_oid = overflow
        if v.fs_tree_nodes > VOL_RESERVED_NODE_OIDS:
            overflow += v.fs_tree_nodes - VOL_RESERVED_NODE_OIDS

    if not size_bytes:
        payload = sum(v.fs_tree_nodes + v.extentref_nodes + v.omap_nodes +
                      v.file_data_blocks for v in builder.vols)
        need_blocks = payload + payload // 8 + 2048
        size_bytes = max(need_blocks * block_size, MIN_CONTAINER_BYTES)
    size_bytes = int(size_bytes) - (int(size_bytes) % block_size)
    if size_bytes < MIN_CONTAINER_BYTES:
        raise APFSWriteError('container is too small')
    builder.main_block_count = size_bytes // block_size
    builder.block_count = builder.main_block_count
    if len(builder.vols) > builder._max_volumes():
        raise APFSWriteError('%d volumes need a container of at least %d MiB'
                             % (len(builder.vols), len(builder.vols) * 512))

    builder.spaceman_geometry()
    builder.size_checkpoint_areas()
    builder.layout_fixed_blocks()
    builder.spaceman_placement()

    own = False
    fh = None
    if isinstance(target, (str, bytes, os.PathLike)):
        fh = open(target, 'w+b')
        own = True
        writer = util.BlockDevice(fh, block_size, writable=True)
    else:
        writer = util.BlockDevice(target, block_size, writable=True)
    try:
        builder.writer = writer
        builder.assemble()
        total = builder.main_block_count * block_size
        writer.write_at(total - 1, b'\0')
        if own:
            fh.truncate(total)
        writer.flush()
    finally:
        if own:
            fh.close()
    return size_bytes


def create_from_volume(target, volume, size_bytes=0, timestamp=None):
    """Rebuild an image from a reader Volume, preserving metadata and xattrs."""
    root = entry_from_volume(volume, ROOT_DIR_INO, '')
    spec = VolumeSpec(name=volume.name, uuid=volume.sb.uuid,
                      role=volume.role, case_sensitive=True, root=root)
    if timestamp is None:
        timestamp = volume.sb.last_mod_time or DEFAULT_TIMESTAMP
    return create_container(target, size_bytes=size_bytes, volume=spec,
                            uuid=volume.container.nx.uuid, timestamp=timestamp)
