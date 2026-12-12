"""APFS reader: mount a container, walk a volume's catalog, read files (including decmpfs-compressed ones)
and extract a tree.

    with reader.open_image('ramdisk.dmg') as container:
        vol = container.volume()
        data = vol.read_path('/usr/local/bin/restored_external')
        vol.extract('C:/temp/root')

The container is resolved the way a kernel does it: find the newest checkpoint superblock, read the
container object map, resolve each volume superblock, then read the volume's objects through its own
object map. Snapshots are read by mounting their physical volume superblocks.

Encrypted volumes (FileVault, iOS Data) cannot be read: the metadata is encrypted and this module has no
keybag. `VolumeEncrypted` is raised rather than returning garbage.
"""
import bisect
import os
import re
import struct
import tarfile
import tempfile
import time

from . import btree, dmg, structs, util, xfields, decmpfs
from .errors import APFSError

S_IFMT = 0o170000
S_IFDIR = 0o040000
S_IFREG = 0o100000
S_IFLNK = 0o120000
S_IFIFO = 0o010000
S_IFCHR = 0o020000
S_IFBLK = 0o060000
S_IFSOCK = 0o140000

XATTR_DECMPFS = 'com.apple.decmpfs'
XATTR_RSRC = 'com.apple.ResourceFork'
XATTR_SYMLINK = 'com.apple.fs.symlink'

_MAC_EPOCH = 0
_WINDOWS_BAD = re.compile(r'[<>:"|?*\x00-\x1f]')


class VolumeEncrypted(APFSError):
    pass


class ObjectMap:
    """One object map: every (oid, xid) -> physical address mapping, with lookup by newest xid."""

    def __init__(self, read_block, paddr, block_size, tree_xid):
        self.read_block = read_block
        self.block_size = block_size
        block = read_block(paddr)
        if not util.verify_block(block):
            raise APFSError("object map at block %d has a bad checksum" % paddr)
        self.omap = structs.Omap(block)
        self.xid = tree_xid
        self._by_oid = {}
        self._load()

    def _load(self):
        tree = btree.Tree(self.read_block, self.omap.tree_oid, self.xid, self.block_size)
        for key, val in tree.entries():
            if len(key) < 16 or len(val) < 16:
                continue
            oid, xid = structs.omap_key(key)
            flags, size, paddr = structs.omap_val(val)
            self._by_oid.setdefault(oid, []).append((xid, flags, size, paddr))
        for entries in self._by_oid.values():
            entries.sort()

    def lookup(self, oid, max_xid):
        entries = self._by_oid.get(oid)
        if not entries:
            return None
        xids = [e[0] for e in entries]
        index = bisect.bisect_right(xids, max_xid) - 1
        if index < 0:
            return None
        xid, flags, size, paddr = entries[index]
        if flags & 0x1:                 # OMAP_VAL_DELETED
            return None
        return paddr

    def __len__(self):
        return len(self._by_oid)


class FileInfo:
    __slots__ = ('inode', 'parent', 'name', 'mode', 'uid', 'gid', 'size',
                 'create_time', 'mod_time', 'change_time', 'access_time',
                 'bsd_flags', 'nlink', 'internal_flags', 'uncompressed_size',
                 'dstream', 'xfields')

    def __init__(self, inode, parent, name, record, xf):
        self.inode = inode
        self.parent = parent
        self.name = name
        self.mode = record['mode']
        self.uid = record['owner']
        self.gid = record['group']
        # A compressed inode has no data stream; its logical size lives in the
        # uncompressed-size field, marked valid by INODE_HAS_UNCOMPRESSED_SIZE.
        # Otherwise the data stream's size is authoritative.
        stream = xf.get(xfields.INO_DSTREAM)
        if record['internal_flags'] & structs.INODE_HAS_UNCOMPRESSED_SIZE:
            self.size = record['uncompressed_size']
        else:
            self.size = stream['size'] if stream is not None else record['uncompressed_size']
        self.create_time = record['create_time']
        self.mod_time = record['mod_time']
        self.change_time = record['change_time']
        self.access_time = record['access_time']
        self.bsd_flags = record['bsd_flags']
        self.nlink = record['nlink']
        self.internal_flags = record['internal_flags']
        self.uncompressed_size = record['uncompressed_size']
        self.xfields = xf
        self.dstream = stream

    @property
    def kind(self):
        return self.mode & S_IFMT

    @property
    def is_dir(self):
        return self.kind == S_IFDIR

    @property
    def is_file(self):
        return self.kind == S_IFREG

    @property
    def is_symlink(self):
        return self.kind == S_IFLNK

    @property
    def private_id(self):
        return self.xfields.get('private_id', self.inode)

    def __repr__(self):
        return 'FileInfo(%d, %r, mode=0o%o)' % (self.inode, self.name, self.mode)


class _ExtentReader:
    """Sequential file object over APFS file extents; holes read as zeros.

    Used by write_tar so multi-gigabyte data forks (the dyld shared cache) are
    copied in chunks instead of being materialised as one bytes object.
    """

    def __init__(self, volume, extents, size):
        self.volume = volume
        self.extents = sorted(extents, key=lambda e: e['logical'])
        self.size = int(size)
        self.pos = 0
        self.index = 0

    def readable(self):
        return True

    def seekable(self):
        return False

    def read(self, size=-1):
        if size is None or size < 0:
            size = self.size - self.pos
        size = min(size, self.size - self.pos)
        if size <= 0:
            return b''
        out = bytearray(size)
        end = self.pos + size
        i = self.index
        n = len(self.extents)
        # Advance over extents that end before the current position, but keep
        # the cursor on the extent containing it: a read may end mid-extent.
        while i < n:
            ext = self.extents[i]
            if ext['logical'] + ext['length'] > self.pos:
                break
            i += 1
        self.index = i
        j = i
        while j < n:
            ext = self.extents[j]
            logical = ext['logical']
            length = ext['length']
            if logical >= end:
                break
            if ext['flags'] & structs.FILE_EXTENT_PREALLOCATED:
                j += 1
                continue
            start = max(self.pos, logical)
            stop = min(end, logical + length)
            if stop > start:
                physical = ext['phys_block'] * self.volume.block_size + (start - logical)
                out[start - self.pos:stop - self.pos] = self.volume.container.read_at(
                    physical, stop - start)
            j += 1
        self.pos = end
        return bytes(out)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class DirEntry:
    __slots__ = ('name', 'inode', 'flags')

    def __init__(self, name, inode, flags):
        self.name = name
        self.inode = inode
        self.flags = flags


class Snapshot:
    def __init__(self, name, xid, sblock_oid):
        self.name = name
        self.xid = xid
        self.sblock_oid = sblock_oid

    def __repr__(self):
        return 'Snapshot(%r, xid=%d)' % (self.name, self.xid)


def _decode(raw):
    return raw.decode('utf-8', 'surrogateescape')


def _xattr_name(key):
    length = struct.unpack_from('<H', key, 8)[0]
    raw = bytes(key[10:10 + length])
    return _decode(raw.split(b'\0', 1)[0])


def _drec_name(key, hashed):
    """Directory-entry key: `hdr + u32 name_len_and_hash + name` on hashed volumes, else `hdr + u16 name_len`."""
    body = key[8:]
    if hashed:
        if len(body) >= 4:
            name_len = struct.unpack_from('<I', body, 0)[0] & 0x3FF
            if name_len and 4 + name_len <= len(body):
                return _decode(bytes(body[4:4 + name_len]).split(b'\0', 1)[0])
        return ''
    if len(body) >= 2:
        name_len = struct.unpack_from('<H', body, 0)[0]
        if 2 + name_len <= len(body):
            return _decode(bytes(body[2:2 + name_len]).split(b'\0', 1)[0])
    return ''


def _key_filename(key):
    raw = bytes(key[8:])
    if len(raw) >= 4:
        length = struct.unpack_from('<I', raw, 0)[0] & 0x3FF
        if length and 4 + length == len(raw):
            return _decode(raw[4:4 + length].split(b'\0', 1)[0])
    if len(raw) >= 2:
        length = struct.unpack_from('<H', raw, 0)[0]
        return _decode(raw[2:2 + length].split(b'\0', 1)[0])
    return ''


class Catalog:
    """Everything in a volume's catalog tree, indexed for directory walks and file reads.

    One pass builds: inode records, directory entries per parent, extended attributes per inode and
    file extents per object id. That is enough to rebuild the tree without a second traversal.
    """

    def __init__(self, read_block, root_oid, xid, block_size, resolve, hashed_drec=False):
        self.inodes = {}
        self.drecs = {}
        self.xattrs = {}
        self.extents = {}
        self.snap_metadata = {}
        self.hashed_drec = hashed_drec
        tree = btree.Tree(read_block, root_oid, xid, block_size, resolve)
        for key, val in tree.entries():
            if len(key) < 8:
                continue
            rtype, oid = structs.catalog_key(key)
            try:
                if rtype == structs.TYPE_INODE:
                    rec = structs.parse_inode_val(val)
                    xf = dict(xfields.parse(rec['xfields']))
                    if xfields.INO_DSTREAM in xf:
                        try:
                            xf[xfields.INO_DSTREAM] = xfields.dstream(xf[xfields.INO_DSTREAM])
                        except ValueError:
                            del xf[xfields.INO_DSTREAM]
                    name = _key_filename(key)
                    if not name and xfields.INO_NAME in xf:
                        name = _decode(xf[xfields.INO_NAME].split(b'\0', 1)[0])
                    info = FileInfo(oid, rec['parent_id'], name, rec, xf)
                    info.xfields['private_id'] = rec['private_id']
                    self.inodes[oid] = info
                elif rtype == structs.TYPE_DIR_REC:
                    rec = structs.parse_drec_val(val)
                    self.drecs.setdefault(oid, []).append(
                        DirEntry(_drec_name(key, self.hashed_drec), rec['file_id'], rec['flags']))
                elif rtype == structs.TYPE_XATTR:
                    name = _xattr_name(key)
                    flags, length = struct.unpack_from('<HH', val, 0)
                    data = bytes(val[4:4 + length])
                    entry = {'flags': flags, 'data': data}
                    if flags & structs.XATTR_DATA_STREAM and len(data) >= 48:
                        obj_id, dsize = struct.unpack_from('<QQ', data, 0)
                        entry['stream_id'] = obj_id
                        entry['stream_size'] = dsize
                    self.xattrs.setdefault(oid, {})[name] = entry
                elif rtype == structs.TYPE_FILE_EXTENT:
                    logical = struct.unpack_from('<Q', key, 8)[0]
                    rec = structs.parse_file_extent_val(val)
                    rec['logical'] = logical
                    self.extents.setdefault(oid, []).append(rec)
            except (struct.error, ValueError):
                continue                     # one malformed record does not sink the tree
        for entries in self.extents.values():
            entries.sort(key=lambda e: e['logical'])
        for entries in self.drecs.values():
            entries.sort(key=lambda e: e.name)

    def stat(self, inode):
        return self.inodes.get(inode)

    def list(self, inode):
        return self.drecs.get(inode, [])


class Volume:
    """A volume: its superblock, object map, catalog, file-extent tree and snapshots."""

    def __init__(self, container, superblock, xid=None, block=None):
        self.container = container
        self.sb = superblock
        self.block_size = container.block_size
        self.xid = xid if xid is not None else superblock.obj.xid
        self.block = block
        self._omap = None
        self._catalog = None
        self._snapshots = None
        self._fext_loaded = False

    # -- volume properties -------------------------------------------------

    @property
    def name(self):
        return self.sb.name

    @property
    def uuid(self):
        return util.format_uuid(self.sb.uuid)

    @property
    def role(self):
        return self.sb.role

    @property
    def is_encrypted(self):
        return not (self.sb.fs_flags & 0x1)      # APFS_FS_UNENCRYPTED

    def __repr__(self):
        return 'Volume(%r, uuid=%s, xid=%d)' % (self.name, self.uuid, self.xid)

    # -- object graph ------------------------------------------------------

    def _read_block(self, paddr):
        return self.container.read_block(paddr)

    @property
    def omap(self):
        if self._omap is None:
            block = self._read_block(self.sb.omap_oid)
            if not util.verify_block(block):
                raise APFSError("volume object map at block %d has a bad checksum" % self.sb.omap_oid)
            self._omap = self.container.make_omap(self.sb.omap_oid, self.xid)
        return self._omap

    def _resolve(self, oid, xid):
        return self.omap.lookup(oid, xid)

    @property
    def catalog(self):
        if self._catalog is None:
            if self.is_encrypted:
                raise VolumeEncrypted("volume %r is encrypted; no keybag in this reader" % self.name)
            self._catalog = Catalog(self._read_block, self.sb.root_tree_oid, self.xid,
                                    self.block_size, self._resolve,
                                    bool(self.sb.incompatible_features & 0x09))
            self._load_fext_tree()
        return self._catalog

    def _load_fext_tree(self):
        if self._fext_loaded or not self.sb.fext_tree_oid:
            return
        self._fext_loaded = True
        try:
            tree = btree.Tree(self._read_block, self.sb.fext_tree_oid, self.xid, self.block_size)
            for key, val in tree.entries():
                if len(key) < 16:
                    continue
                private_id = struct.unpack_from('<Q', key, 0)[0] & structs.OBJ_ID_MASK
                logical = struct.unpack_from('<Q', key, 8)[0]
                rec = structs.parse_file_extent_val(val)
                rec['logical'] = logical
                self._catalog.extents.setdefault(private_id, []).append(rec)
            for entries in self._catalog.extents.values():
                entries.sort(key=lambda e: e['logical'])
        except (APFSError, struct.error, btree.BTreeError):
            # A fext tree that cannot be read is not fatal for unsealed volumes; catalog extents cover them.
            self._fext_loaded = False

    # -- snapshots ---------------------------------------------------------

    def snapshots(self):
        if self._snapshots is not None:
            return self._snapshots
        self._snapshots = []
        if not self.sb.snap_meta_tree_oid:
            return self._snapshots
        try:
            tree = btree.Tree(self._read_block, self.sb.snap_meta_tree_oid, self.xid, self.block_size)
            for key, val in tree.entries():
                if len(key) < 8 or len(val) < 0x32:
                    continue
                rtype, snap_xid = structs.catalog_key(key)
                if rtype != structs.TYPE_SNAP_METADATA:
                    continue
                sblock_oid = struct.unpack_from('<Q', val, 8)[0]
                name_len = struct.unpack_from('<H', val, 0x30)[0]
                name = _decode(bytes(val[0x32:0x32 + name_len]).split(b'\0', 1)[0])
                self._snapshots.append(Snapshot(name, snap_xid, sblock_oid))
        except (APFSError, struct.error, btree.BTreeError):
            self._snapshots = []
        return self._snapshots

    def at_snapshot(self, snapshot):
        """A Volume view mounted on a snapshot's physical volume superblock."""
        block = self._read_block(snapshot.sblock_oid)
        if not util.verify_block(block):
            raise APFSError("snapshot superblock at block %d has a bad checksum" % snapshot.sblock_oid)
        sb = structs.VolumeSuper(block)
        if not sb.is_valid():
            raise APFSError("snapshot superblock at block %d has no APFS magic" % snapshot.sblock_oid)
        return Volume(self.container, sb, sb.obj.xid, snapshot.sblock_oid)

    # -- directory and xattr access ---------------------------------------

    def stat(self, inode):
        return self.catalog.inodes.get(inode)

    def list_dir(self, inode):
        return self.catalog.list(inode)

    def lookup(self, path):
        """Resolve an absolute or relative slash path to an inode number (2 is the root)."""
        parts = [p for p in path.replace('\\', '/').split('/') if p and p != '.']
        inode = structs.ROOT_DIR_INO
        for part in parts:
            if part == '..':
                info = self.stat(inode)
                inode = info.parent if info else structs.ROOT_DIR_INO
                continue
            for entry in self.catalog.list(inode):
                if entry.name == part:
                    inode = entry.inode
                    break
            else:
                return None
        return inode

    def xattr(self, inode, name):
        """The raw bytes of one extended attribute, following data-stream attributes when needed."""
        record = self.catalog.xattrs.get(inode, {}).get(name)
        if record is None:
            return None
        if record['flags'] & structs.XATTR_DATA_STREAM:
            stream_id = record.get('stream_id')
            size = record.get('stream_size', 0)
            if stream_id is None:
                return b''
            return self.read_extents(stream_id, size)
        return record['data']

    def list_xattrs(self, inode):
        return sorted(self.catalog.xattrs.get(inode, {}))

    # -- file data ---------------------------------------------------------

    def read_extents(self, obj_id, size):
        """Read `size` bytes starting at logical zero from the extents of `obj_id`."""
        extents = self.catalog.extents.get(obj_id, [])
        out = bytearray(size)
        written = 0
        for ext in extents:
            logical = ext['logical']
            if logical >= size:
                continue
            if ext['flags'] & structs.FILE_EXTENT_PREALLOCATED:
                continue
            length = min(ext['length'], size - logical)
            if length <= 0:
                continue
            start = ext['phys_block'] * self.block_size
            chunk = self.container.read_at(start, length)
            out[logical:logical + length] = chunk
            written += length
        if written < size and size:
            # Holes are legal: sparse files read as zeros. A missing tail is not.
            info = self.stat(obj_id)
            if info is not None and info.dstream:
                declared = info.dstream.get('size', 0)
                if written < declared and not extents:
                    raise APFSError("object %d has no extents but declares %d bytes" % (obj_id, declared))
        return bytes(out)

    def read_inode(self, inode):
        """The data of a regular file, decompressing it when decmpfs is present."""
        info = self.stat(inode)
        if info is None:
            raise APFSError("inode %d is not in the catalog" % inode)
        compressed = self.xattr(inode, XATTR_DECMPFS)
        if compressed is not None:
            header = decmpfs.parse_header(compressed)
            if header is None:
                raise APFSError("inode %d has a com.apple.decmpfs attribute with no cmpf magic" % inode)
            resource = None
            if header[0] in decmpfs.RSRC_TYPES:
                resource = self.xattr(inode, XATTR_RSRC)
            return decmpfs.decompress(compressed, resource)

        if info.dstream:
            size = info.dstream['size']
        else:
            size = info.size
        extents = self.catalog.extents.get(info.xfields.get('private_id', inode))
        if not extents:
            extents = self.catalog.extents.get(inode)
        if not extents:
            return b''
        if not size:
            size = max(e['logical'] + e['length'] for e in extents)
        return self.read_extents(info.xfields.get('private_id', inode), size)

    def open_inode(self, inode):
        """A binary file object for a regular file, streaming uncompressed data on demand.

        Compressed files are decompressed up front (decmpfs needs the whole
        attribute), but large data forks are never loaded into memory.
        """
        info = self.stat(inode)
        if info is None:
            raise APFSError("inode %d is not in the catalog" % inode)
        if self.xattr(inode, XATTR_DECMPFS) is not None:
            import io
            return io.BytesIO(self.read_inode(inode))
        size = info.dstream['size'] if info.dstream else info.size
        obj = info.xfields.get('private_id', inode)
        extents = self.catalog.extents.get(obj)
        if not extents:
            extents = self.catalog.extents.get(inode, [])
        return _ExtentReader(self, extents, size)

    def read_path(self, path):
        inode = self.lookup(path)
        if inode is None:
            raise APFSError("no such path: %s" % path)
        info = self.stat(inode)
        if info is None:
            raise APFSError("inode %d for %s is missing" % (inode, path))
        if info.is_dir:
            raise APFSError("%s is a directory" % path)
        if info.is_symlink:
            target = (self.xattr(inode, XATTR_SYMLINK) or b'').split(b'\0', 1)[0]
            return target
        return self.read_inode(inode)

    # -- whole-tree operations --------------------------------------------

    def walk(self):
        """Yield (path, FileInfo) for every reachable entry, parents before children."""
        root = self.stat(structs.ROOT_DIR_INO)
        if root is None:
            raise APFSError("volume has no root inode")
        stack = [('', root)]
        seen_dirs = set()
        while stack:
            prefix, info = stack.pop()
            yield prefix or '/', info
            if not info.is_dir or info.inode in seen_dirs:
                continue
            seen_dirs.add(info.inode)
            for entry in reversed(self.catalog.list(info.inode)):
                child = self.stat(entry.inode)
                if child is None:
                    continue
                path = prefix + '/' + entry.name if prefix else entry.name
                child.name = entry.name
                child.parent = info.inode
                stack.append((path, child))

    def extract(self, dest, paths=None, progress=None, safe_names=True):
        """Extract the tree (or the given paths) under `dest`.

        Returns a manifest list with each entry's original path, local path, kind, mode and mtime, so a
        caller can rebuild a container with identical names even when the host filesystem cannot hold them.
        """
        wanted = [p.strip('/') for p in paths] if paths else None
        entries = []
        dirs = []
        count = 0
        for path, info in self.walk():
            rel = '' if path == '/' else path
            if wanted is not None and not any(rel == w or rel.startswith(w + '/') or w.startswith(rel + '/')
                                              for w in wanted):
                continue
            local = _local_name(rel) if safe_names else rel
            link = None
            if info.is_symlink:
                link = (self.xattr(info.inode, XATTR_SYMLINK) or b'').split(b'\0', 1)[0]
            entry = {
                'path': rel, 'local': local, 'kind': _kind_name(info),
                'mode': info.mode & 0o7777, 'mtime': info.mod_time / 1e9,
                'uid': info.uid, 'gid': info.gid,
            }
            if link is not None:
                entry['link'] = link.decode('utf-8', 'surrogateescape')
            elif info.kind in (S_IFCHR, S_IFBLK):
                rdev = info.xfields.get(xfields.INO_RDEV)
                if rdev and len(rdev) >= 4:
                    entry['rdev'] = struct.unpack_from('<I', rdev, 0)[0]
            entries.append(entry)
            target = os.path.join(dest, *local.split('/')) if local else dest
            if info.is_dir:
                os.makedirs(target, exist_ok=True)
                dirs.append((target, info))
            elif info.is_symlink:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                try:
                    os.symlink(link.decode('utf-8', 'surrogateescape'), target)
                except (OSError, NotImplementedError):
                    with open(target, 'wb') as fh:
                        fh.write(link)
            elif info.is_file:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                data = self.read_inode(info.inode)
                with open(target, 'wb') as fh:
                    fh.write(data)
                _chmod(target, info.mode)
            count += 1
            if progress:
                progress(count, rel)
        for target, info in reversed(dirs):
            _chmod(target, info.mode)
            _utime(target, info.mod_time)
        return entries

    def write_tar(self, fileobj, paths=None, prefix='', excludes=(), strip='',
                  progress=None):
        """Write the tree (or `paths`) as a tar stream to `fileobj`.

        `excludes` drops whole subtrees, `strip` removes a leading path from the
        stored names (the equivalent of `tar -C <dir>`), and regular-file data
        is streamed from the extents instead of being loaded whole.
        """
        wanted = [p.strip('/') for p in paths] if paths else None
        excluded = [p.strip('/') for p in excludes if p.strip('/')]
        strip = strip.strip('/')

        def selected(rel):
            if excluded and any(rel == e or rel.startswith(e + '/') for e in excluded):
                return False
            if wanted is None:
                return True
            return any(rel == w or rel.startswith(w + '/') or w.startswith(rel + '/')
                       for w in wanted)

        count = 0
        links = {}
        with tarfile.open(fileobj=fileobj, mode='w|',
                          format=tarfile.PAX_FORMAT) as tar:
            for path, info in self.walk():
                rel = '' if path == '/' else path
                if not selected(rel):
                    continue
                stored = rel
                if strip:
                    # ancestors and siblings of the stripped path are not part of the stream (tar -C semantics)
                    if not rel.startswith(strip + '/'):
                        continue
                    stored = rel[len(strip) + 1:]
                if not stored:
                    continue
                name = '/'.join(x for x in (prefix.strip('/'), stored) if x)
                tarinfo = tarfile.TarInfo(name)
                tarinfo.mode = info.mode & 0o7777
                tarinfo.mtime = int(info.mod_time / 1e9)
                tarinfo.uid = info.uid
                tarinfo.gid = info.gid
                if info.is_dir:
                    tarinfo.type = tarfile.DIRTYPE
                    tar.addfile(tarinfo)
                elif info.is_symlink:
                    tarinfo.type = tarfile.SYMTYPE
                    tarinfo.linkname = (self.xattr(info.inode, XATTR_SYMLINK) or b'').split(
                        b'\0', 1)[0].decode('utf-8', 'surrogateescape')
                    tar.addfile(tarinfo)
                elif info.is_file:
                    key = info.xfields.get('private_id', info.inode)
                    if info.nlink > 1 and key in links:
                        tarinfo.type = tarfile.LNKTYPE
                        tarinfo.linkname = links[key]
                        tar.addfile(tarinfo)
                    else:
                        with self.open_inode(info.inode) as data:
                            size = getattr(data, 'size', None)
                            tarinfo.size = info.size if size is None else size
                            tar.addfile(tarinfo, data)
                        if info.nlink > 1:
                            links[key] = name
                else:
                    self._tar_special(tar, tarinfo, info)
                count += 1
                if progress:
                    progress(count, rel)

    @staticmethod
    def _tar_special(tar, tarinfo, info):
        """Store FIFOs and device nodes; sockets have no tar representation and are skipped."""
        if info.kind == S_IFIFO:
            tarinfo.type = tarfile.FIFOTYPE
            tar.addfile(tarinfo)
        elif info.kind in (S_IFCHR, S_IFBLK):
            rdev = info.xfields.get(xfields.INO_RDEV)
            if not rdev or len(rdev) < 4:
                return
            dev = struct.unpack_from('<I', rdev, 0)[0]
            tarinfo.devmajor = (dev >> 24) & 0xFF
            tarinfo.devminor = dev & 0xFFFFFF
            tarinfo.type = tarfile.CHRTYPE if info.kind == S_IFCHR else tarfile.BLKTYPE
            tar.addfile(tarinfo)


def _kind_name(info):
    if info.is_dir:
        return 'dir'
    if info.is_symlink:
        return 'symlink'
    if info.is_file:
        return 'file'
    return 'other'


def _local_name(rel):
    parts = []
    for part in rel.split('/'):
        if not part:
            continue
        part = _WINDOWS_BAD.sub('_', part)
        if part in ('', '.', '..'):
            part = '_'
        parts.append(part)
    return '/'.join(parts)


def _chmod(path, mode):
    try:
        os.chmod(path, mode & 0o7777)
    except OSError:
        pass


def _utime(path, ns):
    try:
        seconds = ns / 1e9
        os.utime(path, (seconds, seconds))
    except (OSError, OverflowError, ValueError):
        pass


class Container:
    """An APFS container: the newest checkpoint, the container object map and its volumes."""

    def __init__(self, source, block_size=None, checkpoint_xid=None):
        if isinstance(source, util.BlockDevice):
            self.device = source
        else:
            self.device = util.BlockDevice(source, block_size or structs.BLOCK_SIZE)
        self.dmg = None
        self.size = self.device.size
        first = self.device.read(0)
        self.nx = structs.NXSuper(first)
        if not self.nx.is_valid():
            raise APFSError("not an APFS container (no NXSB magic)")
        self.block_size = self.nx.block_size
        if self.block_size != self.device.block_size:
            if isinstance(source, util.BlockDevice):
                # Re-view the caller's handle at the size the superblock declares.
                self.device = util.BlockDevice(source._fh, self.block_size)
            else:
                self.device = util.BlockDevice(source, self.block_size)
        self.checkpoint_xid = checkpoint_xid
        self.nx = self._newest_superblock(checkpoint_xid)
        self._omaps = {}
        self._volumes = None

    def read_block(self, paddr):
        if paddr < 0 or paddr >= self.device.block_count:
            raise APFSError("block %d is outside the container" % paddr)
        return self.device.read(paddr)

    def read_at(self, offset, size):
        return self.device.read_at(offset, size)

    def _newest_superblock(self, wanted_xid=None):
        nx = self.nx
        best = None
        best_xid = 0
        start = nx.xp_desc_base
        count = nx.xp_desc_blocks
        if not count:
            return nx
        for paddr in range(start, start + count):
            try:
                block = self.device.read(paddr)
            except EOFError:
                break
            if len(block) < structs.OBJ_SIZE + 0x20:
                continue
            if block[0x20:0x24] != b'NXSB':
                continue
            if not util.verify_block(block):
                continue
            candidate = structs.NXSuper(block)
            if wanted_xid is not None:
                if candidate.obj.xid == wanted_xid:
                    return candidate
                continue
            if candidate.obj.xid >= best_xid:
                best = candidate
                best_xid = candidate.obj.xid
        return best or nx

    def make_omap(self, paddr, xid):
        key = (paddr, xid)
        if key not in self._omaps:
            self._omaps[key] = ObjectMap(self.read_block, paddr, self.block_size, xid)
        return self._omaps[key]

    @property
    def omap(self):
        return self.make_omap(self.nx.omap_oid, self.nx.obj.xid)

    def volumes(self):
        if self._volumes is None:
            self._volumes = []
            omap = self.omap
            for fs_oid in self.nx.fs_oids[:self.nx.max_file_systems]:
                if not fs_oid:
                    continue
                paddr = omap.lookup(fs_oid, self.nx.obj.xid)
                if paddr is None:
                    continue
                try:
                    block = self.read_block(paddr)
                    sb = structs.VolumeSuper(block)
                except (APFSError, EOFError):
                    continue
                if sb.is_valid():
                    self._volumes.append(Volume(self, sb, sb.obj.xid, paddr))
        return self._volumes

    def volume(self, index=0):
        volumes = self.volumes()
        if not volumes:
            raise APFSError("container has no APFS volumes")
        return volumes[index]

    def volume_named(self, name):
        for vol in self.volumes():
            if vol.name == name:
                return vol
        return None

    def close(self):
        self.device.close()
        if self.dmg is not None:
            self.dmg.close()
            self.dmg = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def open_image(source):
    """Open an APFS container from a raw image path, a bytes buffer, or a UDIF (.dmg) path.

    DMGs are read in place through a seekable partition view; nothing is extracted to disk.
    """
    if isinstance(source, (str, bytes, os.PathLike)) and not isinstance(source, (bytes, bytearray, memoryview)):
        if dmg.is_dmg(source):
            image = dmg.DMG(source)
            try:
                part = image.open_partition(image.apfs_partition(), seekable=True)
                container = Container(util.BlockDevice(part, structs.BLOCK_SIZE))
            except Exception:
                image.close()
                raise
            container.dmg = image
            return container
        return Container(source)
    if isinstance(source, (bytes, bytearray, memoryview)):
        return Container(bytes(source))
    return Container(source)


def is_apfs(source):
    """True if `source` (path or bytes) is a raw APFS container or a DMG holding one."""
    try:
        if isinstance(source, (str, bytes, os.PathLike)) and not isinstance(source, (bytes, bytearray, memoryview)):
            if dmg.is_dmg(source):
                with dementia_guard(source) as matches:
                    return bool(matches)
        if isinstance(source, (bytes, bytearray, memoryview)):
            return bytes(source[0x20:0x24]) == b'NXSB'
        with open(source, 'rb') as fh:
            fh.seek(0x20)
            return fh.read(4) == b'NXSB'
    except (OSError, dmg.DMGError):
        return False


class dementia_guard:
    """Context manager placeholder used by is_apfs to keep the DMG instance closed."""

    def __init__(self, path):
        self.path = path
        self.image = None

    def __enter__(self):
        try:
            self.image = dmg.DMG(self.path)
            part = self.image.open_partition(self.image.apfs_partition(), seekable=True)
            part.seek(0x20)
            return part.read(4) == b'NXSB'
        except (OSError, dmg.DMGError):
            return False

    def __exit__(self, *exc):
        if self.image is not None:
            self.image.close()
        return False
