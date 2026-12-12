"""UDIF (`.dmg`) reader: the flattened disk image Apple ships every restore image in.

A DMG is a big-endian 512-byte `koly` footer at EOF, an XML plist holding one `blkx` entry per partition, and
a data fork of compressed chunks. Each `mish` block describes a partition; its chunk table says where each
512-byte run of the partition lives in the data fork and how it is compressed:

    0x00000000 zero fill          0x80000005 zlib
    0x00000001 stored             0x80000006 bzip2
    0x00000002 ignored (sparse)   0x80000007 LZFSE
    0x80000004 ADC                0x80000008 LZMA (xz or lzma-alone)

`DMG.open_partition()` returns a sequential reader over one partition, which is what the native APFS path
feeds into `reader.Container`. Nothing here is macOS-specific.
"""
import bisect
import bz2
import io
import lzma
import os
import plistlib
import struct
import zlib

from . import lzfse
from .errors import APFSError

SECTOR = 512
FOOTER_SIZE = 512
MAGIC = b'koly'
ENCRYPTED_MAGIC = b'encrcdsa'
MISH_MAGIC = b'mish'
MISH_CHUNK_TABLE = 204
MAX_CHUNK = 64 << 20

TYPE_ZERO = 0x00000000
TYPE_RAW = 0x00000001
TYPE_IGNORED = 0x00000002
TYPE_ADC = 0x80000004
TYPE_ZLIB = 0x80000005
TYPE_BZIP2 = 0x80000006
TYPE_LZFSE = 0x80000007
TYPE_LZMA = 0x80000008
TYPE_COMMENT = 0x7FFFFFFE
TYPE_LAST = 0xFFFFFFFF


class DMGError(APFSError):
    pass


class DMGEncrypted(DMGError):
    pass


class Chunk:
    __slots__ = ('type', 'disk_offset', 'disk_length', 'compressed_offset', 'compressed_length')

    def __init__(self, kind, disk_offset, disk_length, compressed_offset, compressed_length):
        self.type = kind
        self.disk_offset = disk_offset
        self.disk_length = disk_length
        self.compressed_offset = compressed_offset
        self.compressed_length = compressed_length


class Partition:
    """One `blkx` entry: a named range of the disk image and the chunks that reconstruct it."""

    def __init__(self, name, start_sector, sector_count, data_offset, chunks):
        self.name = name
        self.start_sector = start_sector
        self.sector_count = sector_count
        self.data_offset = data_offset
        self.chunks = chunks

    @property
    def size(self):
        return self.sector_count * SECTOR

    def __repr__(self):
        return "Partition(%r, %d sectors)" % (self.name, self.sector_count)


def is_dmg(path):
    """True if the file ends with a `koly` footer."""
    try:
        with open(path, 'rb') as f:
            f.seek(-FOOTER_SIZE, os.SEEK_END)
            return f.read(4) == MAGIC
    except (OSError, ValueError):
        return False


def _decode_chunk(kind, data, expected):
    """Decode one compressed chunk and enforce its declared output length."""
    if kind == TYPE_RAW:
        out = data
    elif kind == TYPE_ADC:
        out = _adc(data)
    elif kind == TYPE_ZLIB:
        try:
            out = zlib.decompress(data)
        except zlib.error as exc:
            raise DMGError("zlib chunk does not decode: %s" % exc)
    elif kind == TYPE_BZIP2:
        try:
            out = bz2.decompress(data)
        except (OSError, ValueError) as exc:
            raise DMGError("bzip2 chunk does not decode: %s" % exc)
    elif kind == TYPE_LZFSE:
        out = lzfse.decompress(data, expected)
    elif kind == TYPE_LZMA:
        try:
            out = lzma.decompress(data)          # FORMAT_AUTO covers xz and lzma-alone
        except lzma.LZMAError as exc:
            raise DMGError("LZMA chunk does not decode: %s" % exc)
    else:
        raise DMGError("unsupported DMG chunk type 0x%08x" % kind)
    if len(out) != expected:
        raise DMGError("chunk type 0x%08x decoded to %d bytes, expected %d" % (kind, len(out), expected))
    return out


def _adc(src):
    """Apple Data Compression: control byte, then a literal run or an LZ back-reference."""
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        ctl = src[i]
        i += 1
        if ctl & 0x80:
            length = (ctl & 0x7F) + 1
            if i + length > n:
                raise DMGError("truncated ADC literal run")
            out += src[i:i + length]
            i += length
            continue
        if ctl & 0x40:
            if i + 2 > n:
                raise DMGError("truncated ADC back-reference")
            length = ctl - 0x3C
            distance = (src[i] << 8 | src[i + 1]) + 1
            i += 2
        else:
            if i + 1 > n:
                raise DMGError("truncated ADC back-reference")
            length = ((ctl >> 2) & 0xF) + 3
            distance = ((ctl & 3) << 8 | src[i]) + 1
            i += 1
        if distance > len(out):
            raise DMGError("ADC back-reference distance %d exceeds the %d decoded bytes" % (distance, len(out)))
        start = len(out) - distance
        for _ in range(length):
            out.append(out[start])
            start += 1
    return bytes(out)


class _SeekablePartitionReader(io.RawIOBase):
    """Random-access reader over a partition: chunks are indexed by disk offset and decoded on demand."""

    def __init__(self, dmg, partition):
        self._dmg = dmg
        self._part = partition
        # Chunk offsets are absolute disk offsets; reads are partition-relative.
        base = partition.start_sector * SECTOR
        self._starts = [c.disk_offset - base for c in partition.chunks]
        self._pos = 0
        self._cached_index = -1
        self._cached = b''

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=0):
        if whence == 0:
            pos = offset
        elif whence == 1:
            pos = self._pos + offset
        elif whence == 2:
            pos = self._part.size + offset
        else:
            raise ValueError("bad whence %r" % (whence,))
        if pos < 0:
            raise ValueError("negative seek position")
        self._pos = pos
        return pos

    def _chunk(self, index):
        if index != self._cached_index:
            chunk = self._part.chunks[index]
            if chunk.type in (TYPE_ZERO, TYPE_IGNORED):
                self._cached = b'\0' * chunk.disk_length
            else:
                self._cached = self._dmg._decode(chunk)
            self._cached_index = index
        return self._cached

    def read(self, size=-1):
        if size is None or size < 0:
            size = self._part.size - self._pos
        size = min(size, max(0, self._part.size - self._pos))
        out = bytearray()
        while size > 0:
            index = bisect.bisect_right(self._starts, self._pos) - 1
            if index < 0:
                break
            chunk = self._part.chunks[index]
            offset = self._pos - self._starts[index]
            if offset >= chunk.disk_length:
                break                       # a gap between chunks; the image has no data there
            data = self._chunk(index)
            take = min(size, chunk.disk_length - offset)
            out += data[offset:offset + take]
            self._pos += take
            size -= take
            if take == 0:
                break
        return bytes(out)


class _PartitionReader(io.RawIOBase):
    """Sequential reader over a partition, decompressing one chunk at a time."""

    def __init__(self, dmg, partition):
        self._dmg = dmg
        self._part = partition
        self._index = 0
        self._buffer = b''
        self._offset = 0

    def readable(self):
        return True

    def _fill(self):
        while not self._buffer and self._index < len(self._part.chunks):
            chunk = self._part.chunks[self._index]
            self._index += 1
            if chunk.type in (TYPE_ZERO, TYPE_IGNORED):
                self._buffer = b'\0' * chunk.disk_length
            else:
                self._buffer = self._dmg._decode(chunk)
            self._offset = 0

    def readinto(self, target):
        if not self._buffer:
            self._fill()
        if not self._buffer:
            return 0
        take = min(len(target), len(self._buffer))
        target[:take] = self._buffer[:take]
        self._buffer = self._buffer[take:]
        return take

    def read(self, size=-1):
        if size is None or size < 0:
            parts = []
            while True:
                if not self._buffer:
                    self._fill()
                if not self._buffer:
                    break
                parts.append(self._buffer)
                self._buffer = b''
            return b''.join(parts)
        out = bytearray()
        while len(out) < size:
            if not self._buffer:
                self._fill()
            if not self._buffer:
                break
            take = min(size - len(out), len(self._buffer))
            out += self._buffer[:take]
            self._buffer = self._buffer[take:]
        return bytes(out)


class DMG:
    """A flattened UDIF image. Open it, pick a partition, stream its sectors."""

    def __init__(self, source):
        self._owns = isinstance(source, (str, bytes, os.PathLike))
        self._fh = open(source, 'rb') if self._owns else source
        try:
            self._load()
        except Exception:
            if self._owns:
                self._fh.close()
            raise

    def _load(self):
        self._fh.seek(0, os.SEEK_END)
        self.size = self._fh.tell()
        if self.size < FOOTER_SIZE:
            raise DMGError("file is smaller than a DMG footer")
        self._fh.seek(0, os.SEEK_SET)
        if self._fh.read(8) == ENCRYPTED_MAGIC:
            raise DMGEncrypted("this DMG is encrypted; write a decrypted image first (ipsw fw dmg)")
        self._fh.seek(-FOOTER_SIZE, os.SEEK_END)
        footer = self._fh.read(FOOTER_SIZE)
        if footer[:4] != MAGIC:
            raise DMGError("not a flattened DMG (no koly footer)")
        self.version, self.header_size, self.flags = struct.unpack_from('>III', footer, 4)
        self.data_fork_offset = struct.unpack_from('>Q', footer, 24)[0]
        self.data_fork_length = struct.unpack_from('>Q', footer, 32)[0]
        self.plist_offset = struct.unpack_from('>Q', footer, 216)[0]
        self.plist_length = struct.unpack_from('>Q', footer, 224)[0]
        self.sector_count = struct.unpack_from('>Q', footer, 492)[0]
        self.disk_size = self.sector_count * SECTOR
        if self.data_fork_offset + self.data_fork_length > self.size:
            raise DMGError("data fork runs past the end of the file")
        if not (self.plist_offset and self.plist_length):
            raise DMGError("DMG has no blkx plist (resource-fork images are not supported)")
        if self.plist_offset + self.plist_length > self.size:
            raise DMGError("blkx plist runs past the end of the file")
        self.partitions = []
        self._parse_plist()

    def _read_at(self, offset, size):
        self._fh.seek(offset)
        data = self._fh.read(size)
        if len(data) != size:
            raise DMGError("unexpected end of file at 0x%x+0x%x" % (offset, size))
        return data

    def _parse_plist(self):
        raw = self._read_at(self.plist_offset, self.plist_length)
        try:
            plist = plistlib.loads(raw)
        except Exception as exc:
            raise DMGError("cannot parse the DMG blkx plist: %s" % exc)
        blocks = plist.get('resource-fork', {}).get('blkx', [])
        if not blocks:
            raise DMGError("the DMG plist has no blkx entries")
        for block in blocks:
            data = block.get('Data')
            name = block.get('CFName') or block.get('Name') or ''
            if not isinstance(data, (bytes, bytearray)):
                raise DMGError("blkx entry %r carries no data" % name)
            self.partitions.append(self._parse_block(name, bytes(data)))

    def _parse_block(self, name, data):
        if len(data) < MISH_CHUNK_TABLE or data[:4] != MISH_MAGIC:
            raise DMGError("blkx entry %r is not a mish block" % name)
        start_sector, sector_count, data_offset = struct.unpack_from('>QQQ', data, 8)
        chunk_count = struct.unpack_from('>I', data, 200)[0]
        table_end = MISH_CHUNK_TABLE + 40 * chunk_count
        if table_end > len(data):
            raise DMGError("blkx entry %r has a truncated chunk table" % name)
        chunks = []
        previous_end = 0
        for i in range(chunk_count):
            kind, _comment, disk_offset, disk_length, comp_offset, comp_length = \
                struct.unpack_from('>IIQQQQ', data, MISH_CHUNK_TABLE + 40 * i)
            if kind in (TYPE_COMMENT, TYPE_LAST):
                continue
            if disk_offset + disk_length > sector_count:
                raise DMGError("chunk %d of %r runs past the partition" % (i, name))
            if disk_length * SECTOR > MAX_CHUNK:
                raise DMGError("chunk %d of %r is larger than %d bytes" % (i, name, MAX_CHUNK))
            if kind not in (TYPE_ZERO, TYPE_IGNORED):
                if comp_offset + comp_length > self.data_fork_length:
                    raise DMGError("chunk %d of %r runs past the data fork" % (i, name))
                absolute = self.data_fork_offset + data_offset + comp_offset
                if absolute + comp_length > self.size:
                    raise DMGError("chunk %d of %r runs past the end of the file" % (i, name))
                comp_offset = absolute
            if start_sector + disk_offset < previous_end // SECTOR:
                raise DMGError("chunks of %r are not in disk order" % name)
            previous_end = (start_sector + disk_offset + disk_length) * SECTOR
            chunks.append(Chunk(kind, (start_sector + disk_offset) * SECTOR, disk_length * SECTOR,
                                comp_offset, comp_length))
        if not chunks:
            raise DMGError("blkx entry %r has no usable chunks" % name)
        return Partition(name, start_sector, sector_count, data_offset, chunks)

    def _decode(self, chunk):
        if chunk.type == TYPE_RAW:
            data = self._read_at(chunk.compressed_offset, chunk.compressed_length)
            if chunk.compressed_length != chunk.disk_length:
                raise DMGError("raw chunk length %d does not match its sector count" % chunk.compressed_length)
            return data
        if chunk.type == TYPE_ZERO or chunk.type == TYPE_IGNORED:
            return b'\0' * chunk.disk_length
        if chunk.compressed_length > MAX_CHUNK:
            raise DMGError("compressed chunk is larger than %d bytes" % MAX_CHUNK)
        data = self._read_at(chunk.compressed_offset, chunk.compressed_length)
        return _decode_chunk(chunk.type, data, chunk.disk_length)

    def find_partition(self, name):
        """First partition whose name contains `name` (case-insensitive), else None."""
        needle = name.lower()
        for part in self.partitions:
            if needle in part.name.lower():
                return part
        return None

    def largest_partition(self):
        return max(self.partitions, key=lambda p: p.sector_count)

    def apfs_partition(self):
        """The Apple_APFS partition, or the largest one when no name matches (iOS images name it)."""
        return self.find_partition('Apple_APFS') or self.largest_partition()

    def open_partition(self, partition=None, seekable=False):
        """Sequential or random-access binary reader over `partition` (default: the APFS partition)."""
        if partition is None:
            partition = self.apfs_partition()
        if isinstance(partition, str):
            found = self.find_partition(partition)
            if found is None:
                raise DMGError("no partition named %r (have: %s)" %
                               (partition, ", ".join(p.name for p in self.partitions)))
            partition = found
        if seekable:
            return _SeekablePartitionReader(self, partition)
        return _PartitionReader(self, partition)

    def extract(self, out, partition=None, progress=None):
        """Write one partition's bytes to `out` (a path or a writable file)."""
        close = isinstance(out, (str, bytes, os.PathLike))
        fh = open(out, 'wb') if close else out
        try:
            reader = self.open_partition(partition)
            total = 0
            while True:
                block = reader.read(1 << 20)
                if not block:
                    break
                fh.write(block)
                total += len(block)
                if progress:
                    progress(total)
            expected = reader._part.size
            if total != expected:
                raise DMGError("extracted %d bytes, the partition declares %d" % (total, expected))
            return total
        finally:
            if close:
                fh.close()

    def extract_apfs(self, out, progress=None):
        """Extract the APFS container of this DMG to `out`."""
        return self.extract(out, self.apfs_partition(), progress)

    def close(self):
        if self._owns:
            self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
