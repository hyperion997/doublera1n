"""APFS primitives shared by the reader, the creator and the DMG layer: the Fletcher-64 object checksum,
little-endian block I/O and UUID formatting.

Everything here is pure Python and has no macOS dependency, so it runs on Windows, Linux and macOS alike.
Byte order is little-endian unless a function says otherwise (UDIF/DMG is big-endian and lives in dmg.py)."""
import struct
import uuid as _uuid

BLOCK = 4096                      # APFS block size used by hdiutil, Disk Utility and mkapfs
FLETCHER_MOD = 0xFFFFFFFF


def fletcher64(data):
    """Fletcher-64 over 4-byte little-endian words.

    APFS computes the object checksum over the bytes AFTER the 8-byte checksum field (linux-apfs-rw
    `apfs_multiblock_set_csum` passes `object + APFS_MAX_CKSUM_SIZE, size - APFS_MAX_CKSUM_SIZE`), so callers
    pass the payload starting at offset 8. The stored value is `(c2 << 32) | c1`."""
    n = len(data) // 4
    if n * 4 != len(data):
        raise ValueError("Fletcher-64 needs a multiple of 4 bytes")
    words = struct.unpack('<%dI' % n, data)
    s1 = 0
    s2 = 0
    for w in words:
        s1 += w
        s2 += s1
    s1 %= FLETCHER_MOD
    s2 %= FLETCHER_MOD
    lo = (FLETCHER_MOD - ((s1 + s2) % FLETCHER_MOD)) & 0xFFFFFFFF
    hi = (FLETCHER_MOD - ((s1 + lo) % FLETCHER_MOD)) & 0xFFFFFFFF
    return (hi << 32) | lo


def checksum_block(block):
    """Return `block` with the Fletcher-64 checksum written into bytes 0..8 (obj_phys o_cksum)."""
    if isinstance(block, bytes):
        block = bytearray(block)
    struct.pack_into('<Q', block, 0, fletcher64(block[8:]))
    return block


def verify_block(block):
    """True if the stored o_cksum matches a recomputation over bytes 8..end."""
    stored = struct.unpack_from('<Q', block, 0)[0]
    return fletcher64(bytes(block[8:])) == stored


class BlockDevice:
    """A file or an in-memory image addressed in fixed-size blocks."""

    def __init__(self, source, block_size=BLOCK, writable=False):
        self.block_size = block_size
        self._owns = False
        if isinstance(source, (bytes, bytearray, memoryview)):
            self._fh = _MemFile(bytearray(source) if writable else bytes(source))
            self._owns = True
        elif hasattr(source, 'read') and hasattr(source, 'seek'):
            self._fh = source
            self._owns = False
        else:
            self._fh = open(source, 'r+b' if writable else 'rb')
            self._owns = True
        self.size = self._fh.seek(0, 2)
        self._fh.seek(0)

    @property
    def block_count(self):
        return self.size // self.block_size

    def read(self, blockno, count=1):
        if blockno < 0 or count < 0:
            raise ValueError("negative block address")
        self._fh.seek(blockno * self.block_size)
        data = self._fh.read(count * self.block_size)
        if len(data) != count * self.block_size:
            raise EOFError(f"read past end of device at block {blockno}+{count}")
        return data

    def read_at(self, offset, size):
        self._fh.seek(offset)
        data = self._fh.read(size)
        if len(data) != size:
            raise EOFError(f"read past end of device at offset {offset}+{size}")
        return data

    def write(self, blockno, data):
        if len(data) % self.block_size:
            raise ValueError("block write must be a whole number of blocks")
        self._fh.seek(blockno * self.block_size)
        self._fh.write(data)
        self.size = max(self.size, (blockno + len(data) // self.block_size) * self.block_size)

    def write_at(self, offset, data):
        self._fh.seek(offset)
        self._fh.write(data)
        self.size = max(self.size, offset + len(data))

    def flush(self):
        self._fh.flush()

    def close(self):
        if self._owns:
            self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _MemFile:
    """Minimal seek/read/write over a bytearray, so BlockDevice can serve both files and images."""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def seek(self, offset, whence=0):
        if whence == 0:
            self.pos = offset
        elif whence == 1:
            self.pos += offset
        else:
            self.pos = len(self.data) + offset
        return self.pos

    def read(self, n=-1):
        if n < 0:
            n = len(self.data) - self.pos
        out = bytes(self.data[self.pos:self.pos + n])
        self.pos += len(out)
        return out

    def write(self, b):
        end = self.pos + len(b)
        if end > len(self.data):
            self.data.extend(b'\0' * (end - len(self.data)))
        self.data[self.pos:end] = b
        self.pos = end
        return len(b)

    def flush(self):
        pass

    def close(self):
        pass


def format_uuid(raw):
    """APFS stores UUIDs as 16 raw bytes in RFC-4122 order; render them like `uuidgen`."""
    return str(_uuid.UUID(bytes=bytes(raw)))


def uuid_bytes(value=None):
    return (_uuid.UUID(value) if value else _uuid.uuid4()).bytes
