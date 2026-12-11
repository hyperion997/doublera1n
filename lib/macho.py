"""Minimal Mach-O reader for extracting CDHashes without `codesign`.

A trust cache entry is the 20-byte CDHash of a code-signed Mach-O image: the
hash of its CodeDirectory blob.  This module finds the CodeDirectory in the
embedded signature (LC_CODE_SIGNATURE) and hashes it with the algorithm the
CodeDirectory itself declares, truncating to the 20 bytes an rtsc stores.

Fat binaries use the arm64e slice when there is one (that is the slice the
phone loads and the one `codesign --arch arm64e` would report), then arm64 and
finally the first slice.  Pass `arch=` to force another slice.

Pure Python 3.9+, no macOS tools required.
"""
import hashlib
import os
import struct

__all__ = ['MachOError', 'cdhash', 'code_directory', 'select_slice']

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM = 0xCEFAEDFE
MH_CIGAM_64 = 0xCFFAEDFE

LC_CODE_SIGNATURE = 0x1D

CPU_TYPE_X86 = 7
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 2
CPU_SUBTYPE_MASK = 0x00FFFFFF

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_DETACHED_SIGNATURE = 0xFADE0CC1
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSSLOT_CODEDIRECTORY = 0

_HASHES = {
    1: ('sha1', 20),
    2: ('sha256', 32),
    3: ('sha256', 32),
    4: ('sha384', 48),
    5: ('sha512', 64),
}

_ARCHES = {
    'arm64e': (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
    'arm64': (CPU_TYPE_ARM64, 0),
    'x86_64': (CPU_TYPE_X86_64, 3),
    'x86_64h': (CPU_TYPE_X86_64, 8),
    'i386': (CPU_TYPE_X86, 3),
    'armv7': (CPU_TYPE_ARM, 9),
}


class MachOError(ValueError):
    """Not a Mach-O image, or its code signature cannot be read."""


def _load(source):
    if isinstance(source, (bytes, bytearray, memoryview)):
        return bytes(source)
    with open(source, 'rb') as f:
        return f.read()


def _fat_entries(data):
    """[(cputype, cpusubtype, offset, size)] for a fat file, or None."""
    if len(data) < 8:
        raise MachOError('file is too small to be Mach-O')
    magic = struct.unpack_from('>I', data, 0)[0]
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        return None
    count = struct.unpack_from('>I', data, 4)[0]
    if not 0 < count <= 128:
        raise MachOError('invalid fat architecture count %d' % count)
    wide = magic == FAT_MAGIC_64
    size = 32 if wide else 20
    if 8 + count * size > len(data):
        raise MachOError('fat architecture table runs past the end of the file')
    entries = []
    for i in range(count):
        off = 8 + i * size
        if wide:
            cputype, cpusubtype, offset, length, _align, _reserved = \
                struct.unpack_from('>IIQQII', data, off)
        else:
            cputype, cpusubtype, offset, length, _align = \
                struct.unpack_from('>IIIII', data, off)
        if offset + length > len(data):
            raise MachOError('fat slice %d runs past the end of the file' % i)
        entries.append((cputype, cpusubtype, offset, length))
    return entries


def _pick_slice(entries, arch):
    if arch is not None:
        try:
            cputype, subtype = _ARCHES[arch]
        except KeyError:
            raise MachOError('unknown architecture %r' % arch)
        for entry in entries:
            if entry[0] == cputype and entry[1] & CPU_SUBTYPE_MASK == subtype:
                return entry
        raise MachOError('no %s slice in this fat binary' % arch)
    # The phone runs arm64e; codesign --arch arm64e reports that slice.  Prefer
    # it, then plain arm64 (rather than the x86_64 slice listed first on a Mac).
    for cputype, subtype in ((CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
                             (CPU_TYPE_ARM64, None)):
        for entry in entries:
            if entry[0] != cputype:
                continue
            if subtype is None or entry[1] & CPU_SUBTYPE_MASK == subtype:
                return entry
    return entries[0]


def select_slice(source, arch=None):
    """Return (cputype, cpusubtype, image_bytes) for a thin or fat Mach-O."""
    data = _load(source)
    entries = _fat_entries(data)
    if entries is None:
        return None, None, data
    cputype, cpusubtype, offset, length = _pick_slice(entries, arch)
    return cputype, cpusubtype, data[offset:offset + length]


def _thin_header(data):
    if len(data) < 28:
        raise MachOError('thin Mach-O is too small')
    magic = struct.unpack_from('<I', data, 0)[0]
    if magic in (MH_MAGIC, MH_MAGIC_64):
        endian = '<'
    elif magic in (MH_CIGAM, MH_CIGAM_64):
        endian = '>'
    else:
        raise MachOError('not a Mach-O image (magic %#x)' % magic)
    is64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    header_size = 32 if is64 else 28
    if len(data) < header_size:
        raise MachOError('thin Mach-O header is truncated')
    _magic, _cpu, _sub, _filetype, ncmds, sizeofcmds, _flags = \
        struct.unpack_from(endian + 'IIIIIII', data, 0)
    if header_size + sizeofcmds > len(data):
        raise MachOError('load commands run past the end of the image')
    return endian, header_size, ncmds


def _code_signature(data):
    endian, offset, ncmds = _thin_header(data)
    for _ in range(ncmds):
        if offset + 8 > len(data):
            raise MachOError('load command is truncated')
        cmd, cmdsize = struct.unpack_from(endian + 'II', data, offset)
        if cmdsize < 8 or offset + cmdsize > len(data):
            raise MachOError('invalid load command size %d' % cmdsize)
        if cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16:
                raise MachOError('LC_CODE_SIGNATURE is too small')
            dataoff, datasize = struct.unpack_from(endian + 'II', data, offset + 8)
            if dataoff + datasize > len(data):
                raise MachOError('code signature runs past the end of the image')
            return data[dataoff:dataoff + datasize]
        offset += cmdsize
    raise MachOError('image has no LC_CODE_SIGNATURE (not code-signed)')


def _code_directory_from_signature(signature):
    if len(signature) < 12:
        raise MachOError('embedded signature is too small')
    magic, length, count = struct.unpack_from('>III', signature, 0)
    if magic not in (CSMAGIC_EMBEDDED_SIGNATURE, CSMAGIC_DETACHED_SIGNATURE):
        raise MachOError('bad embedded signature magic %#x' % magic)
    if length > len(signature):
        raise MachOError('embedded signature length runs past the blob')
    if 12 + count * 8 > length:
        raise MachOError('signature slot table runs past the blob')
    best = None
    for i in range(count):
        slot, offset = struct.unpack_from('>II', signature, 12 + i * 8)
        if offset + 8 > length:
            continue
        blob_magic, blob_length = struct.unpack_from('>II', signature, offset)
        if blob_magic != CSMAGIC_CODEDIRECTORY:
            continue
        if blob_length < 44 or offset + blob_length > length:
            continue
        blob = signature[offset:offset + blob_length]
        if slot == CSSLOT_CODEDIRECTORY:
            return blob
        if best is None or slot < best[0]:
            best = (slot, blob)
    if best is not None:
        return best[1]
    raise MachOError('signature has no CodeDirectory')


def code_directory(source, arch=None):
    """Return the raw CodeDirectory blob for a signed Mach-O image."""
    _cputype, _cpusubtype, image = select_slice(source, arch)
    return _code_directory_from_signature(_code_signature(image))


def cdhash(source, arch=None):
    """The 20-byte CDHash a trust cache stores for `source` (path or bytes)."""
    directory = code_directory(source, arch)
    try:
        (magic, length, _version, _flags, _hash_off, _ident_off,
         _n_special, _n_code, _code_limit, _hash_size, hash_type,
         _platform, _page_size, _spare2) = struct.unpack_from(
             '>IIIIIIIIIBBBBI', directory, 0)
    except struct.error:
        raise MachOError('CodeDirectory header is truncated')
    if magic != CSMAGIC_CODEDIRECTORY:
        raise MachOError('bad CodeDirectory magic %#x' % magic)
    if length > len(directory) or length < 44:
        raise MachOError('CodeDirectory length %d is invalid' % length)
    try:
        algorithm, _digest_size = _HASHES[hash_type]
    except KeyError:
        raise MachOError('unsupported CodeDirectory hash type %d' % hash_type)
    return hashlib.new(algorithm, directory[:length]).digest()[:20]
