"""Ad-hoc Mach-O code signing without `ldid` or macOS `codesign`.

The daemons that OS B loads are copies of Apple-signed binaries with a few
instructions patched out.  They have to be re-signed before the phone will run
them, and until now that meant shelling out to `ldid` (which is built on
libplist/libcrypto and only ships for Unix).  Everything such a signature
needs is just a CodeDirectory plus a handful of blobs, so this module writes
the same thing in pure Python.

The output follows Procursus `ldid -S<entitlements> -I<identifier>`:

  * SHA-256 CodeDirectory, version 0x20400, 4 KiB pages;
  * a designated requirement of the shape ldid generates for ad-hoc signing;
  * XML entitlements and their DER form, in slots 5 and 7;
  * the original load-command layout (we do not rebuild the Mach-O header, so
    `insert_dylib.py` output can be signed in place);
  * `__LINKEDIT` extended over the new signature, as codesign/ldid do.

The 20-byte CDHash a trust cache stores is the SHA-256 of the CodeDirectory
blob, which is exactly what `macho.cdhash()` reads back.  Fat binaries get
every slice signed; the phone executes the arm64e one.

Pure Python 3.9+, no external tools.
"""
import hashlib
import os
import plistlib
import stat
import struct

__all__ = ['SigningError', 'sign', 'sign_file', 'der_entitlements',
           'decode_der_entitlements']

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_CODE_SIGNATURE = 0x1D

MH_EXECUTE = 0x2

VM_PROT_EXECUTE = 0x4

CSMAGIC_REQUIREMENT = 0xFADE0C00
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172

CSSLOT_CODEDIRECTORY = 0
CSSLOT_INFOSLOT = 1
CSSLOT_REQUIREMENTS = 2
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7

# CodeDirectory v0x20400, SHA-256, 4 KiB pages (ldid's defaults for iOS >= 11)
CD_VERSION = 0x00020400
CD_HASH_TYPE_SHA256 = 2
CD_PAGE_SHIFT = 12
CD_PAGE_SIZE = 1 << CD_PAGE_SHIFT
CD_HEADER_SIZE = 88            # 8-byte blob header + 80-byte CodeDirectory

# requirement language opcodes (bsd/sys/codesign.h)
_EXPR_FORM = 1
_OP_IDENT = 2
_OP_AND = 6
_OP_CERT_FIELD = 11
_OP_CERT_GENERIC = 14
_OP_APPLE_GENERIC_ANCHOR = 15
_MATCH_EXISTS = 0
_MATCH_EQUAL = 1

_APPLE_EXTENSION_OID = bytes((42, 134, 72, 0x86, 0xF7, 0x63, 0x64, 6, 2, 1))


class SigningError(ValueError):
    """The Mach-O image cannot be signed (unsupported layout or bad input)."""


# --------------------------------------------------------------------------- DER

def _der_length(length):
    if length < 0x80:
        return bytes((length,))
    body = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return bytes((0x80 | len(body),)) + body


def _der_tag(tag, payload):
    return bytes((tag,)) + _der_length(len(payload)) + payload


def _der_integer(value):
    if value >= 0:
        body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), 'big')
        if body[0] & 0x80:
            body = b'\0' + body
    else:
        size = max(1, (value.bit_length() + 8) // 8)
        body = value.to_bytes(size, 'big', signed=True)
        while len(body) > 1 and body[0] == 0xFF and body[1] & 0x80:
            body = body[1:]
    return _der_tag(0x02, body)


def _der_value(value):
    if isinstance(value, bool):
        return _der_tag(0x01, b'\x01' if value else b'\x00')
    if isinstance(value, int):
        return _der_integer(value)
    if isinstance(value, bytes):
        return _der_tag(0x04, value)
    if isinstance(value, str):
        return _der_tag(0x0C, value.encode('utf-8'))
    if isinstance(value, (list, tuple)):
        return _der_tag(0x30, b''.join(_der_value(item) for item in value))
    if isinstance(value, dict):
        entries = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise SigningError('entitlement keys must be strings, not %r' % (key,))
            entries.append(_der_tag(0x30, _der_tag(0x0C, key.encode('utf-8')) +
                                    _der_value(item)))
        # DER SET OF: order the encoded entries, not the Python keys
        return _der_tag(0x31, b''.join(sorted(entries)))
    raise SigningError('cannot DER-encode entitlement value %r' % (value,))


def der_entitlements(entitlements):
    """DER form of an entitlements plist (the payload of slot 7)."""
    if not isinstance(entitlements, dict):
        raise SigningError('entitlements must be a dictionary')
    return _der_value(entitlements)


def _der_read(data, offset):
    if offset + 2 > len(data):
        raise SigningError('DER entitlements are truncated')
    tag = data[offset]
    first = data[offset + 1]
    offset += 2
    if first & 0x80:
        count = first & 0x7F
        if not count or count > 4 or offset + count > len(data):
            raise SigningError('bad DER entitlement length')
        length = int.from_bytes(data[offset:offset + count], 'big')
        offset += count
    else:
        length = first
    end = offset + length
    if end > len(data):
        raise SigningError('DER entitlements run past the blob')
    return tag, data[offset:end], end


def _der_decode(data, offset=0):
    tag, payload, offset = _der_read(data, offset)
    if tag == 0x01:
        if len(payload) != 1:
            raise SigningError('bad DER boolean')
        return payload != b'\0', offset
    if tag == 0x02:
        if not payload:
            raise SigningError('bad DER integer')
        return int.from_bytes(payload, 'big', signed=True), offset
    if tag == 0x04:
        return bytes(payload), offset
    if tag == 0x0C:
        return payload.decode('utf-8'), offset
    if tag in (0x30, 0x31):
        return _der_decode_into(payload, tag), offset
    raise SigningError('unsupported DER entitlement tag %#x' % tag)


def _der_decode_into(payload, tag):
    """Decode a DER payload (already length-stripped) into Python values."""
    if tag == 0x30:                       # SEQUENCE -> array
        values, pos = [], 0
        while pos < len(payload):
            value, pos = _der_decode(payload, pos)
            values.append(value)
        return values
    if tag == 0x31:                       # SET OF -> dictionary
        result, pos = {}, 0
        while pos < len(payload):
            entry_tag, entry, pos = _der_read(payload, pos)
            if entry_tag != 0x30:
                raise SigningError('DER entitlement entry is not a sequence')
            key, key_pos = _der_decode(entry, 0)
            value, value_pos = _der_decode(entry, key_pos)
            if value_pos != len(entry) or not isinstance(key, str):
                raise SigningError('bad DER entitlement entry')
            result[key] = value
        return result
    raise SigningError('DER entitlements must start with a set')


def decode_der_entitlements(payload):
    """Decode the DER entitlements blob (slot 7 payload) back to a plist dict."""
    tag, body, end = _der_read(payload, 0)
    if end != len(payload) or tag != 0x31:
        raise SigningError('DER entitlements must be a single set')
    result = _der_decode_into(body, tag)
    if not isinstance(result, dict):
        raise SigningError('DER entitlements did not decode to a dictionary')
    return result


# --------------------------------------------------------------- signature parts

def _blob(magic, payload):
    return struct.pack('>II', magic, 8 + len(payload)) + payload


def _superblob(magic, items):
    """`items` is [(slot, blob_bytes)], sorted by slot (as ldid's std::map)."""
    items = sorted(items)
    offset = 12 + 8 * len(items)
    index, body = [], []
    for slot, blob in items:
        index.append(struct.pack('>II', slot, offset))
        body.append(blob)
        offset += len(blob)
    return (struct.pack('>III', magic, offset, len(items)) + b''.join(index) +
            b''.join(body))


def _put_u32(value):
    return struct.pack('>I', value)


def _put_string(value):
    # ldid's requirement strings: big-endian length, bytes, 4-byte padding
    raw = value.encode('utf-8') if isinstance(value, str) else bytes(value)
    return _put_u32(len(raw)) + raw + b'\0' * (-(len(raw)) % 4)


def _requirements(identifier):
    """The designated requirement ldid writes for an ad-hoc signature."""
    expression = b''.join((
        _put_u32(_EXPR_FORM),
        _put_u32(_OP_AND),
        _put_u32(_OP_IDENT), _put_string(identifier),
        _put_u32(_OP_AND), _put_u32(_OP_APPLE_GENERIC_ANCHOR),
        _put_u32(_OP_AND),
        _put_u32(_OP_CERT_FIELD), _put_u32(0), _put_string('subject.CN'),
        _put_u32(_MATCH_EQUAL), _put_string(b''),
        _put_u32(_OP_CERT_GENERIC), _put_u32(1), _put_string(_APPLE_EXTENSION_OID),
        _put_u32(_MATCH_EXISTS),
    ))
    return _superblob(CSMAGIC_REQUIREMENTS,
                      [(3, _blob(CSMAGIC_REQUIREMENT, expression))])


# --------------------------------------------------------------------- Mach-O

def _align(value, alignment):
    return (value + alignment - 1) // alignment * alignment


class _Segment:
    __slots__ = ('command', 'name', 'vmaddr', 'vmsize', 'fileoff', 'filesize',
                 'initprot', 'nsects')

    def __init__(self, command, name, vmaddr, vmsize, fileoff, filesize,
                 initprot, nsects):
        self.command = command
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize
        self.initprot = initprot
        self.nsects = nsects


def _parse_thin(data):
    """Return a dict describing a thin 64-bit Mach-O image."""
    if len(data) < 32:
        raise SigningError('Mach-O image is too small')
    magic = struct.unpack_from('<I', data, 0)[0]
    if magic != MH_MAGIC_64:
        raise SigningError('only 64-bit Mach-O images are supported (magic %#x)' % magic)
    (_, cputype, cpusubtype, filetype, ncmds, sizeofcmds,
     flags, _reserved) = struct.unpack_from('<IIIIIIII', data, 0)
    if 32 + sizeofcmds > len(data):
        raise SigningError('Mach-O load commands run past the end of the image')
    image = {
        'cputype': cputype, 'cpusubtype': cpusubtype, 'filetype': filetype,
        'flags': flags, 'segments': [], 'signature': None,
        'symtab_end': 0, 'info_plist': None,
    }
    offset = 32
    for _ in range(ncmds):
        if offset + 8 > 32 + sizeofcmds:
            raise SigningError('Mach-O load command table is truncated')
        cmd, size = struct.unpack_from('<II', data, offset)
        if size < 8 or offset + size > 32 + sizeofcmds:
            raise SigningError('invalid Mach-O load command size %d' % size)
        if cmd == LC_SEGMENT_64:
            if size < 72:
                raise SigningError('LC_SEGMENT_64 is too small')
            name = data[offset + 8:offset + 24].split(b'\0', 1)[0].decode('ascii', 'replace')
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                '<QQQQ', data, offset + 24)
            initprot = struct.unpack_from('<i', data, offset + 60)[0]
            nsects = struct.unpack_from('<I', data, offset + 64)[0]
            segment = _Segment(offset, name, vmaddr, vmsize, fileoff, filesize,
                               initprot, nsects)
            image['segments'].append(segment)
            if name == '__TEXT':
                for i in range(nsects):
                    section = offset + 72 + 80 * i
                    if section + 80 > offset + size:
                        raise SigningError('LC_SEGMENT_64 section table is truncated')
                    sectname = data[section:section + 16].split(b'\0', 1)[0]
                    if sectname == b'__info_plist':
                        sect_offset = struct.unpack_from('<I', data, section + 48)[0]
                        sect_size = struct.unpack_from('<Q', data, section + 40)[0]
                        image['info_plist'] = (sect_offset, sect_size)
        elif cmd == LC_CODE_SIGNATURE:
            if size < 16:
                raise SigningError('LC_CODE_SIGNATURE is too small')
            dataoff, datasize = struct.unpack_from('<II', data, offset + 8)
            image['signature'] = (offset, dataoff, datasize)
        elif cmd == LC_SYMTAB:
            if size >= 24:
                _symoff, _nsyms, stroff, strsize = struct.unpack_from(
                    '<IIII', data, offset + 8)
                if stroff or strsize:
                    image['symtab_end'] = stroff + strsize
        offset += size
    if image['signature'] is None:
        raise SigningError('image has no LC_CODE_SIGNATURE (not code-signed)')
    if not any(segment.name == '__LINKEDIT' for segment in image['segments']):
        raise SigningError('image has no __LINKEDIT segment')
    return image


def _segment_alignment(segments):
    """ldid's segment alignment: min trailing-zero run of the mapped vmaddrs."""
    alignment = 15
    for segment in segments:
        if segment.vmaddr:
            trailing = (segment.vmaddr & -segment.vmaddr).bit_length() - 1
            alignment = min(alignment, max(trailing, 3))
    return alignment


def _exec_range(segments):
    left, right = None, 0
    for segment in segments:
        if segment.initprot & VM_PROT_EXECUTE:
            begin = segment.fileoff
            end = begin + segment.filesize
            left = begin if left is None else min(left, begin)
            right = max(right, end)
    if left is None:
        return 0, 0
    return left, right - left


def _sign_thin(data, identifier, entitlements, flags=0, platform=0):
    """Sign one thin 64-bit Mach-O slice and return the new slice bytes."""
    image = _parse_thin(data)
    sig_cmd, dataoff, _datasize = image['signature']
    if not dataoff:
        raise SigningError('LC_CODE_SIGNATURE has a zero data offset')
    if dataoff > len(data):
        raise SigningError('LC_CODE_SIGNATURE data offset is past the end of the image')

    # ldid's code limit: the old signature offset (or the file end, aligned).
    # Keep the existing layout so insert_dylib.py's work stays valid.
    code_limit = _align(dataoff, 16)
    if code_limit > len(data):
        raise SigningError('code limit is past the end of the image')
    if image['symtab_end'] and image['symtab_end'] <= code_limit:
        code_limit = _align(image['symtab_end'], 16)
    if code_limit == 0:
        raise SigningError('empty code limit')

    ident = identifier.encode('utf-8')
    if not ident or b'\0' in ident:
        raise SigningError('invalid identifier %r' % (identifier,))

    blobs = {CSSLOT_REQUIREMENTS: _requirements(identifier)}
    if entitlements is not None:
        if not isinstance(entitlements, dict):
            raise SigningError('entitlements must be a dictionary')
        xml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
        blobs[CSSLOT_ENTITLEMENTS] = _blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, xml)
        blobs[CSSLOT_DER_ENTITLEMENTS] = _blob(
            CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, der_entitlements(entitlements))

    special = max(blobs)
    ncode = (code_limit + CD_PAGE_SIZE - 1) // CD_PAGE_SIZE
    directory_size = CD_HEADER_SIZE + len(ident) + 1 + (special + ncode) * 32
    signature_size = 12 + 8 * (1 + len(blobs)) + directory_size + sum(
        len(blob) for blob in blobs.values())
    allocation = _align(signature_size, 16)

    out = bytearray(data[:code_limit])
    out.extend(b'\0' * (code_limit - len(out)))
    struct.pack_into('<II', out, sig_cmd + 8, code_limit, allocation)

    for segment in image['segments']:
        if segment.name != '__LINKEDIT':
            continue
        filesize = code_limit + allocation - segment.fileoff
        if filesize < 0:
            raise SigningError('__LINKEDIT starts after the code limit')
        struct.pack_into('<Q', out, segment.command + 48, filesize)       # filesize
        struct.pack_into('<Q', out, segment.command + 32,
                         _align(filesize, 1 << _segment_alignment(image['segments'])))

    special_hashes = bytearray(special * 32)
    for slot, blob in blobs.items():
        index = special - slot
        special_hashes[index * 32:(index + 1) * 32] = hashlib.sha256(blob).digest()
    if image['info_plist']:
        info_offset, info_size = image['info_plist']
        if info_offset + info_size > len(out):
            raise SigningError('__info_plist section is past the code limit')
        index = special - CSSLOT_INFOSLOT
        special_hashes[index * 32:(index + 1) * 32] = hashlib.sha256(
            out[info_offset:info_offset + info_size]).digest()

    code_hashes = bytearray()
    for page in range(ncode):
        start = page * CD_PAGE_SIZE
        code_hashes += hashlib.sha256(out[start:min(start + CD_PAGE_SIZE,
                                                   code_limit)]).digest()

    exec_base, exec_limit = _exec_range(image['segments'])
    exec_flags = 1 if image['filetype'] == MH_EXECUTE else 0
    header = struct.pack(
        '>IIIIIIIBBBBIIIIQQQQ',
        CD_VERSION, flags,
        CD_HEADER_SIZE + len(ident) + 1 + special * 32,   # hashOffset
        CD_HEADER_SIZE,                                   # identOffset
        special, ncode,
        code_limit if code_limit <= 0xFFFFFFFF else 0xFFFFFFFF,
        32, CD_HASH_TYPE_SHA256, platform, CD_PAGE_SHIFT,
        0, 0, 0, 0,                                       # spare2/scatter/team/spare3
        code_limit if code_limit > 0xFFFFFFFF else 0,     # codeLimit64
        exec_base, exec_limit, exec_flags)
    directory = _blob(CSMAGIC_CODEDIRECTORY,
                      header + ident + b'\0' + special_hashes + code_hashes)

    items = [(CSSLOT_CODEDIRECTORY, directory)] + sorted(blobs.items())
    signature = _superblob(CSMAGIC_EMBEDDED_SIGNATURE, items)
    if len(signature) > allocation:
        raise SigningError('signature overflow (%d > %d)' %
                           (len(signature), allocation))
    out.extend(signature)
    out.extend(b'\0' * (allocation - len(signature)))
    return bytes(out)


def _sign_fat(data, identifier, entitlements, flags=0, platform=0):
    magic = struct.unpack_from('>I', data, 0)[0]
    wide = magic == FAT_MAGIC_64
    count = struct.unpack_from('>I', data, 4)[0]
    if not 0 < count <= 128:
        raise SigningError('invalid fat architecture count %d' % count)
    entry_size = 32 if wide else 20
    if 8 + count * entry_size > len(data):
        raise SigningError('fat architecture table is truncated')

    slices = []
    for i in range(count):
        offset = 8 + i * entry_size
        if wide:
            cputype, cpusubtype, fileoff, size, alignment, _reserved = \
                struct.unpack_from('>IIQQII', data, offset)
        else:
            cputype, cpusubtype, fileoff, size, alignment = \
                struct.unpack_from('>IIIII', data, offset)
        if fileoff + size > len(data):
            raise SigningError('fat slice %d runs past the end of the file' % i)
        signed = _sign_thin(data[fileoff:fileoff + size], identifier,
                            entitlements, flags, platform)
        slices.append((cputype, cpusubtype, alignment, signed))

    position = 8 + count * entry_size
    placed = []
    for cputype, cpusubtype, alignment, signed in slices:
        position = _align(position, max(16, 1 << min(alignment, 30)))
        placed.append((cputype, cpusubtype, position, signed, alignment))
        position += len(signed)
    out = bytearray(position)
    table = bytearray()
    for i, (cputype, cpusubtype, offset, signed, alignment) in enumerate(placed):
        if wide:
            table += struct.pack('>IIQQII', cputype, cpusubtype, offset,
                                 len(signed), alignment, 0)
        else:
            table += struct.pack('>IIIII', cputype, cpusubtype, offset,
                                 len(signed), alignment)
        out[offset:offset + len(signed)] = signed
    out[0:8] = struct.pack('>II', FAT_MAGIC_64 if wide else FAT_MAGIC, count)
    out[8:8 + len(table)] = table
    return bytes(out)


# ----------------------------------------------------------------------- API

def sign(data, identifier, entitlements=None, flags=0, platform=0):
    """Return `data` (thin or fat Mach-O bytes) with a fresh ad-hoc signature.

    `flags` are the CodeDirectory flags; ldid's `-Cadhoc` sets 0x2.  `platform`
    is the CodeDirectory platform byte.  `entitlements` is a dict, XML plist
    bytes, or None (no entitlement slots).
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise SigningError('sign() needs the Mach-O image as bytes')
    if len(data) < 8:
        raise SigningError('not a Mach-O image')
    magic = struct.unpack_from('>I', data, 0)[0]
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        if entitlements is not None:
            entitlements = _check_entitlements(entitlements)
        return _sign_fat(data, identifier, entitlements, flags, platform)
    if entitlements is not None:
        entitlements = _check_entitlements(entitlements)
    return _sign_thin(data, identifier, entitlements, flags, platform)


def _check_entitlements(entitlements):
    if isinstance(entitlements, bytes):
        entitlements = plistlib.loads(entitlements)
    if not isinstance(entitlements, dict):
        raise SigningError('entitlements must be a dictionary (or an XML plist)')
    return entitlements


def sign_file(path, identifier, entitlements=None, out=None, flags=0, platform=0):
    """Sign a file in place (or write to `out`) and return the output path.

    `entitlements` can be a dict, XML plist bytes, or the path of an XML plist.
    `flags`/`platform` are passed to `sign()`.
    """
    with open(path, 'rb') as f:
        data = f.read()
    if isinstance(entitlements, str):
        with open(entitlements, 'rb') as f:
            entitlements = plistlib.loads(f.read())
    elif isinstance(entitlements, (bytes, bytearray)):
        entitlements = plistlib.loads(bytes(entitlements))
    signed = sign(data, identifier, entitlements, flags, platform)
    target = out or path
    directory = os.path.dirname(os.path.abspath(target)) or '.'
    temp = os.path.join(directory, '.' + os.path.basename(target) + '.codesign')
    try:
        with open(temp, 'wb') as f:
            f.write(signed)
        if os.path.exists(target):
            try:
                mode = stat.S_IMODE(os.stat(target).st_mode)
            except OSError:
                mode = None
        else:
            mode = None
        os.replace(temp, target)
        if mode is not None and os.name != 'nt':
            try:
                os.chmod(target, mode)
            except OSError:
                pass
    finally:
        if os.path.exists(temp):
            try:
                os.unlink(temp)
            except OSError:
                pass
    return target
