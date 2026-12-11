"""Tests for the pure-Python ad-hoc Mach-O signer.

Synthetic images check the exact blob layout, special-slot hashes and page
hashes.  `payload/setup/rdsetup` is a real ldid-signed binary: re-signing it
with the same identifier/entitlements must reproduce the file byte for byte,
which pins the CodeDirectory, requirement and DER encodings.  The dylibs from
`src/*/build.sh` cover the `ldid -S -Cadhoc` flag and fat binaries.
"""
import hashlib
import os
import plistlib
import shutil
import stat
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import codesign  # noqa: E402
import macho      # noqa: E402

ROOT = os.path.dirname(HERE)
RDSETUP = os.path.join(ROOT, 'payload/setup/rdsetup')
OBFDR = os.path.join(ROOT, 'payload/device/obfdr.dylib')
OBHOOK = os.path.join(ROOT, 'payload/boot/obhook.dylib')


def read(path):
    with open(path, 'rb') as f:
        return f.read()


def align(value, boundary):
    return (value + boundary - 1) // boundary * boundary


def section(name, segment, addr, size, offset):
    return (name.encode().ljust(16, b'\0') + segment.encode().ljust(16, b'\0') +
            struct.pack('<QQIIIIIIII', addr, size, offset, 0, 0, 0, 0, 0, 0, 0))


def segment(name, vmaddr, vmsize, fileoff, filesize, initprot, sections=()):
    body = b''.join(sections)
    command = struct.pack('<II16sQQQQiiII', codesign.LC_SEGMENT_64,
                          72 + len(body), name.encode().ljust(16, b'\0'),
                          vmaddr, vmsize, fileoff, filesize, initprot, initprot,
                          len(sections), 0)
    return command + body


def make_thin(code=b'code bytes for the signer', info_plist=None,
              cputype=macho.CPU_TYPE_ARM64,
              cpusubtype=macho.CPU_SUBTYPE_ARM64E, filetype=2):
    """A small but valid 64-bit Mach-O with __TEXT/__LINKEDIT and an empty signature."""
    info = b''
    sections = []
    if info_plist is not None:
        info = info_plist
        sections.append(section('__info_plist', '__TEXT', 0x100000200, len(info), 0x200))
    text = segment('__TEXT', 0x100000000, 0x4000, 0, 0x4000, 5, sections)
    linkedit = segment('__LINKEDIT', 0x100004000, 0x4000, 0x4000, 0, 1)
    signature = struct.pack('<IIII', codesign.LC_CODE_SIGNATURE, 16, 0x4000, 0)
    commands = text + linkedit + signature
    header = struct.pack('<IIIIIIII', codesign.MH_MAGIC_64, cputype, cpusubtype,
                         filetype, 3, len(commands), 0, 0)
    image = bytearray(header + commands)
    image.extend(b'\0' * (0x200 - len(image)))
    image[0x200:0x200 + len(info)] = info
    image.extend(code)
    image.extend(bytes((i * 13 + 7) & 0xFF for i in range(0x4000 - len(image))))
    return bytes(image)


def make_fat(images, alignment=14):
    count = len(images)
    position = align(8 + 20 * count, 1 << alignment)
    entries, body = [], []
    for image in images:
        position = align(position, 1 << alignment)
        entries.append((position, len(image)))
        body.append((position, image))
        position += len(image)
    out = bytearray(position)
    out[0:8] = struct.pack('>II', codesign.FAT_MAGIC, count)
    for i, ((offset, size), image) in enumerate(zip(entries, images)):
        out[8 + 20 * i:8 + 20 * (i + 1)] = struct.pack(
            '>IIIII', macho.CPU_TYPE_ARM64,
            macho.CPU_SUBTYPE_ARM64E if i else 0, offset, size, alignment)
        out[offset:offset + size] = image
    return bytes(out)


def code_signature(image):
    ncmds = struct.unpack_from('<I', image, 16)[0]
    offset = 32
    for _ in range(ncmds):
        command, size = struct.unpack_from('<II', image, offset)
        if command == codesign.LC_CODE_SIGNATURE:
            dataoff, datasize = struct.unpack_from('<II', image, offset + 8)
            return offset, dataoff, datasize
        offset += size
    raise AssertionError('no LC_CODE_SIGNATURE')


def signature_blobs(image):
    _command, dataoff, datasize = code_signature(image)
    signature = image[dataoff:dataoff + datasize]
    magic, length, count = struct.unpack_from('>III', signature, 0)
    assert magic == codesign.CSMAGIC_EMBEDDED_SIGNATURE
    blobs = {}
    for i in range(count):
        slot, offset = struct.unpack_from('>II', signature, 12 + 8 * i)
        blob_magic, blob_length = struct.unpack_from('>II', signature, offset)
        blobs[slot] = signature[offset:offset + blob_length]
    return blobs


class Synthetic(unittest.TestCase):
    ENTITLEMENTS = {
        'com.apple.private.security.disk-device-access': True,
        'com.apple.security.iokit-user-client-class': ['AppleAPFSUserClient'],
        'answer': 42,
        'blob': b'\x00\x01\xff',
    }

    def assert_valid(self, image, identifier='com.example.daemon'):
        blobs = signature_blobs(image)
        self.assertEqual(sorted(blobs), [0, 2, 5, 7])
        directory = blobs[0]
        (magic, length, version, flags, hash_offset, ident_offset, n_special,
         n_code, code_limit, hash_size, hash_type, platform, page_shift,
         _spare2, _scatter, _team, _spare3, code64, exec_base, exec_limit,
         exec_flags) = struct.unpack_from('>IIIIIIIIIBBBBIIIIQQQQ', directory, 0)
        self.assertEqual(magic, codesign.CSMAGIC_CODEDIRECTORY)
        self.assertEqual(length, len(directory))
        self.assertEqual(version, codesign.CD_VERSION)
        self.assertEqual(flags, 0)
        self.assertEqual(hash_size, 32)
        self.assertEqual(hash_type, codesign.CD_HASH_TYPE_SHA256)
        self.assertEqual(page_shift, 12)
        self.assertEqual(code_limit, 0x4000)
        self.assertEqual(code64, 0)
        self.assertEqual(exec_base, 0)
        self.assertEqual(exec_limit, 0x4000)
        self.assertEqual(exec_flags, 1)
        page_size = 1 << page_shift
        self.assertEqual(n_code, (code_limit + page_size - 1) // page_size)
        self.assertEqual(n_special, 7)
        name = directory[ident_offset:directory.index(b'\0', ident_offset)].decode()
        self.assertEqual(name, identifier)

        # code pages are hashed over the image before the signature
        for page in range(n_code):
            start = page * page_size
            self.assertEqual(
                directory[hash_offset + page * 32:hash_offset + (page + 1) * 32],
                hashlib.sha256(image[start:min(start + page_size, code_limit)]).digest())
        # special slots live in reverse order, immediately before the code slots
        specials = directory[ident_offset + len(name) + 1:hash_offset]
        self.assertEqual(len(specials), n_special * 32)
        for slot, blob in blobs.items():
            if slot == 0:
                continue
            index = n_special - slot
            self.assertEqual(specials[index * 32:(index + 1) * 32],
                             hashlib.sha256(blob).digest(), 'slot %d' % slot)
        self.assertEqual(len(macho.cdhash(image)), 20)
        self.assertEqual(macho.cdhash(image), hashlib.sha256(directory).digest()[:20])
        return blobs

    def test_thin_layout(self):
        image = codesign.sign(make_thin(), 'com.example.daemon', self.ENTITLEMENTS)
        blobs = self.assert_valid(image)
        ents = plistlib.loads(blobs[5][8:])
        self.assertEqual(ents, self.ENTITLEMENTS)
        self.assertEqual(codesign.decode_der_entitlements(blobs[7][8:]), self.ENTITLEMENTS)

    def test_no_entitlements(self):
        image = codesign.sign(make_thin(), 'plain')
        blobs = signature_blobs(image)
        self.assertEqual(sorted(blobs), [0, 2])
        _magic, _length, _version, _flags, _hash, _ident, n_special = \
            struct.unpack_from('>IIIIIII', blobs[0], 0)
        self.assertEqual(n_special, 2)

    def test_empty_entitlements_take_the_slots(self):
        # ldid given an empty <dict/> file still writes slots 5 and 7
        image = codesign.sign(make_thin(), 'plain', {})
        blobs = signature_blobs(image)
        self.assertEqual(sorted(blobs), [0, 2, 5, 7])
        self.assertEqual(plistlib.loads(blobs[5][8:]), {})
        self.assertEqual(codesign.decode_der_entitlements(blobs[7][8:]), {})

    def test_adhoc_flag(self):
        image = codesign.sign(make_thin(), 'plain', flags=2)
        flags = struct.unpack_from('>I', signature_blobs(image)[0], 12)[0]
        self.assertEqual(flags, 2)

    def test_info_plist_slot(self):
        plist = plistlib.dumps({'CFBundleIdentifier': 'com.example.daemon'})
        image = codesign.sign(make_thin(info_plist=plist), 'com.example.daemon')
        directory = signature_blobs(image)[0]
        hash_offset = struct.unpack_from('>I', directory, 16)[0]
        n_special = struct.unpack_from('>I', directory, 24)[0]
        self.assertEqual(n_special, 2)
        specials = directory[hash_offset - n_special * 32:hash_offset]
        self.assertEqual(specials[(n_special - 1) * 32:],
                         hashlib.sha256(plist).digest())

    def test_links_edit_is_covered(self):
        """page 0 hashes the updated LC_CODE_SIGNATURE/__LINKEDIT commands."""
        original = make_thin()
        image = codesign.sign(original, 'com.example.daemon')
        command, dataoff, datasize = code_signature(image)
        self.assertEqual(dataoff, 0x4000)
        self.assertEqual(datasize % 16, 0)
        self.assertNotEqual(image[:dataoff], original[:dataoff])
        _magic, _length, _version, _flags, hash_offset = struct.unpack_from(
            '>IIIII', signature_blobs(image)[0], 0)
        self.assertEqual(signature_blobs(image)[0][hash_offset:hash_offset + 32],
                         hashlib.sha256(image[:0x1000]).digest())

    def test_fat(self):
        first = make_thin(code=b'first slice', cpusubtype=0)
        second = make_thin(code=b'second slice', cpusubtype=macho.CPU_SUBTYPE_ARM64E)
        image = codesign.sign(make_fat([first, second]), 'fat.example', {'x': 'y'})
        count = struct.unpack_from('>I', image, 4)[0]
        self.assertEqual(count, 2)
        hashes = []
        for i in range(count):
            cputype, cpusubtype, offset, size, alignment = struct.unpack_from(
                '>IIIII', image, 8 + 20 * i)
            self.assertEqual(alignment, 14)
            slice_image = image[offset:offset + size]
            self.assert_valid(slice_image, 'fat.example')
            hashes.append(macho.cdhash(slice_image))
        self.assertNotEqual(*hashes)

    def test_sign_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'daemon')
            with open(path, 'wb') as f:
                f.write(make_thin())
            code = os.stat(path).st_mode
            if os.name != 'nt':
                os.chmod(path, 0o755)
            target = codesign.sign_file(path, 'com.example.daemon', self.ENTITLEMENTS)
            self.assertEqual(target, path)
            data = read(path)
            self.assert_valid(data)
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o755)

    def test_bad_input(self):
        with self.assertRaises(codesign.SigningError):
            codesign.sign(b'not a Mach-O', 'x')
        with self.assertRaises(codesign.SigningError):
            codesign.sign(make_thin(), '')
        unsigned = bytearray(make_thin())
        struct.pack_into('<I', unsigned, code_signature(unsigned)[0], 0)
        with self.assertRaisesRegex(codesign.SigningError, 'LC_CODE_SIGNATURE'):
            codesign.sign(bytes(unsigned), 'x')

    def test_der_roundtrip(self):
        value = {'b': [True, False, {'n': -3}, b'raw'], 'a': 'text', 'zero': 0}
        self.assertEqual(codesign.decode_der_entitlements(
            codesign.der_entitlements(value)), value)

    def test_der_dict_is_sorted(self):
        # DER SET OF entries are ordered by their encoded bytes, not by key order
        encoded = codesign.der_entitlements({'z': True, 'a': True})
        self.assertLess(encoded.index(b'\x0c\x01a'), encoded.index(b'\x0c\x01z'))


def signature_details(image):
    """(identifier, xml entitlements or None, CodeDirectory flags) of a signed image."""
    _, _, image = macho.select_slice(image)
    blobs = signature_blobs(image)
    directory = blobs[0]
    ident_offset = struct.unpack_from('>I', directory, 20)[0]
    identifier = directory[ident_offset:directory.index(b'\0', ident_offset)].decode()
    flags = struct.unpack_from('>I', directory, 12)[0]
    entitlements = blobs[5][8:].rstrip(b'\0') if 5 in blobs else None
    return identifier, entitlements, flags


class RealBinary(unittest.TestCase):
    def assert_reproduces(self, path, flags=0):
        if not os.path.exists(path):
            self.skipTest(os.path.basename(path) + ' is missing')
        data = read(path)
        identifier, entitlements, _flags = signature_details(data)
        signed = codesign.sign(data, identifier, entitlements, flags)
        self.assertEqual(len(signed), len(data))
        self.assertEqual(signed, data)

    def test_reproduces_ldid_signature(self):
        self.assert_reproduces(RDSETUP)

    def test_reproduces_ldid_adhoc_signature(self):
        # the dylibs from src/obfdr/build.sh are signed with `ldid -S -Cadhoc`
        self.assert_reproduces(OBFDR, flags=2)
        self.assert_reproduces(OBHOOK)

    def test_decodes_stock_der_entitlements(self):
        if not os.path.exists(RDSETUP):
            self.skipTest('payload/setup/rdsetup is missing')
        blobs = signature_blobs(read(RDSETUP))
        if 7 not in blobs:
            self.skipTest('rdsetup has no DER entitlements')
        xml = plistlib.loads(blobs[5][8:].rstrip(b'\0'))
        self.assertEqual(codesign.decode_der_entitlements(blobs[7][8:]), xml)

    @unittest.skipUnless(shutil.which('codesign'), 'codesign is not available')
    def test_codesign_accepts_output(self):
        if not os.path.exists(RDSETUP):
            self.skipTest('payload/setup/rdsetup is missing')
        data = read(RDSETUP)
        _command, dataoff, _datasize = code_signature(data)
        identifier, entitlements, _flags = signature_details(data)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'signed')
            with open(path, 'wb') as f:
                f.write(codesign.sign(data[:dataoff], identifier, entitlements))
            import subprocess
            details = subprocess.run(['codesign', '-dvvv', path],
                                     capture_output=True, text=True)
            self.assertIn('Identifier=' + identifier, details.stderr)
            shown = [line.split('=', 1)[1].strip() for line in details.stderr.splitlines()
                     if line.startswith('CDHash=')]
            if shown:
                self.assertEqual(macho.cdhash(read(path)), bytes.fromhex(shown[0]))


if __name__ == '__main__':
    unittest.main()
