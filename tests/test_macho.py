"""Tests for the pure-Python Mach-O/CDHash reader.

The synthetic images check layout and slice selection.  The real payload
binaries are checked against their own CodeDirectory page hashes, which proves
the CodeDirectory was located and hashed the way the kernel/codesign does.
"""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import macho  # noqa: E402

ROOT = os.path.dirname(HERE)
REAL = (
    'payload/setup/rdsetup',
    'payload/boot/dyld',
    'payload/boot/obhook.dylib',      # fat: x86_64 + arm64e
    'payload/device/obfdr.dylib',     # fat: x86_64 + arm64e
)

CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0


def make_cd(hash_type=2, hash_size=32, body=b'fake code slots'):
    length = 44 + len(body)
    return struct.pack('>IIIIIIIIIBBBBI',
                       CSMAGIC_CODEDIRECTORY, length, 0x20001, 0,
                       44, 44, 0, 0, 0, hash_size, hash_type, 0, 12, 0) + body


def make_signature(cd):
    slots = 1
    offset = 12 + 8 * slots
    return (struct.pack('>III', CSMAGIC_EMBEDDED_SIGNATURE, offset + len(cd), slots) +
            struct.pack('>II', 0, offset) + cd)


def make_thin(cd, cputype=0x0100000C, cpusubtype=0):
    signature = make_signature(cd)
    dataoff = 0x200
    header = struct.pack('<IIIIIIII', 0xFEEDFACF, cputype, cpusubtype, 2, 1, 16, 0, 0)
    command = struct.pack('<IIII', 0x1D, 16, dataoff, len(signature))
    return header + command + bytes(dataoff - len(header) - len(command)) + signature


def make_fat(slices):
    """slices: [(cputype, cpusubtype, blob)] -> a fat Mach-O aligned on 4 KiB."""
    table = b''.join(struct.pack('>IIIII', ct, st, 0, len(blob), 12)
                     for ct, st, blob in slices)
    prefix = struct.pack('>II', 0xCAFEBABE, len(slices)) + table
    body = bytearray(prefix)
    body += bytes(0x1000 - len(body))
    entries = b''
    for ct, st, blob in slices:
        offset = len(body)
        entries += struct.pack('>IIIII', ct, st, offset, len(blob), 12)
        body += blob
        body += bytes(-len(body) % 0x1000)
    header = struct.pack('>II', 0xCAFEBABE, len(slices)) + entries
    body[:len(header)] = header
    return bytes(body)


class Synthetic(unittest.TestCase):
    def test_thin_sha256(self):
        cd = make_cd()
        image = make_thin(cd)
        self.assertEqual(macho.cdhash(image), hashlib.sha256(cd).digest()[:20])

    def test_thin_sha1(self):
        cd = make_cd(hash_type=1, hash_size=20)
        image = make_thin(cd)
        self.assertEqual(macho.cdhash(image), hashlib.sha1(cd).digest())

    def test_fat_prefers_arm64e(self):
        x86 = make_cd(body=b'x86_64 directory')
        arm = make_cd(body=b'arm64e directory')
        image = make_fat([
            (0x01000007, 3, make_thin(x86, 0x01000007, 3)),
            (0x0100000C, 0x80000002, make_thin(arm, 0x0100000C, 0x80000002)),
        ])
        self.assertEqual(macho.cdhash(image), hashlib.sha256(arm).digest()[:20])
        self.assertEqual(macho.cdhash(image, arch='x86_64'),
                         hashlib.sha256(x86).digest()[:20])
        self.assertEqual(macho.cdhash(image, arch='arm64e'),
                         hashlib.sha256(arm).digest()[:20])

    def test_fat_prefers_arm64_over_x86(self):
        x86 = make_cd(body=b'x86_64 directory')
        arm = make_cd(body=b'arm64 directory')
        image = make_fat([
            (0x01000007, 3, make_thin(x86, 0x01000007, 3)),
            (0x0100000C, 0, make_thin(arm, 0x0100000C, 0)),
        ])
        self.assertEqual(macho.cdhash(image), hashlib.sha256(arm).digest()[:20])

    def test_not_macho(self):
        with self.assertRaises(macho.MachOError):
            macho.cdhash(b'this is not a Mach-O file at all')

    def test_unsigned(self):
        header = struct.pack('<IIIIIIII', 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
        with self.assertRaisesRegex(macho.MachOError, 'LC_CODE_SIGNATURE'):
            macho.cdhash(header)

    def test_bad_hash_type(self):
        cd = make_cd(hash_type=99)
        with self.assertRaisesRegex(macho.MachOError, 'hash type'):
            macho.cdhash(make_thin(cd))


class RealBinaries(unittest.TestCase):
    def verify_code_slots(self, path):
        cputype, cpusubtype, image = macho.select_slice(path)
        cd = macho.code_directory(path)
        (_magic, length, _version, _flags, hash_off, _ident_off, _n_special,
         n_code, code_limit, hash_size, hash_type, _platform, page_size,
         _spare2) = struct.unpack_from('>IIIIIIIIIBBBBI', cd, 0)
        algorithm = {1: 'sha1', 2: 'sha256', 3: 'sha256',
                     4: 'sha384', 5: 'sha512'}[hash_type]
        self.assertLessEqual(code_limit, len(image))
        for i in range(n_code):
            page = image[i << page_size:min((i + 1) << page_size, code_limit)]
            want = cd[hash_off + i * hash_size:hash_off + (i + 1) * hash_size]
            got = hashlib.new(algorithm, page).digest()[:hash_size]
            self.assertEqual(got, want, '%s code slot %d' % (path, i))

    def test_real_payload_cdhashes(self):
        for rel in REAL:
            path = os.path.join(ROOT, rel)
            if not os.path.exists(path):
                self.skipTest('%s is missing' % rel)
            with self.subTest(path=rel):
                self.assertEqual(len(macho.cdhash(path)), 20)
                self.verify_code_slots(path)

    def test_fat_slice_selection(self):
        path = os.path.join(ROOT, 'payload/boot/obhook.dylib')
        if not os.path.exists(path):
            self.skipTest('payload/boot/obhook.dylib is missing')
        cputype, cpusubtype, _image = macho.select_slice(path)
        self.assertEqual(cputype, macho.CPU_TYPE_ARM64)
        self.assertEqual(cpusubtype & macho.CPU_SUBTYPE_MASK, macho.CPU_SUBTYPE_ARM64E)
        self.assertNotEqual(macho.cdhash(path, arch='arm64'), macho.cdhash(path))

    @unittest.skipUnless(shutil.which('codesign'), 'codesign is not available')
    def test_matches_codesign(self):
        path = os.path.join(ROOT, 'payload/setup/rdsetup')
        if not os.path.exists(path):
            self.skipTest('payload/setup/rdsetup is missing')
        result = subprocess.run(['codesign', '-dvvv', path],
                                capture_output=True, text=True)
        expected = [line.split('=', 1)[1].strip() for line in result.stdout.splitlines()
                    if line.startswith('CDHash=')]
        if not expected:
            self.skipTest('codesign produced no CDHash: %s' % result.stderr.strip())
        self.assertEqual(macho.cdhash(path), bytes.fromhex(expected[0]))


if __name__ == '__main__':
    unittest.main()
