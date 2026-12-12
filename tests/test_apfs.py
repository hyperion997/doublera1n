"""Tests for the native APFS layer (pure Python, run on any OS): Fletcher-64, LZVN, decmpfs, B-trees,
container round-trip (create -> read) and the DMG reader.

    python -m unittest discover -s tests -v
"""
import base64
import io
import os
import struct
import sys
import tarfile
import tempfile
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

from apfs import util, lzvn, lzfse, lzbitmap, decmpfs, dmg, structs, xfields, reader, writer, stage, btree  # noqa: E402


def lzvn_stream(*ops):
    return b''.join(ops)


EOS = b'\x06' + b'\0' * 7


class Fletcher(unittest.TestCase):
    def test_roundtrip(self):
        block = bytearray(os.urandom(4096))
        util.checksum_block(block)
        self.assertTrue(util.verify_block(bytes(block)))
        block[100] ^= 0x40
        self.assertFalse(util.verify_block(bytes(block)))

    def test_zero_block(self):
        block = bytearray(4096)
        util.checksum_block(block)
        self.assertTrue(util.verify_block(bytes(block)))
        # s1 = s2 = 0 -> lower = upper = 0xffffffff
        self.assertEqual(bytes(block[:8]), b'\xff' * 8)


class LZVN(unittest.TestCase):
    def d(self, stream, size=None):
        return lzvn.decompress(stream, size)

    def test_eos_only(self):
        self.assertEqual(self.d(EOS), b'')

    def test_small_literal(self):
        self.assertEqual(self.d(b'\xe3abc' + EOS), b'abc')

    def test_large_literal(self):
        payload = bytes(range(32))
        self.assertEqual(self.d(b'\xe0\x10' + payload + EOS), payload)

    def test_small_distance(self):
        self.assertEqual(self.d(b'\xe3abc\x00\x03' + EOS), b'abcabc')

    def test_overlapping_distance_one(self):
        self.assertEqual(self.d(b'\xe1x\x28\x01' + EOS), b'x' * 9)

    def test_previous_distance(self):
        self.assertEqual(self.d(b'\xe3abc\x00\x03\x46z' + EOS), b'abcabczbcz')

    def test_medium_distance(self):
        self.assertEqual(self.d(b'\xe5abcde\xa0\x17\x00' + EOS), b'abcdeabcdea')

    def test_large_distance(self):
        self.assertEqual(self.d(b'\xe4wxyz\x0f\x04\x00' + EOS), b'wxyzwxyz')

    def test_small_match(self):
        self.assertEqual(self.d(b'\xe3abc\x00\x03\xf5' + EOS), b'abcabcabcab')

    def test_large_match(self):
        self.assertEqual(self.d(b'\xe3abc\x00\x03\xf0\x10' + EOS), b'abcabc' + b'abc' * 10 + b'ab')

    def test_nop(self):
        self.assertEqual(self.d(b'\x0e\xe1q' + EOS), b'q')

    def test_size_enforced(self):
        with self.assertRaises(lzvn.LZVNError):
            self.d(b'\xe3abc' + EOS, 4)

    def test_truncated(self):
        with self.assertRaises(lzvn.LZVNError):
            self.d(b'\xe3ab')
        with self.assertRaises(lzvn.LZVNError):
            self.d(b'\x06\0\0')

    def test_undefined(self):
        with self.assertRaises(lzvn.LZVNError):
            self.d(b'\x1e' + EOS)

    def test_padding_after_eos_is_ignored(self):
        self.assertEqual(self.d(b'\xe1q' + EOS + b'junk'), b'q')


LZFSE_TEXT = base64.b64decode(
    'YnZ4bmgBAABAAAAA4BBUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdAAf6mxhenkgZG9nLiA4LfD/8BDi'
    'LiAGAAAAAAAAAGJ2eCQ=')
LZFSE_TEXT_PLAIN = b'The quick brown fox jumps over the lazy dog. ' * 8
LZFSE_LZVN = base64.b64decode(
    'YnZ4bkQBAABfAAAA6GFiY2RlZmdoOAjwfuowMTIzNDU2Nzg5OArwQOAgAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBka'
    'GxwdHh8gISIjJCUmJygpKissLS4vODrmOjs8PT4/BgAAAAAAAABidngk')
LZFSE_ZERO = base64.b64decode(
    'YnZ4MgAQAAAEAAAAAAMAcAAAAAAADABQgwAAACSQAAzn11wDAAAAXAMAAADAT/CTfA8AAAAAAAAAAAAAAAAAAADw6AMAAAAA'
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADRW/z9i'
    'dngk')


class LZFSE(unittest.TestCase):
    def test_lzvn_block(self):
        self.assertEqual(lzfse.decompress(LZFSE_TEXT, len(LZFSE_TEXT_PLAIN)), LZFSE_TEXT_PLAIN)

    def test_lzvn_block_2(self):
        plain = (b'abcdefgh' * 20 + b'0123456789' * 10 + bytes(range(64)))
        self.assertEqual(lzfse.decompress(LZFSE_LZVN, len(plain)), plain)

    def test_v2_block(self):
        self.assertEqual(lzfse.decompress(LZFSE_ZERO, 4096), bytes(4096))

    def test_raw_block(self):
        payload = bytes(range(64))
        stream = b'bvx-' + struct.pack('<I', len(payload)) + payload + b'bvx$'
        self.assertEqual(lzfse.decompress(stream), payload)

    def test_eos_only(self):
        self.assertEqual(lzfse.decompress(b'bvx$'), b'')

    def test_size_mismatch(self):
        with self.assertRaises(lzfse.LZFSEError):
            lzfse.decompress(LZFSE_ZERO, 4095)

    def test_bad_magic(self):
        with self.assertRaises(lzfse.LZFSEError):
            lzfse.decompress(b'nope' + b'\0' * 16)

    def test_truncated(self):
        with self.assertRaises(lzfse.LZFSEError):
            lzfse.decompress(LZFSE_ZERO[:-20])


def cmpf(ctype, size, payload=b''):
    return struct.pack('<IIQ', decmpfs.MAGIC, ctype, size) + payload


def _u24(value):
    return bytes((value & 0xFF, (value >> 8) & 0xFF, (value >> 16) & 0xFF))


def zbm_chunk(decmp_len, data=b'', meta_1=b'', meta_2=b'', meta_3=b'', bitmaps=None):
    """One LZBITMAP chunk: 15-byte header, data, three metadata areas, 17 bitmap bytes."""
    bitmaps = bitmaps or [(0, 0)] * 12
    m1 = 15 + len(data)
    m2 = m1 + len(meta_1)
    m3 = m2 + len(meta_2)
    length = m3 + len(meta_3) + 17
    header = _u24(length) + _u24(decmp_len) + _u24(m1) + _u24(m2) + _u24(m3)
    bits = bytearray(17)
    pos = 0
    for bitmap, period_bytes in bitmaps:
        for i in range(8):
            if bitmap >> i & 1:
                bits[pos >> 3] |= 1 << (pos & 7)
            pos += 1
        for i in range(2):
            if period_bytes >> i & 1:
                bits[pos >> 3] |= 1 << (pos & 7)
            pos += 1
    return header + data + meta_1 + meta_2 + meta_3 + bytes(bits)


def zbm_stream(*chunks):
    return lzbitmap.MAGIC + b''.join(chunks) + _u24(6) + _u24(0)


class LZBitmap(unittest.TestCase):
    def test_uncompressed_chunk(self):
        data = b'ABCDEFGHIJ'
        chunk = _u24(6 + len(data)) + _u24(len(data)) + data
        self.assertEqual(lzbitmap.decompress(zbm_stream(chunk)), data)

    def test_literals_then_backreference(self):
        # Bitmap number 0 takes the next byte from metadata area 2 (0xFF = eight literals);
        # bitmap number 3 is the trailing bitmap with all clear bits (copy the 8-byte period).
        chunk = zbm_chunk(16, data=b'ABCDEFGH', meta_2=b'\xff', meta_3=b'\x30',
                          bitmaps=[(0x00, 0)] * 12)
        self.assertEqual(lzbitmap.decompress(zbm_stream(chunk)), b'ABCDEFGH' * 2)

    def test_backreference_reaches_previous_chunk(self):
        first = _u24(6 + 8) + _u24(8) + b'ABCDEFGH'
        second = zbm_chunk(8, meta_3=b'\x03', bitmaps=[(0x00, 0)] * 12)
        self.assertEqual(lzbitmap.decompress(zbm_stream(first, second)), b'ABCDEFGH' * 2)

    def test_repetition_count(self):
        # Bitmap number 3, then a 0xF nibble: four repetitions (count starts at 4).
        chunk = zbm_chunk(32, data=b'01234567' * 4, meta_3=b'\xf3\x00',
                          bitmaps=[(0xFF, 0)] * 12)
        self.assertEqual(lzbitmap.decompress(zbm_stream(chunk)), b'01234567' * 4)

    def test_repetition_count_overflow_is_rejected(self):
        # Number 3, then more 0xF nibbles than a uint16 count can hold.
        chunk = zbm_chunk(16, data=b'0123456789abcdef', meta_3=b'\xf3' + b'\xff' * 3000 + b'\x00',
                          bitmaps=[(0xFF, 0)] * 12)
        with self.assertRaises(lzbitmap.LzBitmapError):
            lzbitmap.decompress(zbm_stream(chunk))

    def test_expected_output_bounds_each_chunk(self):
        data = b'0123456789abcdef'
        chunk = _u24(6 + len(data)) + _u24(len(data)) + data
        stream = zbm_stream(chunk)
        self.assertEqual(lzbitmap.decompress(stream, len(data)), data)
        with self.assertRaises(lzbitmap.LzBitmapError):
            lzbitmap.decompress(stream, len(data) - 1)

    def test_rejects_bad_magic_and_truncation(self):
        with self.assertRaises(lzbitmap.LzBitmapError):
            lzbitmap.decompress(b'ZBM\x08' + _u24(6) + _u24(0))
        with self.assertRaises(lzbitmap.LzBitmapError):
            lzbitmap.decompress(zbm_stream(_u24(6 + 4) + _u24(4) + b'abcd')[:-8])
        with self.assertRaises(lzbitmap.LzBitmapError):
            lzbitmap.decompress(b'ZBM\x09\x01')


class Decmpfs(unittest.TestCase):
    def test_header(self):
        self.assertEqual(decmpfs.parse_header(cmpf(1, 5, b'hello')), (1, 5))
        self.assertIsNone(decmpfs.parse_header(b'not a cmpf value!'))

    def test_type1_raw(self):
        self.assertEqual(decmpfs.decompress(cmpf(1, 5, b'hello')), b'hello')

    def test_type9_raw_marker(self):
        self.assertEqual(decmpfs.decompress(cmpf(9, 5, b'\xcchello')), b'hello')
        with self.assertRaises(decmpfs.DecmpfsError):
            decmpfs.decompress(cmpf(9, 5, b'hello'))

    def test_type3_zlib_attr(self):
        data = b'compressed attribute ' * 40
        self.assertEqual(decmpfs.decompress(cmpf(3, len(data), zlib.compress(data))), data)

    def test_type3_stored_marker(self):
        data = b'stored'
        self.assertEqual(decmpfs.decompress(cmpf(3, len(data), b'\xff' + data)), data)

    def test_type7_lzvn_attr(self):
        stream = b'\xe3abc\x00\x03' + EOS
        self.assertEqual(decmpfs.decompress(cmpf(7, 6, stream)), b'abcabc')

    def test_type7_stored_marker(self):
        self.assertEqual(decmpfs.decompress(cmpf(7, 3, b'\x06abc')), b'abc')

    def test_type11_lzfse_attr(self):
        self.assertEqual(decmpfs.decompress(cmpf(11, 4096, LZFSE_ZERO)), bytes(4096))

    def test_type4_zlib_rsrc(self):
        data = bytes(range(256)) * 300            # 76800 bytes: two chunks
        chunks = [zlib.compress(data[:0x10000]), zlib.compress(data[0x10000:])]
        fork = bytearray(0x100)
        struct.pack_into('>I', fork, 0, 0x100)
        fork += struct.pack('>I', 4 + 8 * len(chunks)) + struct.pack('<I', len(chunks))
        offset = 4 + 8 * len(chunks)
        table = b''
        body = b''
        for chunk in chunks:
            table += struct.pack('<II', offset + len(body), len(chunk))
            body += chunk
        fork += table + body
        self.assertEqual(decmpfs.decompress(cmpf(4, len(data)), bytes(fork)), data)

    def test_type8_lzvn_rsrc(self):
        stream = b'\xe3abc\x00\x03' + EOS
        payload = b'\x06abcabc'                    # LZVN stored-block marker plus the data
        data = b'abcabc'
        fork = struct.pack('<II', 8, 8 + len(payload)) + payload
        self.assertEqual(decmpfs.decompress(cmpf(8, len(data)), fork), data)

    def test_type10_raw_rsrc_multi_chunk(self):
        data = bytes((i * 7) & 0xFF for i in range(70000))
        chunks = [data[:0x10000], data[0x10000:]]
        payloads = [b'\xcc' + chunk for chunk in chunks]
        offsets = [4 * 3]
        for payload in payloads:
            offsets.append(offsets[-1] + len(payload))
        fork = struct.pack('<3I', *offsets) + b''.join(payloads)
        self.assertEqual(decmpfs.decompress(cmpf(10, len(data)), fork), data)

    def test_type12_lzfse_rsrc(self):
        data = bytes(4096)
        payload = LZFSE_ZERO
        fork = struct.pack('<II', 8, 8 + len(payload)) + payload
        self.assertEqual(decmpfs.decompress(cmpf(12, len(data)), fork), data)

    def test_type13_lzbitmap_attr(self):
        self.assertEqual(decmpfs.decompress(cmpf(13, 4, b'\xffabcd')), b'abcd')
        chunk = zbm_chunk(16, data=b'ABCDEFGH', meta_2=b'\xff', meta_3=b'\x30',
                          bitmaps=[(0x00, 0)] * 12)
        self.assertEqual(decmpfs.decompress(cmpf(13, 16, zbm_stream(chunk))), b'ABCDEFGH' * 2)

    def test_type14_lzbitmap_rsrc(self):
        data = b'ABCDEFGH' * 2
        chunk = zbm_chunk(16, data=b'ABCDEFGH', meta_2=b'\xff', meta_3=b'\x30',
                          bitmaps=[(0x00, 0)] * 12)
        stream = zbm_stream(chunk)
        fork = struct.pack('<II', 8, 8 + len(stream)) + stream
        self.assertEqual(decmpfs.decompress(cmpf(14, len(data)), fork), data)

    def test_type14_stored_block(self):
        data = b'a raw block'
        block = b'\xff' + data
        fork = struct.pack('<II', 8, 8 + len(block)) + block
        self.assertEqual(decmpfs.decompress(cmpf(14, len(data)), fork), data)

    def test_absurd_size_is_rejected_before_allocating(self):
        block = b'\xffx'
        fork = struct.pack('<II', 8, 8 + len(block)) + block
        with self.assertRaises(decmpfs.DecmpfsError):
            decmpfs.decompress(cmpf(14, 1 << 62), fork)
        # type 4 shares the path: data offset, chunk count, one table entry, then the chunk
        fork = struct.pack('>I', 0) + struct.pack('<I', 1) + struct.pack('<II', 8, 2) + block
        with self.assertRaises(decmpfs.DecmpfsError):
            decmpfs.decompress(cmpf(4, 1 << 62), fork)

    def test_dataless(self):
        self.assertEqual(decmpfs.decompress(cmpf(0x80000001, 0)), b'')


class BTreeLayout(unittest.TestCase):
    """The TOC offsets are relative to the key area, values count backward from the block end."""

    def test_fixed_root_leaf(self):
        block = bytearray(4096)
        struct.pack_into('<HHI', block, 0x20,
                         structs.BTNODE_ROOT | structs.BTNODE_LEAF | structs.BTNODE_FIXED_KV_SIZE, 0, 2)
        struct.pack_into('<HH', block, 0x28, 0, 32)      # table space (8 entries)
        struct.pack_into('<HH', block, 0x2C, 0, 0)       # free space
        struct.pack_into('<HH', block, 0x30, 0xFFFF, 0)  # key free list
        struct.pack_into('<HH', block, 0x34, 0xFFFF, 0)  # value free list

        key_base = 0x38 + 32
        block[key_base:key_base + 16] = b'K' * 16
        block[key_base + 16:key_base + 32] = b'L' * 16
        end = 4096 - structs.BTREE_INFO_SIZE
        block[end - 16:end] = b'v' * 16
        block[end - 32:end - 16] = b'w' * 16
        struct.pack_into('<HH', block, 0x38, 0, 16)      # first key, first value
        struct.pack_into('<HH', block, 0x3C, 16, 32)     # second key, second value

        node = structs.BTreeNode(bytes(block), 0, 4096)
        spans = node.resolve_entries(16, 16)
        self.assertEqual(node.span_bytes(spans[0][0]), b'K' * 16)
        self.assertEqual(node.span_bytes(spans[1][0]), b'L' * 16)
        self.assertEqual(node.span_bytes(spans[0][1]), b'v' * 16)
        self.assertEqual(node.span_bytes(spans[1][1]), b'w' * 16)

    def test_fixed_leaf_counts_from_block_end(self):
        block = bytearray(4096)
        struct.pack_into('<HHI', block, 0x20,
                         structs.BTNODE_LEAF | structs.BTNODE_FIXED_KV_SIZE, 0, 1)
        struct.pack_into('<HH', block, 0x28, 0, 16)
        key_base = 0x38 + 16
        block[key_base:key_base + 16] = b'K' * 16
        block[4096 - 16:4096] = b'V' * 16
        struct.pack_into('<HH', block, 0x38, 0, 16)

        node = structs.BTreeNode(bytes(block), 0, 4096)
        spans = node.resolve_entries(16, 16)
        self.assertEqual(node.span_bytes(spans[0][0]), b'K' * 16)
        self.assertEqual(node.span_bytes(spans[0][1]), b'V' * 16)

    def test_variable_root_leaf(self):
        block = bytearray(4096)
        struct.pack_into('<HHI', block, 0x20, structs.BTNODE_ROOT | structs.BTNODE_LEAF, 0, 2)
        struct.pack_into('<HH', block, 0x28, 0, 32)
        key_base = 0x38 + 32
        block[key_base:key_base + 8] = b'key-one!'
        block[key_base + 8:key_base + 18] = b'key-two!!!'
        end = 4096 - structs.BTREE_INFO_SIZE
        block[end - 4:end] = b'VAL1'
        block[end - 8:end - 4] = b'VAL2'
        struct.pack_into('<HHHH', block, 0x38, 0, 8, 4, 4)
        struct.pack_into('<HHHH', block, 0x40, 8, 10, 8, 4)

        node = structs.BTreeNode(bytes(block), 0, 4096)
        spans = node.resolve_entries()
        self.assertEqual(node.span_bytes(spans[0][0]), b'key-one!')
        self.assertEqual(node.span_bytes(spans[1][0]), b'key-two!!!')
        self.assertEqual(node.span_bytes(spans[0][1]), b'VAL1')
        self.assertEqual(node.span_bytes(spans[1][1]), b'VAL2')


class SealedTree(unittest.TestCase):
    """Sealed trees store child pointers relative to the root oid and may omit the node header."""

    KEY, VAL = 8, 8

    def fixed_node(self, flags, entries, root=True):
        block = bytearray(4096)
        struct.pack_into('<HHI', block, 0x20, flags, 0, len(entries))
        table_len = 4 * len(entries)
        struct.pack_into('<HH', block, 0x28, 0, table_len)
        key_base = 0x38 + table_len
        end = 4096 - (structs.BTREE_INFO_SIZE if flags & structs.BTNODE_ROOT else 0)
        key_pos, val_pos = key_base, end
        for i, (key, val) in enumerate(entries):
            block[key_pos:key_pos + self.KEY] = key
            val_pos -= self.VAL
            block[val_pos:val_pos + self.VAL] = val
            struct.pack_into('<HH', block, 0x38 + 4 * i, key_pos - key_base, end - val_pos)
            key_pos += self.KEY
        if flags & structs.BTNODE_ROOT:
            struct.pack_into('<IIII', block, 4096 - structs.BTREE_INFO_SIZE, 0, 4096, self.KEY, self.VAL)
        return block

    def _tree(self, root_flags, child_oid):
        leaf = self.fixed_node(structs.BTNODE_LEAF | structs.BTNODE_FIXED_KV_SIZE,
                               [(b'K' * 8, b'V' * 8)], root=False)
        root = self.fixed_node(root_flags | structs.BTNODE_ROOT | structs.BTNODE_FIXED_KV_SIZE,
                               [(b'R' * 8, struct.pack('<Q', child_oid))])
        blocks = {1: root, 2: leaf}
        return blocks

    def test_hashed_child_oids_are_relative_to_the_root(self):
        blocks = self._tree(structs.BTNODE_HASHED | structs.BTNODE_NOHEADER, 0x39)
        seen = []

        def resolve(oid, xid):
            seen.append(oid)
            return {0x486: 1, 0x486 + 0x39: 2}.get(oid)

        tree = btree.Tree(lambda paddr: blocks[paddr], 0x486, xid=1, resolve=resolve)
        self.assertEqual(list(tree.entries()), [(b'K' * 8, b'V' * 8)])
        self.assertEqual(seen, [0x486, 0x486 + 0x39])

    def test_plain_tree_child_oids_are_absolute(self):
        blocks = self._tree(0, 0x39)
        seen = []

        def resolve(oid, xid):
            seen.append(oid)
            return {0x486: 1, 0x39: 2}.get(oid)

        tree = btree.Tree(lambda paddr: blocks[paddr], 0x486, xid=1, resolve=resolve)
        self.assertEqual(list(tree.entries()), [(b'K' * 8, b'V' * 8)])
        self.assertEqual(seen, [0x486, 0x39])


class XFieldPadding(unittest.TestCase):
    def test_values_are_eight_byte_aligned(self):
        blob = bytearray(4 + 2 * 4 + 16)
        struct.pack_into('<HH', blob, 0, 2, 16)          # two fields, 16 used bytes
        struct.pack_into('<BBH', blob, 4, xfields.INO_NAME, 0x02, 3)
        struct.pack_into('<BBH', blob, 8, xfields.INO_DSTREAM, 0x20, 5)
        blob[12:15] = b'abc'
        blob[20:25] = b'hello'
        fields = xfields.parse(bytes(blob))
        self.assertEqual(fields[xfields.INO_NAME], b'abc')
        self.assertEqual(fields[xfields.INO_DSTREAM], b'hello')


def build_dmg(path, name, data, start_sector=0):
    """Write a one-partition flattened DMG with a raw first sector and a zlib remainder."""
    sectors = (len(data) + 511) // 512
    payload_data = data + b'\0' * (sectors * 512 - len(data))
    raw = payload_data[:512]
    rest = payload_data[512:]
    chunks = [(dmg.TYPE_RAW, 0, 1, raw)]
    if rest:
        chunks.append((dmg.TYPE_ZLIB, 1, sectors - 1, zlib.compress(rest)))

    body = b''
    table = b''
    for kind, disk_offset, disk_length, comp in chunks:
        table += struct.pack('>IIQQQQ', kind, 0, disk_offset, disk_length, len(body), len(comp))
        body += comp

    mish = bytearray(204)
    mish[0:4] = b'mish'
    struct.pack_into('>I', mish, 4, 1)
    struct.pack_into('>QQQ', mish, 8, start_sector, sectors, 0)
    struct.pack_into('>II', mish, 32, 1, 1)
    struct.pack_into('>I', mish, 200, len(chunks))
    mish += table

    plist = b'<?xml version="1.0" encoding="UTF-8"?>\n' \
            b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' \
            b'<plist version="1.0"><dict><key>resource-fork</key><dict><key>blkx</key><array><dict>' \
            b'<key>CFName</key><string>' + name.encode() + b'</string>' \
            b'<key>Data</key><data>' + base64.b64encode(bytes(mish)) + b'</data>' \
            b'</dict></array></dict></dict></plist>'

    footer = bytearray(512)
    footer[0:4] = b'koly'
    struct.pack_into('>III', footer, 4, 4, 512, 1)
    struct.pack_into('>QQ', footer, 24, 0, len(body))
    struct.pack_into('>QQ', footer, 216, len(body), len(plist))
    struct.pack_into('>Q', footer, 492, start_sector + sectors)
    with open(path, 'wb') as f:
        f.write(body)
        f.write(plist)
        f.write(bytes(footer))


class DMG(unittest.TestCase):
    def test_adc(self):
        self.assertEqual(dmg._adc(b'\x82abc\x0c\x02'), b'abcabcabc')

    def test_roundtrip(self):
        data = bytes((i * 13) & 0xFF for i in range(200000))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'test.dmg')
            build_dmg(path, 'Apple_APFS', data)
            self.assertTrue(dmg.is_dmg(path))
            with dmg.DMG(path) as image:
                parts = image.partitions
                self.assertEqual(len(parts), 1)
                self.assertEqual(parts[0].name, 'Apple_APFS')
                self.assertEqual(image.apfs_partition().sector_count, parts[0].sector_count)
                out = io.BytesIO()
                image.extract(out, parts[0])
                padded = data + b'\0' * (parts[0].size - len(data))
                self.assertEqual(out.getvalue(), padded)

    def test_seekable_reader_reads_across_chunks(self):
        # open_image() reads DMG-backed APFS through the seekable view; its read() indexes the chunk table
        data = bytes((i * 7) & 0xFF for i in range(150000))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'test.dmg')
            build_dmg(path, 'Apple_APFS', data)
            with dmg.DMG(path) as image:
                part = image.partitions[0]
                reader = image.open_partition(part, seekable=True)
                padded = data + b'\0' * (part.size - len(data))
                self.assertEqual(reader.read(len(padded)), padded)
                reader.seek(400)
                self.assertEqual(reader.read(300), padded[400:700])
                reader.seek(-100, 2)
                self.assertEqual(reader.read(), padded[-100:])

    def test_seekable_reader_honours_partition_start_sector(self):
        # Chunk table offsets are absolute; the reader's cursor is partition-relative.
        data = bytes((i * 11) & 0xFF for i in range(120000))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'offset.dmg')
            build_dmg(path, 'Apple_APFS', data, start_sector=63)
            with dmg.DMG(path) as image:
                part = image.partitions[0]
                self.assertEqual(part.start_sector, 63)
                view = image.open_partition(part, seekable=True)
                padded = data + b'\0' * (part.size - len(data))
                self.assertEqual(view.read(1024), padded[:1024])
                view.seek(1000)
                self.assertEqual(view.read(4096), padded[1000:5096])

    def test_open_image_reads_a_dmg_with_a_partition_offset(self):
        with tempfile.TemporaryDirectory() as tmp:
            apfs_path = os.path.join(tmp, 'disk.apfs')
            writer.create_container(apfs_path, volume=writer.VolumeSpec(name='dmgvol'))
            with open(apfs_path, 'rb') as fh:
                image_bytes = fh.read()
            path = os.path.join(tmp, 'disk.dmg')
            build_dmg(path, 'Apple_APFS', image_bytes, start_sector=40)
            with reader.open_image(path) as container:
                self.assertEqual(container.volume(0).name, 'dmgvol')
            self.assertTrue(reader.is_apfs(path))

    def test_is_apfs_rejects_a_dmg_that_does_not_hold_apfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'other.dmg')
            build_dmg(path, 'Apple_APFS', b'not apfs at all' * 400)
            self.assertTrue(dmg.is_dmg(path))
            self.assertFalse(reader.is_apfs(path))

    def test_not_a_dmg(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'plain.bin')
            with open(path, 'wb') as f:
                f.write(b'\0' * 1024)
            self.assertFalse(dmg.is_dmg(path))
            with self.assertRaises(dmg.DMGError):
                dmg.DMG(path)


class Writer(unittest.TestCase):
    """Round-trip the pure-Python APFS writer through the reader."""

    WHEN = 1704067200000000000

    @staticmethod
    def bytes(n):
        return bytes((i * 7 + 3) & 0xFF for i in range(n))

    @staticmethod
    def cmpf(ctype, size, payload=b''):
        return struct.pack('<IIQ', 0x636d7066, ctype, size) + payload

    @staticmethod
    def zlib_fork(data):
        chunks = [zlib.compress(data[i:i + 0x10000])
                  for i in range(0, len(data), 0x10000)]
        fork = bytearray(0x100)
        struct.pack_into('>I', fork, 0, 0x100)
        fork += struct.pack('>I', 4 + 8 * len(chunks)) + struct.pack('<I', len(chunks))
        offset = 4 + 8 * len(chunks)
        table = bytearray()
        body = bytearray()
        for chunk in chunks:
            table += struct.pack('<II', offset + len(body), len(chunk))
            body += chunk
        return bytes(fork + table + body)

    def test_empty_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'empty.apfs')
            writer.create_container(path, volume=writer.VolumeSpec(name='empty'))
            with reader.open_image(path) as container:
                self.assertEqual(len(container.volumes()), 1)
                volume = container.volume(0)
                self.assertEqual(volume.name, 'empty')
                self.assertEqual(volume.lookup('/'), structs.ROOT_DIR_INO)
                self.assertEqual(volume.list_dir(structs.ROOT_DIR_INO), [])
                self.assertEqual(volume.sb.alloc_count, 5)
                self.assertEqual(volume.sb.total_blocks_alloced, 0)

    def test_volume_superblock_uses_virtual_oid(self):
        """fsck_apfs rejects a volume superblock whose o_oid is its physical address.

        Regression: the superblock was stamped with the block it lives in instead of
        the virtual volume oid that the container object map publishes.  The reader
        ignored o_oid, so only Apple's fsck caught it.
        """
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'vol-oid.apfs')
            writer.create_container(path, volume=writer.VolumeSpec(name='vol-oid'),
                                    timestamp=self.WHEN)
            with reader.open_image(path) as container:
                volume = container.volume(0)
                self.assertEqual(volume.sb.obj.oid, writer._volume_oid(0))
                self.assertNotEqual(volume.sb.obj.oid, volume.block)
                self.assertEqual(volume.sb.obj.type,
                                 writer.OBJ_VIRTUAL | writer.OBJ_FS)

    def test_populated_container(self):
        payload = self.bytes(100 * 1024)
        large_attr = self.bytes(600)
        root = writer.Entry(mode=0o40755, times=(self.WHEN,) * 4, children=[
            writer.Entry(name='usr', mode=0o40755, times=(self.WHEN,) * 4, children=[
                writer.Entry(name='bin', mode=0o40755, times=(self.WHEN,) * 4, children=[
                    writer.Entry(name='hello', mode=0o100755,
                                 times=(self.WHEN,) * 4, uid=501, gid=20,
                                 data=payload),
                ]),
            ]),
            writer.Entry(name='empty', mode=0o100644,
                         times=(self.WHEN,) * 4, data=b''),
            writer.Entry(name='small.txt', mode=0o100640,
                         times=(self.WHEN,) * 4, uid=501, gid=20,
                         data=b'hello apfs\n'),
            writer.Entry(name='link', mode=0o120777,
                         times=(self.WHEN,) * 4, data=b'usr/bin/hello'),
            writer.Entry(name='xattr.bin', mode=0o100600,
                         times=(self.WHEN,) * 4, data=b'xattr payload\n',
                         xattrs={'user.test': b'value', 'user.large': large_attr}),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'pop.apfs')
            writer.create_container(path, volume=writer.VolumeSpec(name='popvol', root=root),
                                    timestamp=self.WHEN)
            with reader.open_image(path) as container:
                volume = container.volume(0)
                self.assertEqual(volume.name, 'popvol')
                self.assertEqual([d.name for d in volume.list_dir(structs.ROOT_DIR_INO)],
                                 ['empty', 'link', 'small.txt', 'usr', 'xattr.bin'])
                hello = volume.lookup('/usr/bin/hello')
                info = volume.stat(hello)
                self.assertEqual(info.mode, 0o100755)
                self.assertEqual((info.uid, info.gid), (501, 20))
                self.assertEqual(volume.read_inode(hello), payload)
                self.assertEqual(volume.read_inode(volume.lookup('/small.txt')), b'hello apfs\n')
                self.assertEqual(volume.read_inode(volume.lookup('/empty')), b'')
                link = volume.lookup('/link')
                self.assertEqual(volume.xattr(link, 'com.apple.fs.symlink').split(b'\0', 1)[0],
                                 b'usr/bin/hello')
                xattr_file = volume.lookup('/xattr.bin')
                self.assertEqual(volume.xattr(xattr_file, 'user.test'), b'value')
                self.assertEqual(volume.xattr(xattr_file, 'user.large'), large_attr)
                self.assertEqual(volume.sb.num_files, 4)
                self.assertEqual(volume.sb.num_directories, 2)
                self.assertEqual(volume.sb.num_symlinks, 1)
                self.assertEqual(volume.sb.alloc_count, 32)
                self.assertEqual(volume.sb.total_blocks_alloced, 27)

    def test_interior_object_map_nodes(self):
        """A tree large enough to spill the object map past one root leaf still reads back.

        Regression: interior object-map nodes were given a raw paddr instead of the
        little-endian child pointer, which only shows up with more than ~110 FS-tree
        nodes (single-node maps hide it).
        """
        count = 4000
        root = writer.Entry(mode=0o40755, times=(self.WHEN,) * 4, children=[
            writer.Entry(name='f%04d' % i, mode=0o100644,
                         times=(self.WHEN,) * 4, data=b'')
            for i in range(count)
        ])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'big.apfs')
            writer.create_container(path, volume=writer.VolumeSpec(name='big', root=root),
                                    timestamp=self.WHEN)
            with reader.open_image(path) as container:
                volume = container.volume(0)
                omap = btree.Tree(container.read_block, volume.omap.omap.tree_oid,
                                  volume.xid, volume.block_size)
                self.assertGreater(omap.root().level, 0)
                self.assertEqual(len(volume.list_dir(structs.ROOT_DIR_INO)), count)
                self.assertEqual(volume.read_inode(volume.lookup('/f3999')), b'')

    def test_container_accepts_a_block_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'device.apfs')
            writer.create_container(path, volume=writer.VolumeSpec(name='devvol'))
            with open(path, 'rb') as fh:
                raw = fh.read()
            with reader.Container(util.BlockDevice(raw)) as container:
                self.assertEqual(container.volume(0).name, 'devvol')

    def test_write_tar_streams_compressed_files(self):
        # Compressed files come back as BytesIO, which has no `.size`; the tar
        # header must use the inode's uncompressed size instead.
        payload = b'compressed tar payload\n' * 300
        cmpf = self.cmpf(3, len(payload), zlib.compress(payload))
        root = writer.Entry(mode=0o40755, times=(self.WHEN,) * 4, children=[
            writer.Entry(name='c.txt', mode=0o100644, times=(self.WHEN,) * 4,
                         data=b'', has_stream=False,
                         xattrs={'com.apple.decmpfs': cmpf}),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'tar.apfs')
            writer.create_container(path, volume=writer.VolumeSpec(name='tarvol', root=root),
                                    timestamp=self.WHEN)
            with reader.open_image(path) as container:
                volume = container.volume(0)
                self.assertEqual(volume.read_inode(volume.lookup('/c.txt')), payload)
                out = io.BytesIO()
                volume.write_tar(out, paths=['/c.txt'])
            out.seek(0)
            with tarfile.open(fileobj=out, mode='r') as tar:
                member = tar.getmember('c.txt')
                self.assertEqual(member.size, len(payload))
                self.assertEqual(tar.extractfile(member).read(), payload)

    def test_create_from_volume_preserves_compressed_files(self):
        attr_plain = b'attribute-compressed payload\n' * 40
        rsrc_plain = self.bytes(180000)
        attr_cmpf = self.cmpf(3, len(attr_plain), zlib.compress(attr_plain))
        rsrc_fork = self.zlib_fork(rsrc_plain)
        root = writer.Entry(mode=0o40755, times=(self.WHEN,) * 4, children=[
            writer.Entry(name='attr.txt', mode=0o100644, times=(self.WHEN,) * 4,
                         data=b'', has_stream=False,
                         xattrs={'com.apple.decmpfs': attr_cmpf}),
            writer.Entry(name='rsrc.bin', mode=0o100600, times=(self.WHEN,) * 4,
                         data=b'', has_stream=False, xattrs={
                             'com.apple.decmpfs': self.cmpf(4, len(rsrc_plain)),
                             'com.apple.ResourceFork': rsrc_fork,
                         }),
            writer.Entry(name='plain', mode=0o100600, times=(self.WHEN,) * 4,
                         data=b'plain data'),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            source_path = os.path.join(tmp, 'cmp-src.apfs')
            target_path = os.path.join(tmp, 'cmp-dst.apfs')
            writer.create_container(source_path,
                                    volume=writer.VolumeSpec(name='cmpvol', root=root),
                                    timestamp=self.WHEN)
            with reader.open_image(source_path) as container:
                source = container.volume(0)
                self.assertEqual(source.read_inode(source.lookup('/attr.txt')), attr_plain)
                self.assertEqual(source.read_inode(source.lookup('/rsrc.bin')), rsrc_plain)
                self.assertIsNone(source.stat(source.lookup('/attr.txt')).dstream)
                writer.create_from_volume(target_path, source)
            with reader.open_image(target_path) as container:
                target = container.volume(0)
                attr_inode = target.lookup('/attr.txt')
                rsrc_inode = target.lookup('/rsrc.bin')
                self.assertEqual(target.read_inode(attr_inode), attr_plain)
                self.assertEqual(target.read_inode(rsrc_inode), rsrc_plain)
                self.assertEqual(target.read_inode(target.lookup('/plain')), b'plain data')
                self.assertEqual(target.xattr(attr_inode, 'com.apple.decmpfs'), attr_cmpf)
                self.assertEqual(target.xattr(rsrc_inode, 'com.apple.ResourceFork'), rsrc_fork)
                for inode, size in ((attr_inode, len(attr_plain)),
                                    (rsrc_inode, len(rsrc_plain))):
                    info = target.stat(inode)
                    self.assertTrue(info.internal_flags & writer.INODE_HAS_UNCOMPRESSED_SIZE)
                    self.assertEqual(info.uncompressed_size, size)
                    self.assertTrue(info.bsd_flags & writer.BSD_COMPRESSED)
                    # No data stream: the size must come from uncompressed_size.
                    self.assertIsNone(info.dstream)
                    self.assertEqual(info.size, size)


class DirectoryTree(unittest.TestCase):
    """entry_from_directory -> writer -> reader round-trip."""

    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, 'tree')
            os.makedirs(os.path.join(src, 'sub'))
            with open(os.path.join(src, 'sub', 'file.txt'), 'wb') as f:
                f.write(b'directory tree\n')
            link = os.path.join(src, 'link')
            try:
                os.symlink('sub/file.txt', link)
            except (OSError, NotImplementedError):
                link = None
            root = writer.entry_from_directory(
                src, mode_for=lambda rel, st, is_dir: 0o755 if is_dir else 0o640)
            image = os.path.join(tmp, 'tree.apfs')
            writer.create_container(image, size_bytes=8 << 20,
                                    volume=writer.VolumeSpec(name='tree', root=root))
            with reader.open_image(image) as container:
                volume = container.volume(0)
                file_inode = volume.lookup('/sub/file.txt')
                self.assertEqual(volume.read_inode(file_inode), b'directory tree\n')
                self.assertEqual(volume.stat(file_inode).mode & 0o7777, 0o640)
                self.assertEqual(volume.stat(volume.lookup('/sub')).mode & 0o7777, 0o755)
                if link is not None:
                    target = volume.xattr(volume.lookup('/link'), 'com.apple.fs.symlink')
                    self.assertEqual(target.split(b'\0', 1)[0], b'sub/file.txt')


class Staging(unittest.TestCase):
    """Tar streaming and manifest-based restaging of an APFS tree."""

    WHEN = 1704067200000000000
    BODY = bytes((i * 11 + 5) & 0xFF for i in range(300000))

    def make_image(self, tmp):
        def e(name, mode, data=b'', children=None, uid=0, gid=0):
            return writer.Entry(name=name, mode=mode, uid=uid, gid=gid,
                                times=(self.WHEN,) * 4, data=data,
                                children=children)
        root = e('', 0o40755, children=[
            e('System', 0o40755, children=[
                e('Library', 0o40755, children=[
                    e('marker', 0o100644, b'system marker\n'),
                ]),
            ]),
            e('private', 0o40755, children=[
                e('var', 0o40755, children=[
                    e('staged_system_apps', 0o40755, children=[
                        e('Demo.app', 0o40755, uid=501, gid=501, children=[
                            e('Demo', 0o100755, self.BODY, uid=501, gid=501),
                            e('Info.plist', 0o100644, b'<plist>demo</plist>\n'),
                            e('link', 0o120777, b'Demo'),
                        ]),
                    ]),
                    e('mobile', 0o40700, children=[
                        e('file', 0o100600, b'mobile\n', uid=501, gid=501),
                    ]),
                ]),
            ]),
        ])
        path = os.path.join(tmp, 'stage.apfs')
        writer.create_container(path, size_bytes=16 << 20,
                                volume=writer.VolumeSpec(name='stage', root=root),
                                timestamp=self.WHEN)
        return path

    @staticmethod
    def tar_members(data):
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as tar:
            return {m.name: m for m in tar.getmembers()}

    def test_stream_slices_and_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = self.make_image(tmp)
            out = io.BytesIO()
            stage.stream_image(image, out, paths=['private/var/staged_system_apps'],
                               strip='private/var')
            members = self.tar_members(out.getvalue())
            self.assertIn('staged_system_apps/Demo.app/Demo', members)
            exe = members['staged_system_apps/Demo.app/Demo']
            self.assertEqual(exe.mode, 0o755)
            self.assertEqual((exe.uid, exe.gid), (501, 501))
            self.assertEqual(members['staged_system_apps/Demo.app/link'].linkname, 'Demo')
            self.assertTrue(members['staged_system_apps/Demo.app/link'].issym())
            self.assertEqual(members['staged_system_apps/Demo.app/Demo'].size,
                             len(self.BODY))
            with tarfile.open(fileobj=io.BytesIO(out.getvalue()), mode='r:') as tar:
                self.assertEqual(tar.extractfile(
                    'staged_system_apps/Demo.app/Demo').read(), self.BODY)
            self.assertNotIn('private/var/mobile', members)
            self.assertNotIn('private', members)      # ancestors are not part of the streamed subtree

    def test_stream_excludes(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = self.make_image(tmp)
            out = io.BytesIO()
            stage.stream_image(image, out, excludes=['private'])
            members = self.tar_members(out.getvalue())
            self.assertIn('System/Library/marker', members)
            self.assertFalse(any(m.startswith('private/') for m in members))

    def test_extract_and_restream_from_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = self.make_image(tmp)
            root = os.path.join(tmp, 'rootfs')
            entries = stage.extract_tree(image, root,
                                         paths=['private/var/staged_system_apps'])
            self.assertTrue(os.path.exists(stage.manifest_path(root)))
            manifest = stage.read_manifest(root)
            self.assertEqual(len(manifest), len(entries))
            out = io.BytesIO()
            stage.stream_directory(root, out, manifest=manifest,
                                   paths=['private/var/staged_system_apps'],
                                   strip='private/var')
            members = self.tar_members(out.getvalue())
            self.assertIn('staged_system_apps/Demo.app/Demo', members)
            self.assertEqual(members['staged_system_apps/Demo.app/Demo'].mode, 0o755)
            self.assertEqual(members['staged_system_apps/Demo.app/link'].linkname, 'Demo')
            with tarfile.open(fileobj=io.BytesIO(out.getvalue()), mode='r:') as tar:
                self.assertEqual(tar.extractfile(
                    'staged_system_apps/Demo.app/Demo').read(), self.BODY)

    def test_apparent_kb(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = self.make_image(tmp)
            got = stage.apparent_kb(image, paths=['private/var/staged_system_apps'])
            self.assertEqual(got, (len(self.BODY) + len(b'<plist>demo</plist>\n')
                                   + 1023) // 1024)

    def test_read_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = self.make_image(tmp)
            got = stage.read_files(image, [
                '/System/Library/marker',
                '/private/var/staged_system_apps/Demo.app/Info.plist',
                '/nope'])
            self.assertEqual(got['/System/Library/marker'], b'system marker\n')
            self.assertEqual(got['/private/var/staged_system_apps/Demo.app/Info.plist'],
                             b'<plist>demo</plist>\n')
            self.assertIsNone(got['/nope'])

    def test_stream_directory_without_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, 'tree')
            os.makedirs(os.path.join(root, 'private', 'var', 'apps'))
            with open(os.path.join(root, 'private', 'var', 'apps', 'keep'), 'wb') as f:
                f.write(b'kept')
            with open(os.path.join(root, 'private', 'other'), 'wb') as f:
                f.write(b'no')
            out = io.BytesIO()
            stage.stream_directory(root, out, paths=['private/var/apps'], strip='private/var')
            members = self.tar_members(out.getvalue())
            self.assertIn('apps/keep', members)
            self.assertNotIn('private', members)
            self.assertFalse(any(m.startswith('private/') for m in members))

    def test_open_inode_reads_in_chunks(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = self.make_image(tmp)
            with reader.open_image(image) as container:
                volume = container.volume(0)
                inode = volume.lookup('/private/var/staged_system_apps/Demo.app/Demo')
                with volume.open_inode(inode) as f:
                    self.assertEqual(f.size, len(self.BODY))
                    chunks = []
                    while True:
                        chunk = f.read(7777)
                        if not chunk:
                            break
                        chunks.append(chunk)
                self.assertEqual(b''.join(chunks), self.BODY)


if __name__ == '__main__':
    unittest.main()
