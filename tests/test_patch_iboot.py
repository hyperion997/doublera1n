"""iBoot boot-args placement: the literal must live in the mBoot header's alignment gap."""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import kpf  # noqa: E402
import patch_iboot  # noqa: E402

BASE = 0x19C050000


def make_image(layout, content=0x100123, data=0x102000, size=0x200000):
    d = bytearray(b'\xAA' * size)
    base_off, content_off, data_off = layout
    struct.pack_into('<Q', d, base_off, BASE)
    struct.pack_into('<Q', d, content_off, BASE + content)
    struct.pack_into('<Q', d, data_off, BASE + data)
    d[content:data] = b'\0' * (data - content)
    return d


def make_site(d, fmt=0x1000, site=0x2000):
    d[fmt:fmt + 3] = b'%s\0'
    d[fmt - 1] = 0
    struct.pack_into('<I', d, site, patch_iboot.enc_adrp(2, site, fmt))
    struct.pack_into('<I', d, site + 4, patch_iboot.enc_add_imm(2, 2, fmt & 0xFFF))
    struct.pack_into('<I', d, site + 8, 0x910003E0)    # add x0, sp, #0
    struct.pack_into('<I', d, site + 12, 0x52808001)   # mov w1, #0x400
    struct.pack_into('<I', d, site + 16, 0x94000000)   # bl ...


class Layout(unittest.TestCase):
    LAYOUTS = {
        '24B119': (0x380, 0x390, 0x398),
        '23F84': (0x300, 0x310, 0x318),
    }

    def tearDown(self):
        kpf.CONTENT_END = kpf.DATA_START = None

    def test_detects_both_header_offsets(self):
        for name, layout in self.LAYOUTS.items():
            with self.subTest(name=name):
                d = make_image(layout)
                kpf.set_layout(d)
                self.assertEqual(kpf.BASE, BASE)
                self.assertEqual(kpf.CONTENT_END, BASE + 0x100123)
                self.assertEqual(kpf.DATA_START, BASE + 0x102000)
                self.assertEqual(kpf.TEXT_END, 0x102000)

    def test_invalid_content_field_keeps_legacy_layout(self):
        layout = self.LAYOUTS['24B119']
        d = make_image(layout)
        struct.pack_into('<Q', d, layout[1], 0)
        kpf.set_layout(d)
        self.assertIsNone(kpf.CONTENT_END)
        self.assertIsNone(kpf.DATA_START)
        self.assertEqual(kpf.TEXT_END, 0x102000)


class BootArgsSlot(unittest.TestCase):
    def tearDown(self):
        kpf.CONTENT_END = kpf.DATA_START = None

    def test_slot_is_inside_the_empty_gap(self):
        for name, layout in Layout.LAYOUTS.items():
            with self.subTest(name=name):
                d = make_image(layout)
                kpf.set_layout(d)
                slot = patch_iboot.bootargs_slot(d, len(b'-v serial=3\0'))
                lo, hi = kpf.CONTENT_END - BASE, kpf.DATA_START - BASE
                self.assertGreaterEqual(slot, lo)
                self.assertLessEqual(slot + len(b'-v serial=3\0'), hi)
                self.assertEqual(d[slot:slot + len(b'-v serial=3\0')],
                                 b'\0' * len(b'-v serial=3\0'))

    def test_non_empty_gap_is_rejected(self):
        d = make_image(Layout.LAYOUTS['24B119'])
        kpf.set_layout(d)
        d[0x100123] = 0x41
        with self.assertRaises(SystemExit):
            patch_iboot.bootargs_slot(d, 32)

    def test_patch_bootargs_moves_the_format_string(self):
        for name, layout in Layout.LAYOUTS.items():
            with self.subTest(name=name):
                d = make_image(layout)
                make_site(d)
                kpf.set_layout(d)
                site = 0x2000
                log = []
                slot = patch_iboot.patch_bootargs(d, '-v test', log)
                target = (patch_iboot.adrp_target(patch_iboot.u32(d, site), site)
                          + patch_iboot.add_imm(patch_iboot.u32(d, site + 4)))
                self.assertEqual(target, slot)
                self.assertEqual(d[slot:slot + 7], b'-v test')
                self.assertEqual(d[slot + 7], 0)
                self.assertIn('header alignment padding', log[0])
                lo, hi = kpf.CONTENT_END - BASE, kpf.DATA_START - BASE
                self.assertTrue(lo <= slot < hi)


class SecurityMode(unittest.TestCase):
    """CPRO/CSEC: getter pair plus the two bool compares the walk decides on."""

    @staticmethod
    def bl(pc, target):
        return 0x94000000 | (((target - pc) >> 2) & 0x3FFFFFF)

    def make(self, rn=0x17, rt=0):
        d = bytearray(b'\0' * 0x200)
        struct.pack_into('<I', d, 0x40, 0x94000000)                     # bl state_getter
        struct.pack_into('<I', d, 0x44, 0x79000000 | (0x34 << 10) | (rn << 5) | rt)   # strh wt,[xn,#0x68]
        struct.pack_into('<I', d, 0x48, 0x94000001)                     # bl sec_getter
        struct.pack_into('<I', d, 0x4C, 0x79000000 | (0x35 << 10) | (rn << 5) | rt)   # strh wt,[xn,#0x6a]
        for at, lo, hi, err in ((0x80, 0x524F, 0x4350, 0x11001660),    # CPRO, add w0,w19,#5
                                (0xC0, 0x4543, 0x4353, 0x11001A60)):    # CSEC, add w0,w19,#6
            struct.pack_into('<I', d, at, 0x52800000 | (lo << 5))
            struct.pack_into('<I', d, at + 4, 0x72800000 | (1 << 21) | (hi << 5))
            struct.pack_into('<I', d, at + 8, 0xF94017E1)               # ldr x1,[sp,#0x28]
            struct.pack_into('<I', d, at + 12, self.bl(at + 12, 0x180))
            struct.pack_into('<I', d, at + 16, 0xAA0003F4)              # mov x20,x0
            struct.pack_into('<I', d, at + 20, 0x34000000 | (((0x180 - at - 20) >> 2) << 5))
            struct.pack_into('<I', d, at + 24, err)                     # crumb id, then the logger
        struct.pack_into('<I', d, 0x180, 0xD503201F)                    # success epilogue
        return d

    def test_getters_become_a_production_expectation(self):
        d = self.make()
        log = []
        patch_iboot.patch_security_props(d, log)
        self.assertEqual(struct.unpack_from('<I', d, 0x40)[0], 0x52802020)   # mov w0, #0x0101
        self.assertEqual(struct.unpack_from('<I', d, 0x48)[0], 0x52802020)
        self.assertEqual(struct.unpack_from('<I', d, 0x44)[0],
                         0x79000000 | (0x34 << 10) | (0x17 << 5))           # stores untouched
        self.assertIn('expect production', log[0])

    def test_bool_compares_jump_to_success_unconditionally(self):
        d = self.make()
        patch_iboot.patch_security_props(d, [])
        for site in (0x94, 0xD4):
            self.assertEqual(struct.unpack_from('<I', d, site)[0],
                             0x14000000 | (((0x180 - site) >> 2) & 0x3FFFFFF))
            self.assertNotEqual(struct.unpack_from('<I', d, site)[0] >> 24, 0x34)   # not a cbz

    def test_failure_sites_jump_to_success_too(self):
        d = self.make()
        patch_iboot.patch_security_props(d, [])
        for site in (0x98, 0xD8):
            self.assertEqual(struct.unpack_from('<I', d, site)[0],
                             0x14000000 | (((0x180 - site) >> 2) & 0x3FFFFFF))

    def test_missing_pair_fails_loudly(self):
        d = self.make()
        struct.pack_into('<I', d, 0x48, 0xD503201F)   # no BL before the second store
        with self.assertRaises(SystemExit):
            patch_iboot.patch_security_props(d, [])

    def test_missing_bool_branch_fails_loudly(self):
        d = self.make()
        struct.pack_into('<I', d, 0xC0 + 20, 0xD503201F)   # CSEC compare no longer branches
        with self.assertRaises(SystemExit):
            patch_iboot.patch_security_props(d, [])


class BuildTag(unittest.TestCase):
    """The patched iBoot advertises a tagged build string so the running payload is provable."""

    def test_every_build_string_is_tagged_in_place(self):
        d = bytearray(b'\0' * 0x40)
        msg = b'mBoot-20457.42.5\0'
        d[0x10:0x10 + len(msg)] = msg
        d[0x28:0x28 + len(msg)] = msg
        log = []
        patch_iboot.tag_build_version(d, log)
        self.assertEqual(bytes(d[0x10:0x10 + len(msg)]), b'mBoot-20457.42.X\0')
        self.assertEqual(bytes(d[0x28:0x28 + len(msg)]), b'mBoot-20457.42.X\0')
        self.assertIn('2 version string', log[0])

    def test_missing_build_string_fails_loudly(self):
        with self.assertRaises(SystemExit):
            patch_iboot.tag_build_version(bytearray(b'\0' * 0x40), [])


class ManifestProps(unittest.TestCase):
    """DGST and BNCH are the two callers of one named-property compare helper."""

    @staticmethod
    def bl(pc, target):
        imm = (target - pc) >> 2
        return 0x94000000 | (imm & 0x3FFFFFF)

    def make(self):
        d = bytearray(b'\0' * 0x2000)
        entry = 0x1000
        struct.pack_into('<I', d, entry, 0xD503233F)                       # pacibsp
        for at, lo, hi in ((0x40, 0x4348, 0x424e), (0x200, 0x5354, 0x4447)):   # BNCH, DGST
            struct.pack_into('<I', d, at, 0x52800000 | (lo << 5) | 1)
            struct.pack_into('<I', d, at + 4, 0x72800000 | (1 << 21) | (hi << 5) | 1)
            struct.pack_into('<I', d, at + 8, self.bl(at + 8, entry))
        return d, entry

    def test_stubs_the_shared_helper(self):
        d, entry = self.make()
        log = []
        patch_iboot.patch_manifest_props(d, log)
        self.assertEqual(struct.unpack_from('<I', d, entry)[0], 0x52800000)   # mov w0, #0
        self.assertEqual(struct.unpack_from('<I', d, entry + 4)[0], 0xD65F03C0)
        self.assertIn('digest/manifest compare', log[0])

    def test_one_caller_missing_fails_loudly(self):
        d, _ = self.make()
        struct.pack_into('<I', d, 0x208, 0xD503201F)   # DGST pair no longer calls the helper
        with self.assertRaises(SystemExit):
            patch_iboot.patch_manifest_props(d, [])


class DigestVerify(unittest.TestCase):
    BODY = bytes.fromhex("7fc200f1680400540a0440395f0500712101005401200591")

    def make(self):
        d = bytearray(b'\0' * 0x4000)
        entry, body = 0x1000, 0x1050
        struct.pack_into('<I', d, entry - 4, 0xD65F03C0)   # ret before the function
        struct.pack_into('<I', d, entry, 0xD503237F)       # pacibsp
        struct.pack_into('<I', d, entry + 4, 0xD101C3FF)   # sub sp, sp, #0x70
        d[body:body + len(self.BODY)] = self.BODY
        return d, entry

    def test_stubs_the_shared_compare(self):
        d, entry = self.make()
        log = []
        patch_iboot.patch_digest_verify(d, log)
        self.assertEqual(struct.unpack_from('<I', d, entry)[0], 0x52800000)   # mov w0, #0
        self.assertEqual(struct.unpack_from('<I', d, entry + 4)[0], 0xD65F03C0)  # ret
        self.assertIn('accept any digest', log[0])

    def test_a_bare_pacibsp_is_not_a_function_entry(self):
        # 24B156's 0x118c10 is preceded by a mov/branch stub; only a prologue that allocates a frame
        # belongs to the wrapper, otherwise the patch lands in the middle of the previous function.
        d, entry = self.make()
        struct.pack_into('<I', d, 0x1080, 0xD503237F)       # pacibsp with no frame
        patch_iboot.patch_digest_verify(d, [])
        self.assertEqual(struct.unpack_from('<I', d, 0x1080)[0], 0xD503237F)
        self.assertEqual(struct.unpack_from('<I', d, entry)[0], 0x52800000)

    def test_missing_anchor_fails_loudly(self):
        d = bytearray(b'\0' * 0x4000)
        with self.assertRaises(SystemExit):
            patch_iboot.patch_digest_verify(d, [])


class CrumbSalt(unittest.TestCase):
    """--crumb-salt makes every breadcrumb id this build writes differ from stock."""

    BODY = bytes.fromhex('7f2303d5ff4301d1f44f03a9fd7b04a9fd030191f30300aa')

    def make(self):
        d = bytearray(b'\0' * 0x200)
        d[0x80:0x80 + len(self.BODY)] = self.BODY
        struct.pack_into('<I', d, 0x80 + len(self.BODY), 0x94000288)          # bl helper
        struct.pack_into('<I', d, 0x80 + len(self.BODY) + 4, 0x54000281)      # b.ne
        return d

    def test_writer_prologue_gets_the_offset(self):
        d = self.make()
        log = []
        patch_iboot.patch_crumb_salt(d, log)
        at = 0x80 + len(self.BODY) - 4
        self.assertEqual(struct.unpack_from('<I', d, at)[0], 0x11040C13)   # add w19,w0,#0x103
        self.assertIn('40040109', log[0])

    def test_lr_mode_records_the_caller(self):
        d = self.make()
        log = []
        patch_iboot.patch_crumb_lr(d, log)
        at = 0x80 + len(self.BODY) - 4
        self.assertEqual(struct.unpack_from('<I', d, at)[0], 0x110003D3)   # add w19,w30,#0
        self.assertIn('return address', log[0])

    def test_a_wrapper_without_the_flag_branch_is_not_the_writer(self):
        d = self.make()
        struct.pack_into('<I', d, 0x80 + len(self.BODY) + 4, 0xF81E83A8)      # no b.ne
        with self.assertRaises(SystemExit):
            patch_iboot.patch_crumb_salt(d, [])

    def test_missing_writer_fails_loudly(self):
        with self.assertRaises(SystemExit):
            patch_iboot.patch_crumb_salt(bytearray(b'\0' * 0x200), [])


if __name__ == '__main__':
    unittest.main()
