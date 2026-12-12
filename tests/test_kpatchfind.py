"""Tests for the semantic patch finder's disambiguation logic (no kernelcache needed)."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import kpatchfind  # noqa: E402

TBNZ_B4_W8 = 0x37201108          # TBNZ W8,#4
TBNZ_B5_W8 = 0x37281168          # TBNZ W8,#5 (the mount-union test itself)
MOV_X1_XZR = 0xD2800001


class MountUnionPreference(unittest.TestCase):
    """prefer_mount_union breaks a tie only when one candidate has a mount-flag predecessor."""

    def test_single_hit_is_returned_unchanged(self):
        hit = (0x1000, 0x1010, 0x1200)
        self.assertEqual(kpatchfind.prefer_mount_union([hit], {0x1000: TBNZ_B5_W8}), [hit])

    def test_predecessor_on_same_register_wins(self):
        real = (0x1000, 0x1010, 0x1200)
        coincidence = (0x2000, 0x2010, 0x2200)
        words = {0x1000: TBNZ_B5_W8, 0x2000: TBNZ_B5_W8,
                 0xFFC: TBNZ_B4_W8,                  # real: preceded by another flags test on W8
                 0x1FFC: MOV_X1_XZR}                 # coincidence: no adjacent TB
        self.assertEqual(kpatchfind.prefer_mount_union([coincidence, real], words), [real])

    def test_predecessor_on_other_register_does_not_count(self):
        one = (0x1000, 0x1010, 0x1200)
        two = (0x2000, 0x2010, 0x2200)
        words = {0x1000: TBNZ_B5_W8, 0x2000: TBNZ_B5_W8,
                 0xFFC: TBNZ_B4_W8 | 1,              # W9: a different flags register
                 0x1FFC: MOV_X1_XZR}                 # no predecessor at all
        self.assertEqual(kpatchfind.prefer_mount_union([one, two], words), [one, two])

    def test_no_predecessor_leaves_the_ambiguity(self):
        one = (0x1000, 0x1010, 0x1200)
        two = (0x2000, 0x2010, 0x2200)
        words = {0x1000: TBNZ_B5_W8, 0x2000: TBNZ_B5_W8,
                 0xFFC: MOV_X1_XZR, 0x1FFC: MOV_X1_XZR}
        self.assertEqual(kpatchfind.prefer_mount_union([one, two], words), [one, two])


if __name__ == '__main__':
    unittest.main()
