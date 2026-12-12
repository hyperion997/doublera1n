"""The stock diagnostic chain: mode handling and its self-contained inputs."""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import mk_stockchain  # noqa: E402


class Mode(unittest.TestCase):
    def test_default_is_install(self):
        self.assertEqual(mk_stockchain.mode_of([]), 'install')

    def test_mode_is_the_first_plain_argument(self):
        self.assertEqual(mk_stockchain.mode_of(['--all-stock', 'remove']), 'remove')

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(SystemExit) as e:
            mk_stockchain.mode_of(['upgrade'])
        self.assertIn('unknown mode', str(e.exception))


class Retag(unittest.TestCase):
    """bootx matches the im4p's own tag against the manifest, so Apple's file tag must be replaced."""

    class Fake:
        fourcc = 'krnl'

    def test_kernel_gets_the_restore_tag(self):
        p = self.Fake()
        mk_stockchain.retag(p, 'rkrn')
        self.assertEqual(p.fourcc, 'rkrn')

    def test_no_restore_tag_leaves_the_image_alone(self):
        p = self.Fake()
        mk_stockchain.retag(p, None)
        self.assertEqual(p.fourcc, 'krnl')


class Inputs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(self.tmp, ignore_errors=True))
        os.makedirs(os.path.join(self.tmp, 'out'))
        # placeholders: the checks below fail before any image is parsed
        for name in ('iBoot.min.raw', 'rsep.img4', 'apticket.im4m'):
            open(os.path.join(self.tmp, 'out', name), 'wb').close()
        self.patches = [
            mock.patch.object(mk_stockchain, 'MIN_IBOOT', os.path.join(self.tmp, 'out', 'iBoot.min.raw')),
            mock.patch.object(mk_stockchain.osbcfg, 'out', lambda *p: os.path.join(self.tmp, 'out', *p)),
            mock.patch.object(mk_stockchain.osbcfg, 'work', lambda *p: os.path.join(self.tmp, 'work', *p)),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_missing_mode_specific_ramdisk_names_the_mode(self):
        # install would look for setuprd-install; remove must ask for setuprd-remove
        with self.assertRaises(SystemExit) as e:
            mk_stockchain.main(['remove'])
        self.assertIn('remove setup ramdisk', str(e.exception))
        self.assertIn('setuprd-remove.img4', str(e.exception))

    def test_missing_patched_iboot_fails_before_writing(self):
        os.remove(os.path.join(self.tmp, 'out', 'iBoot.min.raw'))
        with self.assertRaises(SystemExit) as e:
            mk_stockchain.main(['install'])
        self.assertIn('patched iBoot', str(e.exception))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, 'work', 'chain-stock')))


if __name__ == '__main__':
    unittest.main()
