"""End-to-end test of mk_setuprd's native APFS rewrite (no hdiutil/codesign)."""
import os
import struct
import sys
import tempfile
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

from apfs import reader, writer  # noqa: E402

try:
    import mk_setuprd
except Exception as exc:          # pyimg4 is a runtime dependency of the script, not of the APFS layer
    mk_setuprd = None
    IMPORT_ERROR = exc
else:
    IMPORT_ERROR = None

WHEN = 1704067200000000000


def make_ramdisk(path, compressed=False):
    restored = writer.Entry(name='restored_external', mode=0o100700,
                            uid=501, gid=20, times=(WHEN,) * 4,
                            data=b'old restored_external\n')
    if compressed:
        # Stock restore ramdisks ship restored_external decmpfs-compressed with
        # the payload in the xattr and no data fork at all.
        plain = b'old restored_external\n'
        restored.data = b''
        restored.has_stream = False
        restored.xattrs = {'com.apple.decmpfs': struct.pack(
            '<IIQ', 0x636d7066, 3, len(plain)) + zlib.compress(plain)}
    root = writer.Entry(mode=0o40755, times=(WHEN,) * 4, children=[
        writer.Entry(name='usr', mode=0o40755, times=(WHEN,) * 4, children=[
            writer.Entry(name='local', mode=0o40755, times=(WHEN,) * 4, children=[
                writer.Entry(name='bin', mode=0o40755, times=(WHEN,) * 4, children=[
                    restored,
                    writer.Entry(name='other', mode=0o100755, times=(WHEN,) * 4,
                                 data=b'keep me\n'),
                ]),
                writer.Entry(name='share', mode=0o40755, times=(WHEN,) * 4),
            ]),
        ]),
    ])
    writer.create_container(path, size_bytes=16 << 20,
                            volume=writer.VolumeSpec(name='ramdisk', role=1, root=root),
                            timestamp=WHEN)


class SetupRamdisk(unittest.TestCase):
    def setUp(self):
        if mk_setuprd is None:
            self.skipTest('mk_setuprd cannot be imported: %s' % IMPORT_ERROR)

    def test_rewrite_replaces_payload_and_adds_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, 'ramdisk.raw')
            make_ramdisk(image)
            size = os.path.getsize(image)
            payload = os.path.join(tmp, 'rdsetup')
            with open(payload, 'wb') as f:
                f.write(b'new rdsetup payload\n')
            old = mk_setuprd.RDSETUP
            mk_setuprd.RDSETUP = payload
            try:
                mk_setuprd.rewrite_ramdisk(image, 'install', relay=None)
            finally:
                mk_setuprd.RDSETUP = old
            self.assertEqual(os.path.getsize(image), size)
            with reader.open_image(image) as container:
                volume = container.volume(0)
                self.assertEqual(volume.name, 'ramdisk')
                restored = volume.lookup('/usr/local/bin/restored_external')
                self.assertEqual(volume.read_inode(restored), b'new rdsetup payload\n')
                self.assertEqual(volume.stat(restored).mode & 0o7777, 0o755)
                self.assertEqual(volume.xattr(restored, 'com.apple.decmpfs'), None)
                mode = volume.lookup('/usr/local/share/dualboot/mode')
                self.assertEqual(volume.read_inode(mode), b'install\n')
                self.assertEqual(volume.stat(mode).mode & 0o7777, 0o644)
                self.assertEqual(volume.read_inode(volume.lookup('/usr/local/bin/other')),
                                 b'keep me\n')

    def test_rewrite_replaces_xattr_compressed_stock_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, 'ramdisk.raw')
            make_ramdisk(image, compressed=True)
            with reader.open_image(image) as container:
                volume = container.volume(0)
                self.assertIsNone(volume.stat(volume.lookup(
                    '/usr/local/bin/restored_external')).dstream)
            payload = os.path.join(tmp, 'rdsetup')
            with open(payload, 'wb') as f:
                f.write(b'new rdsetup payload\n')
            old = mk_setuprd.RDSETUP
            mk_setuprd.RDSETUP = payload
            try:
                mk_setuprd.rewrite_ramdisk(image, 'install', relay=None)
            finally:
                mk_setuprd.RDSETUP = old
            with reader.open_image(image) as container:
                volume = container.volume(0)
                inode = volume.lookup('/usr/local/bin/restored_external')
                info = volume.stat(inode)
                self.assertEqual(volume.read_inode(inode), b'new rdsetup payload\n')
                self.assertEqual(info.size, len(b'new rdsetup payload\n'))
                self.assertIsNotNone(info.dstream)
                self.assertIsNone(volume.xattr(inode, 'com.apple.decmpfs'))

    def test_rewrite_is_repeatable(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, 'ramdisk.raw')
            make_ramdisk(image)
            payload = os.path.join(tmp, 'rdsetup')
            with open(payload, 'wb') as f:
                f.write(b'payload\n')
            old = mk_setuprd.RDSETUP
            mk_setuprd.RDSETUP = payload
            try:
                mk_setuprd.rewrite_ramdisk(image, 'install', relay=None)
                mk_setuprd.rewrite_ramdisk(image, 'remove', relay=None)
            finally:
                mk_setuprd.RDSETUP = old
            with reader.open_image(image) as container:
                volume = container.volume(0)
                self.assertEqual(
                    volume.read_inode(volume.lookup('/usr/local/share/dualboot/mode')),
                    b'remove\n')


    def test_rewrite_stages_the_usb_relay_and_its_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, 'ramdisk.raw')
            make_ramdisk(image)
            payload = os.path.join(tmp, 'rdsetup')
            relay = os.path.join(tmp, 'rdsetup_usbrelay')
            with open(payload, 'wb') as f:
                f.write(b'rdsetup child\n')
            with open(relay, 'wb') as f:
                f.write(b'usb relay parent\n')
            old = mk_setuprd.RDSETUP
            mk_setuprd.RDSETUP = payload
            try:
                mk_setuprd.rewrite_ramdisk(image, 'install', relay=relay,
                                           ecid='0012313E11E3C02E')
            finally:
                mk_setuprd.RDSETUP = old
            with reader.open_image(image) as container:
                volume = container.volume(0)
                restored = volume.lookup('/usr/local/bin/restored_external')
                self.assertEqual(volume.read_inode(restored), b'usb relay parent\n')
                child = volume.lookup('/usr/local/bin/rdsetup')
                self.assertEqual(volume.read_inode(child), b'rdsetup child\n')
                serial = volume.lookup('/usr/local/share/dualboot/usb-serial')
                self.assertEqual(volume.read_inode(serial),
                                 b'doublera1n-install-0012313e11e3c02e\n')


if __name__ == '__main__':
    unittest.main()
