"""Tests for the host-side helpers in dualboot.py (no phone, no network, no macOS tools).

    python -m unittest discover -s tests -v
"""
import os
import plistlib
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import dualboot  # noqa: E402
from apfs import writer  # noqa: E402
from unittest import mock  # noqa: E402

WHEN = 1704067200000000000


class FakeWorkspace:
    def __init__(self, root, state=None):
        self.root = root
        self.state = dict(state or {})

    def p(self, *parts):
        return os.path.join(self.root, *parts)

    def save(self):
        pass


class SystemApps(unittest.TestCase):
    def make_image(self, tmp):
        info = plistlib.dumps({'CFBundleExecutable': 'Demo'})

        def entry(name, mode, data=b'', children=None):
            return writer.Entry(name=name, mode=mode, times=(WHEN,) * 4,
                                data=data, children=children)

        root = entry('', 0o40755, children=[
            entry('private', 0o40755, children=[
                entry('var', 0o40755, children=[
                    entry('staged_system_apps', 0o40755, children=[
                        entry('Demo.app', 0o40755, children=[
                            entry('Info.plist', 0o100644, info),
                            entry('Demo', 0o100755, b'exe'),
                        ]),
                        entry('Incomplete.app', 0o40755),
                    ]),
                ]),
            ]),
        ])
        image = os.path.join(tmp, 'rootfs.dmg')
        writer.create_container(image, size_bytes=8 << 20,
                                volume=writer.VolumeSpec(name='rootfs', root=root),
                                timestamp=WHEN)
        return image

    def test_staged_apps_from_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = FakeWorkspace(tmp, {'rootfs_dmg': self.make_image(tmp)})
            self.assertEqual(dualboot._staged_apps(ws), ['Demo.app:Demo'])

    def test_staged_apps_from_extracted_rootfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            info = os.path.join(tmp, 'rootfs/private/var/staged_system_apps/Demo.app/Info.plist')
            os.makedirs(os.path.dirname(info))
            with open(info, 'wb') as f:
                f.write(plistlib.dumps({'CFBundleExecutable': 'Demo'}))
            ws = FakeWorkspace(tmp)
            self.assertEqual(dualboot._staged_apps(ws), ['Demo.app:Demo'])
            self.assertEqual(dualboot._staged_apps(FakeWorkspace(os.path.join(tmp, 'none'))), [])

    def test_missing_image_is_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = FakeWorkspace(tmp, {'rootfs_dmg': os.path.join(tmp, 'gone.dmg')})
            self.assertEqual(dualboot.apfs_source(ws), None)
            self.assertEqual(dualboot._staged_apps(ws), [])


class ImagePaths(unittest.TestCase):
    def test_image_rel(self):
        self.assertEqual(dualboot._image_rel('./private/var'), 'private/var')
        self.assertEqual(dualboot._image_rel('/private/var'), 'private/var')
        self.assertEqual(dualboot._image_rel('.fseventsd'), '.fseventsd')
        self.assertEqual(dualboot._image_rel(' .Trashes '), '.Trashes')


class Os2Steps(unittest.TestCase):
    def test_native_steps(self):
        imgs = {'fs': 'fs.dmg', 'sys': 'os.dmg', 'app': 'app.dmg'}
        steps = dualboot._os2_native_steps(imgs, '24B119')
        self.assertEqual([s[0] for s in steps][0], 'rootfs -> OS2System (~14 GB)')
        sys_step = steps[0]
        self.assertEqual(sys_step[1], 'fs.dmg')
        self.assertIn('private/var', sys_step[3]['excludes'])
        self.assertIn('.fseventsd', sys_step[3]['excludes'])
        data_step = steps[1]
        self.assertEqual(data_step[3]['paths'], ['private/var'])
        self.assertEqual(data_step[3]['strip'], 'private/var')
        self.assertIn('/Cryptexes/ob/os2/24B119/OS', steps[2][2])
        self.assertIn('/Cryptexes/ob/os2/24B119/App', steps[3][2])


class DaemonImport(unittest.TestCase):
    def test_import_from_osb_daemons(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, 'mac-daemons')
            os.makedirs(src)
            for name in dualboot.DAEMON_FILES:
                with open(os.path.join(src, name), 'wb') as f:
                    f.write(b'x')
            ws = FakeWorkspace(os.path.join(tmp, 'ws'))
            old = os.environ.get('OSB_DAEMONS')
            os.environ['OSB_DAEMONS'] = src
            try:
                dualboot.ensure_daemons(ws)
            finally:
                if old is None:
                    del os.environ['OSB_DAEMONS']
                else:
                    os.environ['OSB_DAEMONS'] = old
            for name in dualboot.DAEMON_FILES:
                self.assertTrue(os.path.exists(os.path.join(ws.root, 'build/daemons', name)))

    def test_missing_daemons_fail_before_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = FakeWorkspace(tmp)
            old_env = os.environ.pop('OSB_DAEMONS', None)
            old_macos = dualboot.IS_MACOS
            dualboot.IS_MACOS = False
            try:
                with self.assertRaises(SystemExit):
                    dualboot.check_daemons(ws)
            finally:
                dualboot.IS_MACOS = old_macos
                if old_env is not None:
                    os.environ['OSB_DAEMONS'] = old_env

    def test_bad_osb_daemons_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get('OSB_DAEMONS')
            os.environ['OSB_DAEMONS'] = os.path.join(tmp, 'missing')
            try:
                with self.assertRaises(SystemExit):
                    dualboot.check_daemons(FakeWorkspace(os.path.join(tmp, 'ws')))
            finally:
                if old is None:
                    del os.environ['OSB_DAEMONS']
                else:
                    os.environ['OSB_DAEMONS'] = old


class RootfsNative(unittest.TestCase):
    """The Windows rootfs prep keeps the image, extracts the launchd cache and stock daemons."""

    def make_image(self, tmp):
        when = 1704067200000000000
        src = os.path.join(tmp, 'tree')
        files = [p.lstrip('/') for _, p, _ in dualboot.DAEMONS] + ['System/Library/xpc/launchd.plist']
        for rel in files:
            path = os.path.join(src, *rel.split('/'))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'wb') as f:
                f.write(b'bin:' + rel.encode())
        root = writer.entry_from_directory(src,
                                           mode_for=lambda rel, st, is_dir: 0o755 if is_dir else 0o644)
        image = os.path.join(tmp, 'rootfs.apfs')
        writer.create_container(image, size_bytes=8 << 20,
                                volume=writer.VolumeSpec(name='rootfs', root=root),
                                timestamp=when)
        return image

    def test_extract_and_keep_caller_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = self.make_image(tmp)
            before = os.path.getsize(image)
            ws = FakeWorkspace(os.path.join(tmp, 'ws'))
            dualboot._prepare_rootfs_native(ws, None, dmg=image)
            self.assertTrue(os.path.exists(image))                  # the 2nd iOS reuses this file
            self.assertEqual(os.path.getsize(image), before)
            self.assertEqual(ws.state.get('rootfs_dmg'), os.path.abspath(image))
            for _, path, _ in dualboot.DAEMONS:
                local = ws.p('rootfs', path.lstrip('/'))
                self.assertTrue(os.path.exists(local), local)
                with open(local, 'rb') as f:
                    self.assertEqual(f.read(), b'bin:' + path.lstrip('/').encode())
            self.assertTrue(os.path.exists(ws.p('rootfs/System/Library/xpc/launchd.plist')))

    def test_second_run_is_a_no_op(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = self.make_image(tmp)
            ws = FakeWorkspace(os.path.join(tmp, 'ws'))
            dualboot._prepare_rootfs_native(ws, None, dmg=image)
            stamp = os.path.getmtime(ws.p('rootfs/System/Library/xpc/launchd.plist'))
            dualboot._prepare_rootfs_native(ws, None, dmg=image)
            self.assertEqual(os.path.getmtime(ws.p('rootfs/System/Library/xpc/launchd.plist')), stamp)


class NativeStream(unittest.TestCase):
    """native_stream pipes a tar from the image to the (local, here) receiving tar."""

    @unittest.skipIf(shutil.which('tar') is None, 'tar is not available')
    def test_streams_selected_subtree(self):
        when = 1704067200000000000

        def entry(name, mode, data=b'', children=None):
            return writer.Entry(name=name, mode=mode, times=(when,) * 4,
                                data=data, children=children)

        root = entry('', 0o40755, children=[
            entry('private', 0o40755, children=[
                entry('var', 0o40755, children=[
                    entry('staged_system_apps', 0o40755, children=[
                        entry('Demo.app', 0o40755, children=[
                            entry('Demo', 0o100755, b'payload' * 5000),
                        ]),
                    ]),
                    entry('keep-out', 0o100644, b'no'),
                ]),
            ]),
            entry('System', 0o40755, children=[entry('marker', 0o100644, b'yes')]),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, 'rootfs.dmg')
            writer.create_container(image, size_bytes=8 << 20,
                                    volume=writer.VolumeSpec(name='rootfs', root=root),
                                    timestamp=when)
            wrapper = os.path.join(tmp, 'sshwrap.py')
            with open(wrapper, 'w', encoding='ascii') as f:
                f.write('import re, subprocess, sys\n'
                        'm = re.search(r"-C (\\S+) -xpf", sys.argv[-1])\n'
                        'r = subprocess.run(["tar", "--numeric-owner", "-C", m.group(1), "-xpf", "-"])\n'
                        'print("STREAM-OK") if r.returncode == 0 else None\n'
                        'sys.exit(r.returncode)\n')
            dest = os.path.join(tmp, 'out')
            os.makedirs(dest)
            with mock.patch.object(dualboot, 'ssh_argv', lambda ssh: [sys.executable, wrapper]):
                ok = dualboot.native_stream(mock.Mock(), image, dest,
                                            paths=['private/var/staged_system_apps'],
                                            strip='private/var', what='test apps')
            self.assertTrue(ok)
            got = os.path.join(dest, 'staged_system_apps', 'Demo.app', 'Demo')
            self.assertTrue(os.path.exists(got))
            with open(got, 'rb') as f:
                self.assertEqual(f.read(), b'payload' * 5000)
            self.assertFalse(os.path.exists(os.path.join(dest, 'keep-out')))
            self.assertFalse(os.path.exists(os.path.join(dest, 'System')))
            self.assertFalse(os.path.exists(os.path.join(dest, 'private')))


if __name__ == '__main__':
    unittest.main()
