"""Tests for the host-side helpers in dualboot.py (no phone, no network, no macOS tools).

    python -m unittest discover -s tests -v
"""
import io
import json
import os
import plistlib
import shutil
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import common  # noqa: E402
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

    def env(self):
        return dict(os.environ)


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


class PlatformHints(unittest.TestCase):
    """Command hints have to be pasteable on the host that printed them: the Mac runs ./dualboot.sh, not
    dualboot.cmd, and its shell says export, not $env:."""

    def test_menu_cmd_is_the_hosts_launcher(self):
        with mock.patch.object(dualboot, 'IS_WINDOWS', True):
            self.assertEqual(dualboot.menu_cmd('retry'), 'dualboot.cmd retry')
        with mock.patch.object(dualboot, 'IS_WINDOWS', False):
            self.assertEqual(dualboot.menu_cmd('retry'), './dualboot.sh retry')

    def test_env_cmd_speaks_the_hosts_shell(self):
        with mock.patch.object(dualboot, 'IS_WINDOWS', True):
            self.assertEqual(dualboot.env_cmd('OSB_KERNEL_IPSW', 'C:\\parts'),
                             '$env:OSB_KERNEL_IPSW="C:\\parts"')
        with mock.patch.object(dualboot, 'IS_WINDOWS', False):
            self.assertEqual(dualboot.env_cmd('OSB_KERNEL_IPSW', '/tmp/parts'),
                             'export OSB_KERNEL_IPSW="/tmp/parts"')

    def test_py_cmd_uses_this_hosts_separator(self):
        rel = os.path.join('lib', 'chaincheck.py')
        for windows in (True, False):
            with mock.patch.object(dualboot, 'IS_WINDOWS', windows):
                self.assertTrue(dualboot.py_cmd('lib', 'chaincheck.py').endswith(' ' + rel))

    def test_no_launcher_is_hard_coded_outside_the_helper(self):
        # every hint must go through menu_cmd(); the one literal is the helper's own branch
        src = open(os.path.join(HERE, '..', 'dualboot.py'), encoding='utf-8').read()
        self.assertEqual(src.count("'dualboot.cmd'"), 1)


class LauncherParity(unittest.TestCase):
    """dualboot.cmd and dualboot.sh are one product on two hosts. An action that exists in only one of them is
    how `retry` stayed Windows-only, so this test pins the set."""

    def source(self, name):
        with open(os.path.join(HERE, '..', name), encoding='utf-8') as f:
            return f.read()

    def test_both_launchers_forward_cli_arguments(self):
        self.assertIn('%*', self.source('dualboot.cmd'))
        self.assertIn('"$@"', self.source('dualboot.sh'))

    def test_both_menus_offer_retry_audit_and_parts(self):
        cmd, sh = self.source('dualboot.cmd'), self.source('dualboot.sh')
        for action in ('retry', 'audit', 'parts'):
            self.assertIn(action, cmd, f'dualboot.cmd lost {action}')
            self.assertIn(action, sh, f'dualboot.sh lost {action}')

    def test_the_mac_launcher_uses_the_venv_python(self):
        self.assertIn('.venv/bin/python3', self.source('dualboot.sh'))


class AuditWorkspaces(unittest.TestCase):
    """A phone can own more than one built workspace (an older build next to the current one). The audit
    walks them all; it used to die on "more than one workspace", which made `audit --all` unusable there."""

    def make(self, root, suffix, build, chain):
        d = os.path.join(root, f"0012313e11e3c02e-{build}")
        if chain:
            os.makedirs(os.path.join(d, 'build', chain))
        else:
            os.makedirs(d)
        with open(os.path.join(d, 'state.json'), 'w', encoding='utf-8') as f:
            json.dump({'board': 'j181ap', 'build': build}, f)
        return d

    def test_every_workspace_with_a_chain_is_returned(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = self.make(tmp, '', '23F84', 'chain-stock')
            b = self.make(tmp, '', '24B119', 'chain')
            self.make(tmp, '', '27A1', None)                     # no chain: not a candidate
            os.makedirs(os.path.join(tmp, 'os2-0012313e11e3c02e-24B119', 'build', 'chain'))
            with mock.patch.object(common, 'WORKROOT', tmp), \
                 mock.patch.object(dualboot, 'WORKROOT', tmp), \
                 mock.patch.object(dualboot, 'profile_or_die',
                                   side_effect=lambda board, build: {'board': board, 'build': build}):
                found = dualboot.audit_workspaces('0012313e11e3c02e')
        self.assertEqual([w.root for w in found], [a, b])

    def test_no_chain_at_all_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(dualboot, 'WORKROOT', tmp):
                with self.assertRaises(SystemExit):
                    dualboot.audit_workspaces()


class InputHelpers(unittest.TestCase):
    def test_clean_path_keeps_windows_backslashes(self):
        with mock.patch.object(dualboot, 'IS_WINDOWS', True):
            self.assertEqual(dualboot.clean_path(r'C:\Users\Andrew\some file.ipsw '),
                             r'C:\Users\Andrew\some file.ipsw')

    def test_clean_path_unquotes_and_unescapes_terminal_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            open(os.path.join(tmp, 'a file.ipsw'), 'wb').close()
            old = os.getcwd()
            os.chdir(tmp)
            try:
                with mock.patch.object(dualboot, 'IS_WINDOWS', False):
                    self.assertEqual(dualboot.clean_path("'a file.ipsw' "), 'a file.ipsw')
                    self.assertEqual(dualboot.clean_path(r'a\ file.ipsw'), 'a file.ipsw')
                    self.assertEqual(dualboot.clean_path(r'no\ such\ file'), r'no\ such\ file')
            finally:
                os.chdir(old)

    def test_version_key_orders_numbers(self):
        self.assertEqual(sorted(['27.9', '27.10', '27.2'], key=dualboot.version_key, reverse=True),
                         ['27.10', '27.9', '27.2'])

    def test_choose_index_retries_invalid_input(self):
        with mock.patch('builtins.input', side_effect=['0', 'x', '2']):
            self.assertEqual(dualboot.choose_index('n? ', 3), 1)
        with mock.patch('builtins.input', side_effect=EOFError):
            with self.assertRaises(SystemExit):
                dualboot.choose_index('n? ', 3)

    def test_profile_or_die_reports_a_missing_profile(self):
        with mock.patch.object(dualboot, 'find_profile', return_value=None):
            with self.assertRaises(SystemExit):
                dualboot.profile_or_die('j181ap', '24B156')


class StreamTar(unittest.TestCase):
    @staticmethod
    def run_stream(host_rc, remote_rc):
        class FakeTar:
            def __init__(self):
                self.stdout = io.BytesIO()
            def wait(self):
                return host_rc

        seen = {}

        def fake_run(cmd, **kw):
            seen['cmd'] = cmd
            return mock.Mock(returncode=remote_rc, stdout='', stderr='remote error' if remote_rc else '')

        with mock.patch.object(dualboot.subprocess, 'Popen', return_value=FakeTar()), \
             mock.patch.object(dualboot.subprocess, 'run', side_effect=fake_run):
            ssh = mock.Mock()
            ssh._base.return_value = []
            ok = dualboot.stream_tar(ssh, 'src', ['item'], '/dest')
        return ok, seen['cmd']

    def test_both_exit_codes_are_checked(self):
        ok, cmd = self.run_stream(0, 0)
        self.assertTrue(ok)
        self.assertNotIn('echo done', ' '.join(cmd))
        self.assertFalse(self.run_stream(1, 0)[0])
        self.assertFalse(self.run_stream(0, 1)[0])


class WorkspaceSave(unittest.TestCase):
    def test_state_is_written_atomically(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = {'build': 'TESTBUILD', 'dir': tmp}
            with mock.patch.object(common, 'WORKROOT', tmp):
                ws = common.Workspace('0011223344556677', profile)
                ws.state.update(installed=True)
                ws.save()
                self.assertTrue(os.path.exists(ws.state_file))
                self.assertFalse(os.path.exists(ws.state_file + '.tmp'))
                with open(ws.state_file, encoding='utf-8') as f:
                    self.assertEqual(json.load(f), {'installed': True})

    def test_workspace_rejects_a_missing_profile(self):
        with self.assertRaises(ValueError):
            common.Workspace('0011223344556677', None)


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


class TicketRequest(unittest.TestCase):
    """The setup chain uses the Erase identity, so its ticket must be requested for that identity too."""

    def prepare(self, tmp, state):
        ws = FakeWorkspace(tmp, state)
        ws.profile = {'product_types': ['j181ap'], 'build': '24B119', 'board': 'j181ap'}
        os.makedirs(ws.p('out'))
        os.makedirs(ws.p('build/ipsw/Firmware/all_flash'))
        open(ws.p('build/ipsw/BuildManifest.plist'), 'wb').close()
        open(ws.p('build/ipsw/Firmware/all_flash/sep-firmware.j181.RELEASE.im4p'), 'wb').close()
        open(ws.p('out/apticket.im4m'), 'wb').close()
        open(ws.p('out/rsep.img4'), 'wb').close()
        precheck = types.SimpleNamespace(apple_build=lambda *a: None)
        calls = []

        def run(*args, **kw):
            calls.append(args)
            return mock.Mock(returncode=0, stdout='', stderr='')

        with mock.patch.dict(sys.modules, {'precheck': precheck}), \
             mock.patch.object(dualboot, 'run', side_effect=run), \
             mock.patch.object(dualboot, 'irec_query', return_value={'NONC': 'aa', 'SNON': 'bb', 'ECID': '0x1'}), \
             mock.patch.object(dualboot, 'ticket_matches_device', return_value=True):
            dualboot.prepare_tickets(ws)
        return ws, calls

    def test_requests_the_erase_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws, calls = self.prepare(tmp, {})
            self.assertTrue(calls)
            self.assertIn('get_apticket.py', calls[0][1])
            self.assertEqual(calls[0][calls[0].index('--behavior') + 1], 'Erase')
            self.assertEqual(ws.state['ticket_behavior'], 'Erase')

    def test_reuses_only_an_erase_ticket(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, calls = self.prepare(tmp, {'ticket_build': '24B119', 'ticket_behavior': 'Erase'})
            self.assertEqual(calls, [])
        with tempfile.TemporaryDirectory() as tmp:
            _, calls = self.prepare(tmp, {'ticket_build': '24B119', 'ticket_behavior': 'Update'})
            self.assertTrue(calls)


class NoUartSetup(unittest.TestCase):
    """With no UART, setup_boot must read the rdsetup transcript from the USB relay and never require a port."""

    def test_relay_only_setup(self):
        class FakeRelay:
            def __init__(self, ecid, mode, logpath):
                self.prior = None
                self.sent = False

            def poll(self):
                if self.sent:
                    return b''
                self.sent = True
                return b'[rdsetup] run: /sbin/mount_apfs\nSETUP DONE\n'

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(dualboot, 'serial_source',
                               side_effect=lambda log: common.NullSerial(log)), \
             mock.patch('setup_usb.Relay', FakeRelay), \
             mock.patch('setup_usb.ramdisk_uses_relay', return_value=True), \
             mock.patch('setup_usb.enabled', return_value=True), \
             mock.patch.object(dualboot, 'current_device', return_value=({}, False)), \
             mock.patch.object(dualboot, 'run_boot_chain', return_value=(0, 'chain.log')):
            os.makedirs(os.path.join(tmp, 'logs'))
            ws = FakeWorkspace(tmp)
            ws.ecid = '0012313e11e3c02e'
            buf = dualboot.setup_boot(ws, 'install')
        self.assertIn(b'SETUP DONE', buf)
        self.assertIn(b'[rdsetup] run: /sbin/mount_apfs', buf)


    def test_a_rebuilt_iBoot_is_never_resumed(self):
        """The running iBEC would still be the old payload, so rebuilding forces a fresh pwned DFU."""
        class FakeRelay(object):
            def __init__(self, *a): self.prior = None; self.sent = False
            def poll(self):
                if self.sent: return b''
                self.sent = True
                return b'SETUP DONE\n'
            def close(self): pass

        calls, waited = [], []
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(dualboot, 'serial_source',
                               side_effect=lambda log: common.NullSerial(log)), \
             mock.patch('setup_usb.Relay', FakeRelay), \
             mock.patch('setup_usb.ramdisk_uses_relay', return_value=True), \
             mock.patch('setup_usb.enabled', return_value=True), \
             mock.patch.object(dualboot, 'current_device', return_value=({}, True)), \
             mock.patch.object(dualboot, 'wait_dfu', side_effect=lambda **kw: waited.append(kw)), \
             mock.patch.object(dualboot, 'run_boot_chain',
                               side_effect=lambda ws, args=(), ser=None, chain_dir=None:
                               (calls.append(tuple(args)), (0, 'chain.log'))[1]):
            os.makedirs(os.path.join(tmp, 'logs'))
            ws = FakeWorkspace(tmp)
            ws.ecid = '0012313e11e3c02e'
            dualboot.setup_boot(ws, 'install', rebuilt=True)
        self.assertEqual(calls, [()])          # no ('--resume',)
        self.assertEqual(waited, [{'pwned': True}])


class SetupChain(unittest.TestCase):
    """DUALBOOT_STOCK_CHAIN rebuilds the mode-specific chain and stays scoped to the setup boot."""

    def make_ws(self, tmp):
        ws = FakeWorkspace(tmp)
        ws.ecid = '0012313e11e3c02e'
        ws.state = {'chain_ipsw': 'C:/chain'}
        ws.calls = []
        ws.py = lambda name, *args, **kw: ws.calls.append((name, args))
        return ws

    def test_stock_mode_rebuilds_setuprd_and_the_stock_chain(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {'DUALBOOT_STOCK_CHAIN': '1'}):
            ws = self.make_ws(tmp)
            dualboot.build_setup_chain(ws, 'remove')
            self.assertEqual([c[0] for c in ws.calls], ['mk_setuprd.py', 'mk_stockchain.py'])
            self.assertEqual([c[1] for c in ws.calls], [('remove',), ('remove',)])
            self.assertNotIn('OSB_CHAIN_DIR', os.environ)

    def test_normal_mode_keeps_the_modified_chain(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {'DUALBOOT_STOCK_CHAIN': '0'}):
            ws = self.make_ws(tmp)
            dualboot.build_setup_chain(ws, 'install')
            self.assertEqual([c[0] for c in ws.calls], ['mk_setuprd.py', 'mk_chain.py', 'mk_kernel.py'])
            self.assertNotIn('OSB_CHAIN_DIR', os.environ)

    def test_chain_dir_is_scoped_to_the_child(self):
        fake = mock.Mock()
        fake.stdout = iter(())
        fake.poll.return_value = 0
        fake.returncode = 0
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'logs'))
            ws = FakeWorkspace(tmp)
            with mock.patch.object(dualboot.subprocess, 'Popen', return_value=fake) as popen:
                dualboot.run_boot_chain(ws, ['--resume'], chain_dir='chain-stock')
            self.assertEqual(popen.call_args.kwargs['env']['OSB_CHAIN_DIR'], 'chain-stock')
            self.assertNotIn('OSB_CHAIN_DIR', os.environ)

    def test_setup_chain_dir_follows_the_stock_flag(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('DUALBOOT_STOCK_CHAIN', None)
            self.assertEqual(dualboot.setup_chain_dir(), 'chain')
        with mock.patch.dict(os.environ, {'DUALBOOT_STOCK_CHAIN': '1'}):
            self.assertEqual(dualboot.setup_chain_dir(), 'chain-stock')

    def test_dualboot_chain_names_any_built_arm(self):
        # the same-build A/B arms live beside chain/ and chain-stock/; naming one must not need a rebuild
        with mock.patch.dict(os.environ, {'DUALBOOT_CHAIN': 'chain-stock-whole24B119'}):
            self.assertEqual(dualboot.setup_chain_dir(), 'chain-stock-whole24B119')
        with mock.patch.dict(os.environ, {'DUALBOOT_CHAIN': 'chain-stock-whole24B119',
                                          'DUALBOOT_STOCK_CHAIN': '1'}):
            self.assertEqual(dualboot.setup_chain_dir(), 'chain-stock-whole24B119')


class ClearDir(unittest.TestCase):
    def test_removes_files_but_keeps_markers_and_subdirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'nested'))
            for name in ('TXM.img4', '.needs-pwn', 'iBSS.raw'):
                open(os.path.join(tmp, name), 'wb').close()
            common.clear_dir(tmp, keep={'.needs-pwn'})
            self.assertEqual(sorted(os.listdir(tmp)), ['.needs-pwn', 'nested'])


class StateFiles(unittest.TestCase):
    def test_corrupt_state_falls_back_to_the_last_good_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, 'state.json')
            common.save_state(p, {'installed': True, 'board': 'j181ap'})
            with open(p, 'w', encoding='utf-8') as f:
                f.write('{"installed": tru')
            self.assertEqual(common.load_state(p), {'installed': True, 'board': 'j181ap'})
            self.assertEqual(common.load_state(os.path.join(tmp, 'missing.json')), {})

    def test_save_state_keeps_the_previous_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, 'state.json')
            common.save_state(p, {'n': 1})
            common.save_state(p, {'n': 2})
            self.assertEqual(common.load_state(p), {'n': 2})
            self.assertEqual(common.load_state(p + '.bak'), {'n': 1})

    def test_workspaces_for_survives_a_corrupt_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, '0012313e11e3c02e-24B119')
            os.makedirs(d)
            with open(os.path.join(d, 'state.json'), 'w', encoding='utf-8') as f:
                f.write('{')
            with mock.patch.object(dualboot, 'WORKROOT', tmp):
                self.assertEqual(dualboot.workspaces_for('0012313e11e3c02e'), [(d, {})])


class InstalledWorkspace(unittest.TestCase):
    def test_a_data_only_workspace_is_recognized_for_update_and_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, '0012313e11e3c02e-24B119')
            os.makedirs(d)
            common.save_state(os.path.join(d, 'state.json'),
                              {'installed': True, 'board': 'j181ap', 'build': '24B119'})
            prof = {'build': '24B119', 'board': 'j181ap', 'dir': tmp}
            fake_ws = object()
            q = {'ECID': '0012313e11e3c02e'}
            with mock.patch.object(dualboot, 'WORKROOT', tmp), \
                 mock.patch.object(dualboot, 'board_of', return_value='j181ap'), \
                 mock.patch.object(dualboot, 'find_profile', return_value=prof), \
                 mock.patch.object(dualboot, 'Workspace', return_value=fake_ws):
                self.assertIsNone(dualboot.installed_ws(q))          # not bootable yet
                self.assertIs(dualboot.installed_ws(q, need_boot=False), fake_ws)


class SetupLog(unittest.TestCase):
    def test_a_missing_serial_log_is_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = FakeWorkspace(tmp)
            ws.ecid = '0012313e11e3c02e'
            out = io.StringIO()
            with mock.patch.object(dualboot, 'serial_source',
                                   side_effect=OSError('cannot follow the UART log')), \
                 redirect_stdout(out):
                with self.assertRaises(SystemExit):
                    dualboot.setup_boot(ws, 'install')
            self.assertIn('DUALBOOT_SERIAL_LOG', out.getvalue())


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


class IRecCommand(unittest.TestCase):
    """The Windows/libusb path sends iBoot boot commands on bRequest 1, as the irecovery CLI does."""

    @staticmethod
    def fake(calls, error=None, fail_on=None, readback=b'rd=md0 nand-enable-reformat=1 -progress '
                                                       b'-restore -v debug=0x2014e',
             zero_error=None):
        class FakeIRecv:
            def __init__(self, timeout=0):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def send_command(self, cmd, b_request=0):
                calls.append((cmd, b_request))
                if error is not None and (fail_on is None or cmd.startswith(fail_on)):
                    raise error

            def getenv(self, name):
                calls.append((f'getenv {name}', 0))
                return readback

            def send_zero_length_download(self):
                calls.append(('zero-length', None))
                if zero_error is not None:
                    raise zero_error

        return FakeIRecv

    def command(self, cmd, calls, error=None, may_disconnect=False, boot_args=None, fail_on=None,
                readback=b'rd=md0 nand-enable-reformat=1 -progress -restore -v debug=0x2014e',
                zero_error=None):
        import common
        with mock.patch.object(common, 'IS_MACOS', False), \
             mock.patch.object(common.shutil, 'which', return_value=None), \
             mock.patch.object(common, 'dfu_or_recovery_on_usb', return_value=True), \
             mock.patch('pymobiledevice3.irecv.IRecv',
                        self.fake(calls, error, fail_on, readback, zero_error)):
            return common.irec_command(cmd, may_disconnect=may_disconnect, boot_args=boot_args)

    def test_go_uses_brequest_1_then_empty_download(self):
        calls = []
        ok, err = self.command('go', calls)
        self.assertTrue(ok, err)
        self.assertEqual(calls, [('go', 1), ('zero-length', None)])

    def test_bootx_sends_empty_download_before_the_command(self):
        calls = []
        ok, err = self.command('bootx', calls)
        self.assertTrue(ok, err)
        self.assertEqual(calls, [('zero-length', None), ('bootx', 1)])

    def test_bootx_sets_restore_boot_args_after_the_empty_download(self):
        calls = []
        args = 'rd=md0 nand-enable-reformat=1 -progress -restore'
        ok, err = self.command('bootx', calls, boot_args=args, readback=args.encode())
        self.assertTrue(ok, err)
        self.assertEqual(calls, [('zero-length', None), (f'setenvnp boot-args {args}', 0),
                                 ('getenv boot-args', 0), ('bootx', 1)])

    def test_bootx_falls_back_to_setenv_when_setenvnp_is_unknown(self):
        calls = []
        args = 'rd=md0 nand-enable-reformat=1 -progress -restore'
        ok, err = self.command('bootx', calls, OSError('LIBUSB_ERROR_PIPE'), boot_args=args,
                               fail_on='setenvnp', readback=args.encode())
        self.assertTrue(ok, err)
        self.assertEqual(calls, [('zero-length', None), (f'setenvnp boot-args {args}', 0),
                                 (f'setenv boot-args {args}', 0), ('getenv boot-args', 0),
                                 ('bootx', 1)])

    def test_boot_args_that_did_not_stick_stop_before_the_jump(self):
        # a protected/refused setenvnp would boot a kernel with no rd=md0/-v: refuse instead of
        # spending a DFU cycle on a panic with nothing readable on the framebuffer
        calls = []
        args = 'rd=md0 -restore -v'
        ok, err = self.command('bootx', calls, boot_args=args, readback=b'')
        self.assertFalse(ok)
        self.assertIn('did not stick', err)
        self.assertNotIn(('bootx', 1), calls)

    def test_a_failed_empty_download_before_bootx_stops_before_the_jump(self):
        # the empty DNLOAD belongs to the bootx path, so a pipe/timeout there must not be
        # mistaken for bootx resetting USB: the kernel was never started
        calls = []
        ok, err = self.command('bootx', calls,
                               OSError('LIBUSB_ERROR_PIPE (the device stalled the request)'),
                               may_disconnect=True,
                               zero_error=OSError('LIBUSB_ERROR_PIPE (the device stalled the request)'))
        self.assertFalse(ok)
        self.assertIn('zero-length DNLOAD before bootx failed', err)
        self.assertEqual(calls, [('zero-length', None)])

    def test_boot_args_that_cannot_be_set_stop_before_the_jump(self):
        calls = []
        args = 'rd=md0 -restore -v'
        ok, err = self.command('bootx', calls, OSError('timeout'), may_disconnect=True,
                               boot_args=args, fail_on='setenv')
        self.assertFalse(ok)
        self.assertIn('boot-args could not be set before bootx', err)
        self.assertNotIn(('bootx', 1), calls)

    def test_an_unreadable_boot_args_does_not_block_the_jump(self):
        # None is "iBoot would not answer getenv", not "the value is wrong"
        calls = []
        args = 'rd=md0 -restore -v'
        ok, err = self.command('bootx', calls, boot_args=args, readback=None)
        self.assertTrue(ok, err)
        self.assertIn(('bootx', 1), calls)

    def test_other_commands_use_brequest_0(self):
        calls = []
        ok, err = self.command('firmware', calls)
        self.assertTrue(ok, err)
        self.assertEqual(calls, [('firmware', 0)])

    def test_a_stalled_boot_command_that_reset_usb_is_accepted(self):
        calls = []
        ok, err = self.command('go', calls, OSError('LIBUSB_ERROR_PIPE (the device stalled the request)'),
                               may_disconnect=True)
        self.assertTrue(ok, err)

    def test_a_stalled_firmware_command_is_a_failure(self):
        calls = []
        ok, err = self.command('firmware', calls, OSError('LIBUSB_ERROR_PIPE (the device stalled the request)'),
                               may_disconnect=True)
        self.assertFalse(ok)
        self.assertIn('LIBUSB_ERROR_PIPE', err)


class CurrentDevice(unittest.TestCase):
    def test_a_brief_usb_gap_does_not_fall_back_to_waiting_for_dfu(self):
        q = {'MODE': 'Recovery', 'NONC': 'ab', 'ECID': '0x1'}
        with mock.patch.object(dualboot, 'irec_query', side_effect=[None, None, q]), \
             mock.patch.object(dualboot.time, 'sleep'), \
             mock.patch.object(dualboot, 'wait_dfu', side_effect=AssertionError('waited for DFU')):
            got, resume = dualboot.current_device()
        self.assertEqual(got, q)
        self.assertTrue(resume)


if __name__ == '__main__':
    unittest.main()
