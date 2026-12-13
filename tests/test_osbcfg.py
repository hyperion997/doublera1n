"""Tests for lib/osbcfg.py's two IPSW trees (no phone, no IPSW contents needed).

    python -m unittest discover -s tests -v
"""
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LIB = os.path.join(ROOT, 'lib')


def build_manifest(trust_cache, cryptex, kernel, device_tree):
    return {'BuildIdentities': [{
        'Info': {'DeviceClass': 'j181ap', 'RestoreBehavior': 'Erase'},
        'Manifest': {'StaticTrustCache': {'Info': {'Path': trust_cache}},
                     'Cryptex1,SystemTrustCache': {'Info': {'Path': cryptex}},
                     'KernelCache': {'Info': {'Path': kernel}},
                     'DeviceTree': {'Info': {'Path': device_tree}}},
    }]}


class SystemIpsw(unittest.TestCase):
    """OS B boots the phone's stock System, so its trust caches must stay on the phone's build even when the
    boot chain is borrowed from a different, still-signed build (OSB_IPSW)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.work = os.path.join(self.tmp, 'work')
        self.chain = os.path.join(self.tmp, 'chain')
        self.system = os.path.join(self.tmp, 'system')
        for root, trust_cache, kernel, dt in (
                (self.chain, 'Firmware/chain.dmg.aea.trustcache', 'kernelcache.chain',
                 'Firmware/all_flash/DeviceTree.chain.im4p'),
                (self.system, 'Firmware/phone.dmg.aea.trustcache', 'kernelcache.phone',
                 'Firmware/all_flash/DeviceTree.phone.im4p')):
            os.makedirs(os.path.join(root, 'Firmware'), exist_ok=True)
            with open(os.path.join(root, 'BuildManifest.plist'), 'wb') as f:
                plistlib.dump(build_manifest(trust_cache, 'Firmware/cryptex.trustcache', kernel, dt), f)

    def query(self, **env):
        """Import osbcfg with this environment (its trees are resolved at import time) and report the paths."""
        code = ("import json, osbcfg; print(json.dumps([osbcfg.ipsw('StaticTrustCache'), "
                "osbcfg.system('StaticTrustCache'), osbcfg.system_has('Cryptex1,SystemTrustCache'), "
                "osbcfg.system('KernelCache'), osbcfg.system('DeviceTree')]))")
        e = dict(os.environ, PYTHONPATH=LIB, OSB_WORK=self.work, OSB_BOARD='j181ap', **env)
        out = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, env=e, check=True)
        return json.loads(out.stdout)

    def test_borrowed_chain_keeps_the_phones_trust_cache(self):
        chain, system, has_cryptex, kernel, dt = self.query(OSB_IPSW=self.chain,
                                                            OSB_SYSTEM_IPSW=self.system)
        self.assertEqual(chain, os.path.join(self.chain, 'Firmware/chain.dmg.aea.trustcache'))
        self.assertEqual(system, os.path.join(self.system, 'Firmware/phone.dmg.aea.trustcache'))
        self.assertTrue(has_cryptex)
        # kernel/DeviceTree patch records were resolved for the phone's build, not the borrowed chain's
        self.assertEqual(kernel, os.path.join(self.system, 'kernelcache.phone'))
        self.assertEqual(dt, os.path.join(self.system, 'Firmware/all_flash/DeviceTree.phone.im4p'))

    def test_one_tree_when_nothing_is_borrowed(self):
        chain, system, _, kernel, dt = self.query(OSB_IPSW=self.chain, OSB_SYSTEM_IPSW=self.chain)
        self.assertEqual(chain, system)
        self.assertEqual(kernel, os.path.join(self.chain, 'kernelcache.chain'))
        self.assertEqual(dt, os.path.join(self.chain, 'Firmware/all_flash/DeviceTree.chain.im4p'))


class OsbBuildInputs(unittest.TestCase):
    """mk_osb/mk_osbjb must patch the phone's own kernel, while the borrowed chain keeps supplying iBEC/firmware."""

    def test_mk_osb_selects_the_system_kernel_and_devicetree(self):
        with tempfile.TemporaryDirectory() as tmp:
            chain, system = os.path.join(tmp, 'chain'), os.path.join(tmp, 'system')
            for root, kernel, dt in ((chain, 'kernelcache.chain', 'Firmware/all_flash/DeviceTree.chain.im4p'),
                                     (system, 'kernelcache.phone', 'Firmware/all_flash/DeviceTree.phone.im4p')):
                os.makedirs(os.path.join(root, 'Firmware'), exist_ok=True)
                with open(os.path.join(root, 'BuildManifest.plist'), 'wb') as f:
                    plistlib.dump(build_manifest('Firmware/trustcache', 'Firmware/cryptex', kernel, dt), f)
            code = ("import mk_osb, mk_osbjb; print(mk_osb.KERNEL); print(mk_osb.DEVICETREE); "
                    "print(mk_osbjb.KERNEL)")
            e = dict(os.environ, PYTHONPATH=LIB, OSB_WORK=os.path.join(tmp, 'work'),
                     OSB_BOARD='j181ap', OSB_IPSW=chain, OSB_SYSTEM_IPSW=system)
            out = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, env=e, check=True)
            self.assertEqual(out.stdout.splitlines(), [
                os.path.join(system, 'kernelcache.phone'),
                os.path.join(system, 'Firmware/all_flash/DeviceTree.phone.im4p'),
                os.path.join(system, 'kernelcache.phone'),
            ])


class HandExtractedTree(unittest.TestCase):
    """No BuildManifest.plist means the fallback file names, and those belong to d421ap's 24B119 tree."""

    def query(self, ipsw, board):
        code = "import osbcfg; print(osbcfg.ipsw('KernelCache'))"
        e = dict(os.environ, PYTHONPATH=LIB, OSB_WORK=os.path.join(ipsw, 'work'),
                 OSB_BOARD=board, OSB_IPSW=ipsw)
        e.pop('OSB_SYSTEM_IPSW', None)
        return subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, env=e)

    def test_another_board_is_refused_instead_of_read_from_d421ap_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = self.query(tmp, 'j181ap')
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('BuildManifest', r.stderr)
            self.assertIn('d421ap', r.stderr)

    def test_d421ap_still_uses_its_hand_extracted_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = self.query(tmp, 'd421ap')
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(os.path.normpath(r.stdout.strip()),
                             os.path.normpath(os.path.join(tmp, 'kernelcache.release.iphone12')))


if __name__ == '__main__':
    unittest.main()
