"""chaincheck: the host-side audit that keeps a bad rebuild from costing a pwned-DFU cycle.

Every failure class here was a real device attempt: a payload tag that is not in the boot manifest
(0x40040006), a chain wrapped with another identity's ticket, and a chain that is simply missing iBSS.raw.
"""
import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from pyimg4 import IM4M, IM4P, IMG4, ManifestImageProperties, ManifestProperty

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import chaincheck  # noqa: E402


def ticket_for(images, nonce=b'\x5a' * 32):
    """images: [(fourcc, payload)] -> IM4M whose DGST entries match those IM4P payloads."""
    m = IM4M()
    m._properties.append(ManifestProperty(fourcc='BNCH', value=nonce))
    m._signature = b'\x00' * 16
    m._certificates = b''
    for fourcc, payload in images:
        im4p = IM4P(fourcc=fourcc, description=fourcc, payload=payload)
        e = ManifestImageProperties(fourcc=fourcc)
        e.add_property(ManifestProperty(fourcc='DGST', value=hashlib.sha384(im4p.output()).digest()))
        # add_image_properties() sorts, and pyimg4 0.8.9 never gave these entries an __lt__; the
        # order is irrelevant to a digest comparison, so append straight onto the list.
        m._images.append(e)
    return m


def write_img4(path, im4p, im4m):
    with open(path, 'wb') as f:
        f.write(IMG4(im4p=im4p, im4m=im4m).output())


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data)


class Analyse(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='chaincheck-')
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.ticket = os.path.join(self.dir, 'apticket.im4m')
        self.chain = os.path.join(self.dir, 'chain')
        os.makedirs(self.chain)
        self.im4m = ticket_for([('rkrn', b'apple kernel'), ('rdtr', b'apple dt'), ('rdsk', b'apple rd'),
                                ('ibec', b'apple ibec')])
        write(self.ticket, self.im4m.output())
        write(os.path.join(self.chain, 'iBSS.raw'), b'ibss')

    def payload(self, name, fourcc, payload, im4m=None):
        write_img4(os.path.join(self.chain, name), IM4P(fourcc=fourcc, description=fourcc, payload=payload),
                   im4m or self.im4m)

    def test_a_matching_stock_payload_is_ok(self):
        self.payload('Kernelcache.img4', 'rkrn', b'apple kernel')
        rows, problems = chaincheck.analyse(self.chain, self.ticket)
        self.assertFalse(problems)
        state = {r[0]: r[2] for r in rows}
        self.assertEqual(state['Kernelcache.img4'], 'ok')

    def test_a_rebuilt_payload_is_reported_as_patched_not_broken(self):
        self.payload('RestoreRamdisk.img4', 'rdsk', b'our ramdisk')
        rows, problems = chaincheck.analyse(self.chain, self.ticket)
        self.assertFalse(problems)
        state = {r[0]: r[2] for r in rows}
        self.assertEqual(state['RestoreRamdisk.img4'], 'patched')

    def test_a_tag_the_manifest_does_not_list_is_fatal(self):
        # the exact 14:0x failure: Apple ships krnl, the restore boot looks up rkrn
        self.payload('Kernelcache.img4', 'krnl', b'apple kernel')
        rows, problems = chaincheck.analyse(self.chain, self.ticket)
        self.assertTrue(problems)
        self.assertIn('not in the ticket', ' '.join(problems))

    def test_a_stock_payload_with_a_foreign_digest_is_fatal(self):
        # anef is stock-only (not in REBUILT), so a digest mismatch is a wrong chain, not a patch
        self.im4m = ticket_for([('rkrn', b'apple kernel'), ('rdtr', b'apple dt'), ('rdsk', b'apple rd'),
                                ('ibec', b'apple ibec'), ('anef', b'apple ane')])
        write(self.ticket, self.im4m.output())
        self.payload('ANE.img4', 'anef', b'a different ANE firmware')
        rows, problems = chaincheck.analyse(self.chain, self.ticket)
        self.assertTrue(problems)
        self.assertIn('digest is not the ticket digest', ' '.join(problems))

    def test_a_payload_wrapped_with_another_ticket_is_a_note_by_default(self):
        # the patched iBoot skips the image4 check; wrapping with a different boot nonce is expected
        other = ticket_for([('rkrn', b'apple kernel')], nonce=b'\x11' * 32)
        self.payload('Kernelcache.img4', 'rkrn', b'apple kernel', im4m=other)
        rows, problems = chaincheck.analyse(self.chain, self.ticket)
        self.assertFalse(problems, problems)
        states = {r[0]: r[2] for r in rows}
        self.assertEqual(states['Kernelcache.img4'], 'ok')

    def test_a_foreign_nonce_is_fatal_with_strict_nonce(self):
        other = ticket_for([('rkrn', b'apple kernel')], nonce=b'\x11' * 32)
        self.payload('Kernelcache.img4', 'rkrn', b'apple kernel', im4m=other)
        rows, problems = chaincheck.analyse(self.chain, self.ticket, strict_nonce=True)
        self.assertTrue(problems)
        self.assertIn('does not match', ' '.join(problems))

    def test_a_stock_payload_from_another_build_is_accepted_when_our_ibec_is_in_the_chain(self):
        # the same-build arms move AOP/StaticTrustCache/SEP as well as the kernel; our iBEC has the DGST
        # compare patched out, so a foreign stock payload boots - it is only a stock iBoot that refuses it
        self.im4m = ticket_for([('rkrn', b'apple kernel'), ('aopf', b'chain AOP'),
                                ('ibec', b'apple ibec')])
        write(self.ticket, self.im4m.output())
        self.payload('iBEC.img4', 'ibec', b'... mBoot-20457.42.X ...')
        self.payload('AOP.img4', 'aopf', b'device AOP')
        rows, problems = chaincheck.analyse(self.chain, self.ticket)
        self.assertFalse(problems, problems)
        states = {r[0]: r[2] for r in rows}
        self.assertEqual(states['AOP.img4'], 'foreign')

    def test_a_foreign_stock_payload_is_still_fatal_with_a_stock_ibec(self):
        self.im4m = ticket_for([('rkrn', b'apple kernel'), ('aopf', b'chain AOP'),
                                ('ibec', b'apple ibec')])
        write(self.ticket, self.im4m.output())
        self.payload('iBEC.img4', 'ibec', b'... mBoot-20457.42.5 ...')     # not stamped ours
        self.payload('AOP.img4', 'aopf', b'device AOP')
        rows, problems = chaincheck.analyse(self.chain, self.ticket)
        self.assertTrue(problems)
        self.assertIn('digest is not the ticket digest', ' '.join(problems))

    def test_a_chain_without_ibss_cannot_start(self):
        self.payload('Kernelcache.img4', 'rkrn', b'apple kernel')
        os.remove(os.path.join(self.chain, 'iBSS.raw'))
        rows, problems = chaincheck.analyse(self.chain, self.ticket)
        self.assertIn('iBSS.raw', ' '.join(problems))

    def test_a_missing_ticket_is_reported_not_raised(self):
        self.payload('Kernelcache.img4', 'rkrn', b'apple kernel')
        os.remove(self.ticket)
        rows, problems = chaincheck.analyse(self.chain, os.path.join(self.dir, 'nope.im4m'))
        self.assertEqual(rows[0][0], 'ticket')
        self.assertEqual(rows[0][2], 'FAIL')

    def test_a_corrupt_ticket_is_reported_not_raised(self):
        self.payload('Kernelcache.img4', 'rkrn', b'apple kernel')
        write(self.ticket, b'not an IM4M')
        rows, problems = chaincheck.analyse(self.chain, self.ticket)
        self.assertEqual(rows[0][2], 'FAIL')
        self.assertIn('does not parse', ' '.join(problems))


class TicketDiscovery(unittest.TestCase):
    def test_an_explicit_ticket_wins(self):
        with tempfile.NamedTemporaryFile(suffix='.im4m') as f:
            self.assertEqual(chaincheck.ticket_path(f.name), f.name)

    def test_falls_back_to_the_workspace_ticket(self):
        with mock.patch.object(chaincheck.osbcfg, 'out', lambda *p: os.path.join('/nonexistent', *p)), \
             mock.patch.object(chaincheck.osbcfg, 'TICKET', '/also/nonexistent'):
            self.assertIsNone(chaincheck.ticket_path())
