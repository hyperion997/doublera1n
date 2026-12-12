"""USB setup relay helpers: serial naming, snapshot framing and ramdisk variant selection."""
import os
import socket
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import setup_usb  # noqa: E402

try:
    import mk_setuprd
except Exception:                    # pyimg4 is a runtime dependency of mk_setuprd
    mk_setuprd = None


class FakeRelay(object):
    def __init__(self, body, header=None):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.body = body
        self.header = header or b'DBUSB1 0 %d 0\n' % len(body)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
            conn.sendall(self.header + self.body)
            conn.close()
        finally:
            self.sock.close()


class SerialName(unittest.TestCase):
    def test_relay_serial_is_stable(self):
        expected = 'doublera1n-install-0012313e11e3c02e'
        self.assertEqual(setup_usb.relay_serial('0012313E11E3C02E', 'install'), expected)
        if mk_setuprd is not None:
            self.assertEqual(mk_setuprd.relay_serial('0x0012313E11E3C02E', 'install'), expected)

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            setup_usb.relay_serial('0012313e11e3c02e', 'upgrade')


class Snapshot(unittest.TestCase):
    def test_splits_prior_log_and_current_transcript(self):
        prior = b'old setup log\n'
        now = b'[rdsetup] fresh run\n'
        relay = FakeRelay(prior + now, b'DBUSB1 %d %d 0\n' % (len(prior), len(now)))
        try:
            got_prior, got_now = setup_usb.read_snapshot(relay.port)
        finally:
            relay.thread.join(5)
        self.assertEqual(got_prior, prior)
        self.assertEqual(got_now, now)

    def test_rejects_a_bad_header(self):
        relay = FakeRelay(b'hello\n', b'NOT A RELAY\n')
        try:
            with self.assertRaises(ConnectionError):
                setup_usb.read_snapshot(relay.port)
        finally:
            relay.thread.join(5)

    def test_rejects_an_overflowed_transcript(self):
        relay = FakeRelay(b'', b'DBUSB1 0 0 1\n')
        try:
            with self.assertRaises(ConnectionError):
                setup_usb.read_snapshot(relay.port)
        finally:
            relay.thread.join(5)


class PriorLog(unittest.TestCase):
    def test_drops_the_ticket_dump_and_blank_lines(self):
        data = b'install\n\nTKT 00000 abcd 12345678\nTICKET END abcd\nSETUP DONE\n'
        self.assertEqual(setup_usb.prior_lines(data),
                         ['install', 'TICKET END abcd', 'SETUP DONE'])

    def test_keeps_only_the_last_lines(self):
        data = b'\n'.join(b'line %d' % i for i in range(10))
        self.assertEqual(setup_usb.prior_lines(data, limit=3), ['line 7', 'line 8', 'line 9'])

    def test_normalizes_crlf_and_caps_a_very_long_line(self):
        data = b'one\r\ntwo\r\n' + b'x' * 500
        lines = setup_usb.prior_lines(data)
        self.assertEqual(lines[:2], ['one', 'two'])
        self.assertEqual(len(lines[2]), 400)


class Marker(unittest.TestCase):
    class Workspace(object):
        def __init__(self, root):
            self.root = root

        def p(self, *parts):
            return os.path.join(self.root, *parts)

    def test_usb_marker_wins_over_the_host_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'build'))
            with open(os.path.join(tmp, 'build', 'setuprd-install.relay'), 'w') as f:
                f.write('uart\n')
            self.assertFalse(setup_usb.ramdisk_uses_relay(self.Workspace(tmp), 'install', fallback=True))
            with open(os.path.join(tmp, 'build', 'setuprd-install.relay'), 'w') as f:
                f.write('usb 0012313e11e3c02e\n')
            self.assertTrue(setup_usb.ramdisk_uses_relay(self.Workspace(tmp), 'install', fallback=False))

    def test_missing_marker_uses_the_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(setup_usb.ramdisk_uses_relay(self.Workspace(tmp), 'install', fallback=True))
            self.assertFalse(setup_usb.ramdisk_uses_relay(self.Workspace(tmp), 'install', fallback=False))

    def test_opt_out_wins_even_on_a_relay_ramdisk(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'build'))
            with open(os.path.join(tmp, 'build', 'setuprd-install.relay'), 'w') as f:
                f.write('usb 0012313e11e3c02e\n')
            os.environ['OSB_NO_USB_RELAY'] = '1'
            try:
                self.assertFalse(setup_usb.ramdisk_uses_relay(self.Workspace(tmp), 'install', fallback=True))
            finally:
                del os.environ['OSB_NO_USB_RELAY']


if __name__ == '__main__':
    unittest.main()
