"""Tests for the UART boot-failure helpers in lib/common.py."""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import common  # noqa: E402


class BootFailure(unittest.TestCase):
    def test_clean_log_has_no_failure(self):
        self.assertIsNone(common.boot_failure(b'iBoot: starting\r\n[rdsetup] OK\r\n'))

    def test_first_marker_wins(self):
        buf = b'AMFI: code signature validation failed\r\nlater\r\npanic(cpu 0 caller 0xfffffff0)\r\n'
        self.assertEqual(common.boot_failure(buf), (b'panic(cpu ', 47))
        self.assertEqual(common.boot_failure(buf, common.SETUP_FAILURE_MARKERS),
                         (b'AMFI: code signature validation failed', 0))

    def test_amfi_is_not_a_kernel_panic(self):
        buf = b'AMFI: code signature validation failed\r\n'
        self.assertIsNone(common.boot_failure(buf, common.PANIC_MARKERS))

    def test_panic_is_found_after_earlier_output(self):
        buf = b'boot noise\r\npanic(cpu 1 caller 0xfffffff0): userspace watchdog\r\n'
        marker, off = common.boot_failure(buf)
        self.assertEqual(marker, b'panic(cpu ')
        self.assertEqual(off, len(b'boot noise\r\n'))

    def test_failure_text_is_decoded_and_trimmed(self):
        buf = (b'line before\r\npanic(cpu 0 caller 0xfffffff0)\r\n  Kernel panic detail\r\n\r\n'
               b'Debugger called: <panic>\r\nline after\r\n')
        text = common.boot_failure_text(buf, b'panic(cpu ')
        self.assertIn('line before', text)
        self.assertIn('panic(cpu 0 caller 0xfffffff0)', text)
        self.assertIn('Kernel panic detail', text)
        self.assertNotIn('\r', text)
        self.assertNotIn('\n\n', text)

    def test_log_tail_keeps_last_non_empty_lines(self):
        buf = b''.join(b'line %d\r\n' % i for i in range(50)) + b'\r\n'
        lines = common.log_tail(buf, 3).splitlines()
        self.assertEqual(lines, ['line 47', 'line 48', 'line 49'])

    def test_log_tail_can_drop_ticket_hex(self):
        buf = b'[rdsetup] before\r\nTKT 00000 aabbcc 12345678\r\nTKT 00030 ddeeff 9abcdef0\r\n'
        self.assertEqual(common.log_tail(buf, drop=('TKT ',)), '[rdsetup] before')

    def test_rdsetup_stage_ignores_raw_ticket_hex(self):
        buf = (b'kernel noise\r\n[rdsetup] run: /sbin/mount_apfs\r\nTKT 00000 aabbcc 12345678\r\n'
               b'[rdsetup] TICKET dir=' + b'A' * 96 + b' len=48 sha384=' + b'B' * 96 + b' crc=00000000\r\n'
               b'TKT 00000 aabbcc 12345678\r\n')
        self.assertTrue(common.rdsetup_stage(buf).startswith('[rdsetup] TICKET dir='))

    def test_rdsetup_stage_is_empty_before_rdsetup(self):
        self.assertEqual(common.rdsetup_stage(b'kernel noise\r\nTKT 00000 aabbcc 12345678\r\n'), '')


class NoUartSource(unittest.TestCase):
    def test_no_uart_returns_a_null_source_and_opens_no_com_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, 'uart.log')
            with mock.patch.dict(os.environ, {'DUALBOOT_NO_UART': '1'}), \
                 mock.patch.object(common, 'Serial', side_effect=AssertionError('opened a COM port')):
                ser = common.serial_source(log)
                self.assertIsInstance(ser, common.NullSerial)
                self.assertFalse(ser.available())
                self.assertEqual(ser.pump(0.01), b'')
                self.assertEqual(ser.buf, b'')
                ser.close()
            self.assertTrue(os.path.exists(log))


class Nonce(unittest.TestCase):
    def test_bare_hex_is_the_nonce(self):
        self.assertEqual(common.parse_nonce('a94c70cb'), bytes.fromhex('a94c70cb'))

    def test_0x_prefix_and_case_are_accepted(self):
        self.assertEqual(common.parse_nonce(' 0XA94C70cb '), bytes.fromhex('a94c70cb'))

    def test_bad_length_or_characters_are_refused(self):
        for bad in ('0x', 'abc', 'zz', ''):
            with self.assertRaises(ValueError):
                common.parse_nonce(bad, 'ApNonce')


class SerialAvailability(unittest.TestCase):
    def test_available_means_the_port_opens(self):
        # a port another program holds would otherwise pass a `serial_ports()` test and read nothing
        with tempfile.TemporaryDirectory() as tmp:
            ser = common.Serial(os.path.join(tmp, 'uart.log'))
            with mock.patch.object(ser, '_open', return_value=False):
                self.assertFalse(ser.available())
            with mock.patch.object(ser, '_open', return_value=True):
                self.assertTrue(ser.available())
            ser.close()


if __name__ == '__main__':
    unittest.main()
