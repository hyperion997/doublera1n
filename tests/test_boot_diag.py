"""Tests for the UART boot-failure helpers in lib/common.py and the bootx USB watch in lib/boot_chain.py."""
import contextlib
import io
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


class Breadcrumbs(unittest.TestCase):
    TRACE = b'<COMMIT> <BOOT> 30010(73657000) 3000c(rkrn) 40040006 4003000e(0) <COMMIT>'

    def test_tokens_keep_order_and_details(self):
        toks = common.decode_breadcrumbs(self.TRACE)
        self.assertEqual(toks[:3], ['<COMMIT>', '<BOOT>', '30010(73657000)'])
        self.assertIn('3000c(rkrn)', toks)
        self.assertEqual(toks[-1], '<COMMIT>')

    def test_report_names_the_stage_order_and_known_ids(self):
        lines = common.breadcrumbs_report(self.TRACE)
        self.assertIn('7 tokens', lines[0])
        self.assertIn('last <COMMIT>', lines[0])
        self.assertTrue(any('40040006' in l and 'CSEC' in l for l in lines))
        self.assertTrue(any('4003000e' in l for l in lines))

    def test_report_wraps_inside_the_width(self):
        raw = b' '.join(b'%x(%x)' % (0x30000 + i, i) for i in range(120))
        lines = common.breadcrumbs_report(raw, width=80)
        self.assertGreater(len(lines), 5)
        self.assertTrue(all(len(l) <= 80 for l in lines[1:]), max(len(l) for l in lines[1:]))

    def test_empty_and_garbage_are_an_empty_report(self):
        self.assertEqual(common.breadcrumbs_report(b''), ['boot-breadcrumbs: <empty>'])
        self.assertEqual(common.breadcrumbs_report(b'\x00\xff'), ['boot-breadcrumbs: <empty>'])


class BootxWatch(unittest.TestCase):
    """watch_usb() reads the USB transitions after bootx: a refused boot never drops the device."""

    def watch(self, presence, timeout=30.0):
        import boot_chain
        seq = list(presence)

        def fake_present():
            return seq.pop(0) if len(seq) > 1 else seq[0]

        clock = [0.0]

        class FakeTime:
            @staticmethod
            def time(): return clock[0]

            @staticmethod
            def sleep(s): clock[0] += s

        out = io.StringIO()
        with mock.patch.object(boot_chain, 'present', side_effect=fake_present), \
             mock.patch.object(boot_chain, 'time', FakeTime), \
             contextlib.redirect_stdout(out):
            left, back = boot_chain.watch_usb(timeout=timeout)
        self.log = out.getvalue()
        return left, back

    def test_never_dropping_means_iBoot_refused_before_the_jump(self):
        left, back = self.watch([True])
        self.assertIsNone(left)
        self.assertIsNone(back)
        self.assertNotIn('USB dropped', self.log)

    def test_drop_without_return_means_the_kernel_took_over(self):
        left, back = self.watch([True, False])
        self.assertIsNotNone(left)
        self.assertIsNone(back)
        self.assertIn('USB dropped', self.log)

    def test_return_must_hold_for_a_second(self):
        # a single descriptor read during iBoot teardown must not be reported as an arrival
        left, back = self.watch([True, False, True, False, True, True])
        self.assertIsNotNone(left)
        self.assertIsNotNone(back)
        self.assertGreater(back, left)
        self.assertIn('USB back', self.log)

    def test_a_150ms_teardown_blip_is_still_a_jump(self):
        # the 14:03 run: iBEC dropped at 1.01 s, re-enumerated for ~150 ms, then the kernel took the CPU.
        # Three polls of presence are a teardown blip, not a return to the prompt.
        left, back = self.watch([True, False, True, True, True, False])
        self.assertIsNotNone(left)
        self.assertIsNone(back)
        self.assertIn('USB dropped', self.log)
        self.assertNotIn('USB back', self.log)


class BootxAndWatch(unittest.TestCase):
    """A pre-command failure inside irec_command means bootx was never sent: bootx_and_watch must
    stop there, not watch USB for a jump that cannot happen and call it an iBoot refusal.
    Tries resend a bootx that was sent and refused; a bootx that was not sent stops at once."""

    def run_watch(self, results, watches=((1.01, None),), tries=1):
        import boot_chain
        out = io.StringIO()
        with mock.patch.object(boot_chain, 'recovery', return_value=mock.Mock()), \
             mock.patch.object(boot_chain.usb.util, 'dispose_resources'), \
             mock.patch.object(boot_chain.time, 'sleep'), \
             mock.patch.object(boot_chain.common, 'irec_command',
                               side_effect=list(results)) as send, \
             mock.patch.object(boot_chain, 'watch_usb',
                               side_effect=list(watches)) as watch, \
             contextlib.redirect_stdout(out):
            try:
                got = boot_chain.bootx_and_watch('rd=md0 -restore -v', tries=tries)
                code = None
            except SystemExit as e:
                got, code = None, str(e.code if e.code is not None else e)
        return got, code, out.getvalue(), send, watch

    def test_a_failed_empty_download_stops_before_the_watch(self):
        err = 'zero-length DNLOAD before bootx failed: OSError: pipe'
        got, code, log, send, watch = self.run_watch([(False, err)])
        self.assertIsNone(got)
        self.assertIn('bootx was never sent', code)
        self.assertIn('zero-length DNLOAD before bootx failed', log)
        self.assertNotIn('refused bootx', log)
        watch.assert_not_called()

    def test_unset_boot_args_stop_before_the_watch(self):
        err = 'boot-args could not be set before bootx: OSError: timeout'
        got, code, log, send, watch = self.run_watch([(False, err)])
        self.assertIsNone(got)
        self.assertIn('without rd=md0/-v', code)
        self.assertIn('boot-args could not be set', log)
        watch.assert_not_called()

    def test_a_generic_send_failure_stops_before_the_watch(self):
        err = 'OSError: LIBUSB_ERROR_TIMEOUT'
        got, code, log, send, watch = self.run_watch([(False, err)])
        self.assertIsNone(got)
        self.assertIn('bootx was not sent', code)
        self.assertIn(err, code)
        watch.assert_not_called()

    def test_a_boot_args_failure_never_resends_even_with_tries(self):
        err = "boot-args did not stick: iBoot has ''"
        got, code, log, send, watch = self.run_watch([(False, err)], tries=2)
        self.assertIsNone(got)
        self.assertIn('without rd=md0', code)
        send.assert_called_once()
        watch.assert_not_called()

    def test_a_refused_bootx_still_resends_and_watches_each_attempt(self):
        got, code, log, send, watch = self.run_watch(
            [(True, ''), (True, '')], watches=((None, None), (1.01, None)), tries=2)
        self.assertIsNone(code)
        self.assertEqual(got, (1.01, None))
        self.assertEqual(watch.call_count, 2)
        self.assertIn('refused (attempt 1/2)', log)


class TryCmd(unittest.TestCase):
    """try_cmd() treats a stalled setenv as information: iBoot protects some names and the
    run must continue to bootx with the snapshot check instead of dying at the marker."""

    def test_a_stall_is_false_not_fatal(self):
        import boot_chain
        import usb.core
        dev = mock.Mock()
        dev.ctrl_transfer.side_effect = usb.core.USBError('Pipe error')
        out = io.StringIO()
        with mock.patch.object(boot_chain, 'recovery', return_value=dev), \
             mock.patch.object(boot_chain.usb.util, 'dispose_resources'), \
             mock.patch.object(boot_chain.time, 'sleep'), \
             contextlib.redirect_stdout(out):
            self.assertFalse(boot_chain.try_cmd('setenv boot-breadcrumbs osb-mark'))
        self.assertIn('rejected', out.getvalue())


class CrumbMark(unittest.TestCase):
    """mark_crumbs()/show_crumbs() make the post-bootx trace provable: a surviving marker means this run."""

    def run_mark(self, after, sent=True):
        import boot_chain
        out = io.StringIO()
        with mock.patch.object(boot_chain, 'try_cmd', return_value=sent) as cmd, \
             mock.patch.object(boot_chain, 'getenv', return_value=after), \
             contextlib.redirect_stdout(out):
            boot_chain.mark_crumbs()
        return cmd, out.getvalue()

    def test_marker_written_and_confirmed(self):
        cmd, log = self.run_mark(b'osb-mark')
        cmd.assert_called_once_with('setenv boot-breadcrumbs osb-mark')
        self.assertIn('breadcrumbs marked', log)
        self.assertNotIn('REJECTED', log)

    def test_a_protected_variable_falls_back_without_stopping(self):
        cmd, log = self.run_mark(None, sent=False)
        self.assertIn('REJECTED', log)
        self.assertIn('snapshot', log)

    def test_setenv_that_does_not_stick_is_reported(self):
        _, log = self.run_mark(b'40040006')
        self.assertIn('did not stick', log)

    def test_show_crumbs_flags_a_replay(self):
        import boot_chain
        for raw, expected in ((b'osb-mark 40040006', 'tail is this run'),
                              (b'40040006', 'REPLAY')):
            out = io.StringIO()
            with mock.patch.object(boot_chain, 'getenv', return_value=raw), \
                 contextlib.redirect_stdout(out):
                boot_chain.show_crumbs(raw)
            self.assertIn(expected, out.getvalue())

    def test_probe_reports_length_and_marker(self):
        import boot_chain
        out = io.StringIO()
        with mock.patch.object(boot_chain, 'getenv', return_value=b'osb-mark 40040006'), \
             contextlib.redirect_stdout(out):
            raw = boot_chain.crumb_probe('before bootx')
        self.assertEqual(raw, b'osb-mark 40040006')
        self.assertIn('before bootx: 17 bytes, marker present', out.getvalue())

    def test_previous_panic_is_reported_when_iBoot_has_one(self):
        # the white cursor on the iPad means the kernel console is alive; if the kernel panicked, the
        # only readable copy is the NVRAM `panic` env, and the next boot is the last chance to read it
        import boot_chain
        out = io.StringIO()
        with mock.patch.object(boot_chain, 'getenv', return_value=b'panic: no root device\0'), \
             contextlib.redirect_stdout(out):
            boot_chain.show_prev_panic()
        self.assertIn('NVRAM panic from the last run: panic: no root device', out.getvalue())

    def test_no_previous_panic_prints_nothing(self):
        import boot_chain
        for value in (b'', b'\0', None):
            out = io.StringIO()
            with mock.patch.object(boot_chain, 'getenv', return_value=value), \
                 contextlib.redirect_stdout(out):
                boot_chain.show_prev_panic()
            self.assertEqual(out.getvalue(), '')

    def test_verdict_dates_the_tail_from_the_pre_bootx_snapshot(self):
        import boot_chain
        pre = b'<BOOT> 3000c(rkrn) 40040006 <COMMIT>'
        cases = (
            (b'osb-mark ' + pre, 'tail is this run'),
            (pre, 'REPLAY'),
            (pre + b' <BOOT> ', 'extended during bootx'),
            (b'3000c(rkrn) 40040006 <COMMIT> 4003000e(0)', 'rewritten during bootx'),
        )
        for raw, expected in cases:
            self.assertIn(expected, boot_chain.crumb_verdict(raw, pre))
        self.assertIn('may be replayed', boot_chain.crumb_verdict(pre, None))

    def test_a_shorter_buffer_with_the_same_tokens_is_a_replay(self):
        """The device does this: iBoot trims the encoding by a few bytes and the trace is unchanged."""
        import boot_chain
        pre = (b'<COMMIT> 40029 3000c(rkrn) 40040006 4003000e(0) <COMMIT> '
               b'<BOOT> 20022 20026(0) 3000c(0) 40040028 4003000e(0) <COMMIT>')
        raw = pre.replace(b'<COMMIT> 40029', b'<COMMIT>40029', 1)   # 1 byte gone, all tokens intact
        self.assertEqual(len(raw), len(pre) - 1)
        self.assertEqual(boot_chain.crumb_diff(raw, pre)[0], 'same')
        self.assertIn('REPLAY', boot_chain.crumb_verdict(raw, pre))
        self.assertIn('tokens identical', boot_chain.crumb_verdict(raw, pre))

    def test_a_re_encoded_extension_is_still_this_run(self):
        """If iBoot rewrites the earlier bytes but adds tokens, that is a live write, not a replay."""
        import boot_chain
        pre = b'<BOOT> 3000c(rkrn) 40040006'
        raw = b'<BOOT> 3000c(0) 40040006 4003000e(0)'   # 3000c payload re-encoded, one token added
        state, detail = boot_chain.crumb_diff(raw, pre)
        self.assertEqual(state, 'changed')
        self.assertIn('diverges at token 2', detail)

    def test_show_crumbs_uses_the_snapshot_when_setenv_was_rejected(self):
        import boot_chain
        pre = b'40040006'
        out = io.StringIO()
        with mock.patch.object(boot_chain, 'getenv', return_value=pre), \
             contextlib.redirect_stdout(out):
            boot_chain.show_crumbs(pre)
        self.assertIn('REPLAY', out.getvalue())


class JumpState(unittest.TestCase):
    """jump_state() names what the device became after a jump: a kernel that dies in ~150 ms resets
    the SoC into DFU, and DFU cannot answer getenv. That used to be reported as an iBoot refusal."""

    def run_state(self, answers, seconds=6.0):
        import boot_chain
        seq = list(answers)

        def fake_query():
            return seq.pop(0) if len(seq) > 1 else seq[0]

        clock = [0.0]

        class FakeTime:
            @staticmethod
            def time(): return clock[0]

            @staticmethod
            def sleep(s): clock[0] += s

        with mock.patch.object(boot_chain.common, 'irec_query', side_effect=fake_query), \
             mock.patch.object(boot_chain, 'time', FakeTime):
            return boot_chain.jump_state(seconds=seconds)

    def test_a_restore_device_means_the_kernel_took_over(self):
        mode, seen = self.run_state([{'MODE': 'Restore'}])
        self.assertEqual(mode, 'RESTORE')
        self.assertEqual([m for _, m in seen], ['RESTORE'])

    def test_a_reset_into_dfu_is_an_early_panic_not_a_refusal(self):
        mode, seen = self.run_state([{'MODE': 'DFU'}, {}, {}])
        self.assertEqual(mode, 'DFU')
        self.assertEqual(seen[0][1], 'DFU')

    def test_a_recovery_prompt_is_a_refusal(self):
        mode, seen = self.run_state([{'MODE': 'Recovery', 'PWND': ''}])
        self.assertEqual(mode, 'RECOVERY')

    def test_nothing_ever_answering_is_reported_as_no_mode(self):
        mode, seen = self.run_state([{}, {}])
        self.assertEqual(mode, '')
        self.assertEqual(seen, [])


class FinishBootx(unittest.TestCase):
    """finish_bootx() must not call an early panic a refusal, and must not call a refusal a boot."""

    def run_finish(self, left, back, state=('', [])):
        import boot_chain
        out = io.StringIO()
        with mock.patch.object(boot_chain, 'jump_state', return_value=state), \
             mock.patch.object(boot_chain, 'show_crumbs'), \
             mock.patch.object(boot_chain, 'show_env'), \
             contextlib.redirect_stdout(out):
            try:
                boot_chain.finish_bootx(left, back, None)
                code = 0
            except SystemExit as e:
                code = 0 if e.code in (None, 0) else 1
        return code, out.getvalue()

    def test_never_dropping_is_a_refusal(self):
        code, log = self.run_finish(None, None)
        self.assertEqual(code, 1)
        self.assertIn('USB never dropped', log)

    def test_staying_down_is_a_jump(self):
        code, log = self.run_finish(1.01, None)
        self.assertEqual(code, 0)
        self.assertIn('the kernel has the CPU', log)

    def test_a_reset_into_dfu_points_at_the_nvram_panic(self):
        code, log = self.run_finish(1.01, 1.16, ('DFU', [(1.5, 'DFU')]))
        self.assertEqual(code, 1)
        self.assertIn('SoC reset into DFU', log)
        self.assertIn('dualboot.py retry', log)
        self.assertNotIn('Recovery prompt', log)

    def test_restore_mode_is_a_clean_boot(self):
        code, log = self.run_finish(1.01, 8.0, ('RESTORE', [(8.0, 'RESTORE')]))
        self.assertEqual(code, 0)
        self.assertIn('MODE Restore', log)

    def test_a_recovery_return_is_a_refusal(self):
        code, log = self.run_finish(1.01, 1.16, ('RECOVERY', [(1.5, 'RECOVERY')]))
        self.assertEqual(code, 1)
        self.assertIn('Recovery prompt', log)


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
