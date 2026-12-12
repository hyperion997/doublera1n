#!/usr/bin/env python3
"""Read the setup ramdisk's rdsetup transcript over the USB device mux.

The Waveshare RP2350-USB-A board only exposes the usbliter8 exploit console on its serial port; the iPad's
own UART is not wired through.  src/rdsetup_usbrelay.c runs as restored_external in the setup ramdisk, enables
AppleUSBDeviceMux, starts rdsetup, and serves its stdout/stderr on 127.0.0.1:2233.  This module forwards that
port to the host (iproxy on macOS, `pymobiledevice3 usbmux forward` elsewhere) and reads snapshots.

On a board with UART the normal Serial path keeps working; this module is an extra source of the same
[rdsetup]/TKT/SETUP DONE lines."""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import common

LOCAL_PORT = int(os.environ.get('OSB_SETUP_USB_PORT', '23330'))
REMOTE_PORT = 2233
MAX_TRANSCRIPT = 8 * 1024 * 1024
HEADER = re.compile(rb'DB(?:USB|PROBE)1 (\d+) (\d+) ([01])\n')


def relay_serial(ecid, mode):
    """USB serial string written into the ramdisk; also selects the device in usbmuxd."""
    if mode not in ('install', 'remove', 'probe'):
        raise ValueError(f'unknown setup mode: {mode}')
    return f'doublera1n-{mode}-{int(str(ecid), 16):016x}'


def enabled():
    """The relay is usable when its binary was shipped in payload/setup and the user has not opted out."""
    if os.environ.get('OSB_NO_USB_RELAY') == '1':
        return False
    return os.path.isfile(os.path.join(common.PAYLOAD, 'setup', 'rdsetup_usbrelay'))


def ramdisk_uses_relay(ws, mode):
    """mk_setuprd.py records the ramdisk variant as e.g. 'usb <ecid>' or 'uart'.

    The marker is authoritative: an older workspace can hold a ramdisk built before the relay existed, so a
    missing marker must not start a forwarder nothing listens on (the setup then waits its full timeout with
    no output). Missing means plain rdsetup."""
    if os.environ.get('OSB_NO_USB_RELAY') == '1':
        return False
    try:
        with open(ws.p('build', f'setuprd-{mode}.relay')) as f:
            return f.read().split()[0] == 'usb'
    except (OSError, IndexError):
        return False


def _forward_command(serial):
    if sys.platform == 'darwin' and shutil.which('iproxy'):
        return ['iproxy', '-s', '127.0.0.1', '-u', serial, f'{LOCAL_PORT}:{REMOTE_PORT}']
    return common.pymd3_cmd('usbmux', 'forward', '--serial', serial, LOCAL_PORT, REMOTE_PORT)


def read_snapshot(port=LOCAL_PORT):
    """(prior log saved by rdsetup on an earlier run or None, this run's transcript)."""
    with socket.create_connection(('127.0.0.1', port), timeout=5) as conn:
        conn.settimeout(10)
        stream = conn.makefile('rb')
        line = stream.readline(96)
        match = HEADER.fullmatch(line)
        if not match:
            raise ConnectionError('USB setup relay sent an invalid header')
        old_len, now_len, overflow = (int(value) for value in match.groups())
        if overflow:
            raise ConnectionError('USB setup relay transcript overflowed before completion')
        if old_len > 65536 or now_len > MAX_TRANSCRIPT:
            raise ConnectionError('USB setup relay sent an oversized transcript')
        data = stream.read(old_len + now_len)
        if len(data) != old_len + now_len:
            raise ConnectionError('USB setup relay connection ended during a snapshot')
        return (data[:old_len] or None, data[old_len:])


def prior_lines(data, limit=200):
    """Printable lines of a saved setup log (written by an earlier run).

    Kept separate from the live transcript: the caller prints these under its own header and never feeds
    them to the current boot buffer, so a stale 'SETUP DONE' cannot end this run's wait early.  The raw
    TKT hex dump is not in the saved file, but drop any that appear so a saved transcript can never be
    mistaken for the live one."""
    lines = []
    for raw in data.decode('latin1').replace('\r', '').splitlines():
        line = raw.rstrip()
        if not line.strip() or line.startswith('TKT '):
            continue
        lines.append(line[:400])
    return lines[-limit:]


class Relay:
    """One forwarder process plus incremental polling of the relay's snapshot."""

    def __init__(self, ecid, mode, logpath=None):
        self.serial = relay_serial(ecid, mode)
        self.logpath = logpath
        self.proc = None
        self.seen = 0
        self.prior = None
        self.connected = False
        self.started = False
        self.next_start = 0
        self.last_error = ''
        self.last_notice = 0
        self.log = None
        # stderr must not be a pipe: the forwarder logs every refused probe and can fill/block it
        self.errors = tempfile.TemporaryFile()
        if logpath:
            self.log = open(logpath, 'ab', buffering=0)

    def _start(self):
        self.started = True
        self.next_start = time.time() + 2       # an exited forwarder must not be respawned in a tight loop
        try:
            self.errors.seek(0)
            self.errors.truncate(0)
        except OSError:
            pass
        flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        for _ in range(6):
            try:
                self.proc = subprocess.Popen(
                    _forward_command(self.serial),
                    stdout=subprocess.DEVNULL, stderr=self.errors, creationflags=flags)
                return
            except OSError as exc:
                self.last_error = str(exc)
                time.sleep(0.5)
        self.next_start = time.time() + 2
        raise RuntimeError(f'cannot start the USB setup forwarder: {self.last_error}')

    def _restart_if_needed(self):
        if not self.started:
            self._start()
            return
        if self.proc is not None and self.proc.poll() is None:
            return
        if time.time() < self.next_start:
            return
        if self.proc is not None:
            try:
                self.errors.seek(0)
                err = self.errors.read().decode('utf-8', 'replace').strip()
            except OSError:
                err = ''
            self.last_error = err[-300:] or f'forwarder exited {self.proc.returncode}'
        self._start()

    def poll(self):
        """Return new transcript bytes since the previous call (b'' when not connected yet)."""
        try:
            self._restart_if_needed()
            prior, transcript = read_snapshot()
        except (OSError, ConnectionError, RuntimeError) as exc:
            self.last_error = str(exc)
            now = time.time()
            if now - self.last_notice >= 30:
                self.last_notice = now
                print(f'   USB setup relay not ready yet ({self.last_error[-120:]})', flush=True)
            return b''
        if not self.connected:
            self.connected = True
            print('   USB setup relay connected to the setup ramdisk', flush=True)
            if self.log:
                self.log.write(b'\n==== USB setup relay transcript ====\n')
        if len(transcript) < self.seen:
            # the relay restarted (e.g. the phone rebooted); do not replay old setup output as new
            self.seen = 0
        if prior and self.prior is None:
            self.prior = prior
        new = transcript[self.seen:]
        self.seen = len(transcript)
        if new and self.log:
            self.log.write(new)
        return new

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        if self.log:
            try:
                self.log.close()
            except OSError:
                pass
        try:
            self.errors.close()
        except OSError:
            pass
