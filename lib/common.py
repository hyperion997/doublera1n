"""Shared helpers for dualboot.py: host checks, device (irecovery/usb) detection, workspace, serial capture, ssh."""
import glob, json, os, re, select, shutil, socket, subprocess, sys, time

from ansicolor import CYAN, MAGENTA, RED, RESET, YELLOW

try:
    import termios
except ImportError:
    termios = None

IS_WINDOWS = os.name == 'nt'
IS_MACOS = sys.platform == 'darwin'

LIB = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(LIB)                      # the dualboot/ folder
DUALBOOT = LIB                                   # build/boot scripts live next to this module
PROFILES = os.path.join(ROOT, 'profiles')
PAYLOAD = os.path.join(ROOT, 'payload')
DEVICE = os.path.join(ROOT, 'device')            # scripts installed on the phone
WORKROOT = os.path.normpath(os.environ.get('DUALBOOT_HOME') or os.path.expanduser('~/dualboot-work'))
USBLITER8CTL = os.environ.get('USBLITER8CTL') or os.path.join(ROOT, 'tools/usbliter8ctl')

# ----------------------------------------------------------------------------------------------- output
def say(msg):  print(f"{CYAN}[dualboot]{RESET} {msg}", flush=True)
def warn(msg): print(f"{YELLOW}[dualboot] !{RESET} {msg}", flush=True)
def die(msg):
    print(f"{RED}[dualboot] x{RESET} {msg}", flush=True)
    sys.exit(1)

def run(*a, check=True, env=None, capture=False, cwd=None, timeout=None):
    r = subprocess.run([str(x) for x in a], env=env, cwd=cwd, timeout=timeout,
                       capture_output=capture, text=True)
    if check and r.returncode:
        die(f"{' '.join(map(str, a))} -> exit {r.returncode}\n{(r.stdout or '')[-2000:]}{(r.stderr or '')[-2000:]}")
    return r

def ask(prompt, default=False):
    if os.environ.get('DUALBOOT_YES') == '1':
        return True
    s = input(f"{MAGENTA}[dualboot] ?{RESET} {prompt} [{'Y/n' if default else 'y/N'}] ").strip().lower()
    return default if not s else s in ('y', 'yes')

# ----------------------------------------------------------------------------------------------- host
MAC_HOST_TOOLS = {
    'irecovery': 'brew install libirecovery (or libimobiledevice)',
    'iproxy': 'brew install libimobiledevice',
    'idevicepair': 'brew install libimobiledevice',
    'ipsw': 'brew install blacktop/tap/ipsw',
    'codesign': 'Xcode command line tools',
    'hdiutil': 'macOS',
    'otool': 'Xcode command line tools',
    'python3': 'brew install python@3',
}
WINDOWS_HOST_TOOLS = {
    'ipsw': 'scoop install ipsw  (or https://github.com/blacktop/ipsw/releases)',
    'ssh': 'Settings > Apps > Optional features > OpenSSH Client',
    'scp': 'Settings > Apps > Optional features > OpenSSH Client',
    'ssh-keygen': 'Settings > Apps > Optional features > OpenSSH Client',
    'tar': 'Windows 10/11 ships tar.exe (bsdtar)',
}

def host_check(need_ipsw=True):
    bad = []
    if IS_WINDOWS:
        for t, hint in WINDOWS_HOST_TOOLS.items():
            if t == 'ipsw' and not need_ipsw:
                continue
            if not shutil.which(t):
                bad.append(f"{t}  ({hint})")
        for mod, hint in (('pyimg4', 'pip install pyimg4'), ('usb', 'pip install pyusb'),
                          ('pymobiledevice3', 'pip install pymobiledevice3'),
                          ('serial', 'pip install pyserial')):
            try:
                __import__(mod)
            except ImportError:
                bad.append(f"Python module {mod}  ({hint})")
        try:
            import usb.core
            usb.core.find()
        except ImportError:
            pass
        except Exception as e:
            bad.append(f"pyusb cannot use libusb/WinUSB ({e}); install libusb and bind DFU/Recovery to WinUSB "
                       "with Zadig (see the README Windows notes)")
        try:
            if subprocess.run(['sc', 'query', 'Apple Mobile Device Service'], capture_output=True).returncode:
                bad.append("Apple Mobile Device Service (install iTunes for Windows, then reconnect the iPhone)")
        except OSError:
            pass
        if not os.path.exists(USBLITER8CTL):
            bad.append(f"usbliter8ctl at {USBLITER8CTL} (set USBLITER8CTL)")
        return bad

    for t, hint in MAC_HOST_TOOLS.items():
        if t == 'ipsw' and not need_ipsw:
            continue
        if not shutil.which(t):
            bad.append(f"{t}  ({hint})")
    for mod, hint in (('pyimg4', 'pip3 install pyimg4'), ('usb', 'pip3 install pyusb  (+ brew install libusb)'),
                      ('pymobiledevice3', 'pip3 install pymobiledevice3'),
                      ('serial', 'pip3 install pyserial')):
        try:
            __import__(mod)
        except ImportError:
            bad.append(f"python module {mod}  ({hint})")
    try:                                # `import usb` works without libusb; every USB call then fails
        import usb.core
        usb.core.find()
    except ImportError:
        pass
    except Exception as e:
        bad.append(f"pyusb cannot use libusb ({e}): brew install libusb; if it is installed: rm -rf .venv && ./setup.sh")
    if not os.path.exists(USBLITER8CTL):
        bad.append(f"usbliter8ctl at {USBLITER8CTL} (set USBLITER8CTL)")
    return bad

def pymd3_cmd(*args):
    return [sys.executable, '-m', 'pymobiledevice3', *map(str, args)]

# ----------------------------------------------------------------------------------------------- device
APPLE_DFU_RECOVERY = (0x1227, 0x1280, 0x1281, 0x1282, 0x1283)    # USB product IDs: DFU, Recovery (iBoot)

def dfu_or_recovery_on_usb():
    """An Apple device in DFU or Recovery is on USB (pyusb enumerates in ~20 ms; `irecovery -q` itself waits ~6 s for a
    device when there is none, which made every menu and wait loop slow)."""
    try:
        import usb.core
        return usb.core.find(idVendor=0x05ac, custom_match=lambda d: d.idProduct in APPLE_DFU_RECOVERY) is not None
    except Exception:
        return True                  # cannot tell: let irecovery decide

def _pymd3_irec_fields(d):
    f = dict(d.info.fields)
    q = {}
    for k in ('CPID', 'BDID', 'IBFL', 'SRTG'):
        if k in f:
            q[k] = f[k]
    if 'ECID' in f:
        try:
            q['ECID'] = '0x%016X' % int(f['ECID'], 16)
        except ValueError:
            q['ECID'] = f['ECID']
    mode = d.mode.name
    q['MODE'] = ('DFU' if mode == 'DFU_MODE' else 'WTF' if mode == 'WTF_MODE'
                 else 'Recovery' if mode.startswith('RECOVERY_MODE') else mode)
    for k, attr in (('NONC', 'ap_nonce'), ('SNON', 'sep_nonce')):
        v = getattr(d, attr, None)
        if v:
            q[k] = v.hex().upper()
        elif k in f:
            q[k] = f[k]
    pwnd = f.get('PWND', '').strip('[]')
    if not pwnd:
        for v in f.values():
            m = re.search(r'PWND:\[([^\]]*)\]', v)
            if m:
                pwnd = m.group(1)
                break
    if pwnd and q['MODE'] == 'DFU':
        q['PWND'] = pwnd
    return q

def _pymd3_irec_query():
    try:
        from pymobiledevice3.irecv import IRecv
    except Exception:
        return None
    try:
        with IRecv(timeout=0) as d:
            return _pymd3_irec_fields(d)
    except Exception:
        return None

def _usb_serial_query():
    try:
        import usb.core
        d = usb.core.find(idVendor=0x05ac, custom_match=lambda x: x.idProduct in APPLE_DFU_RECOVERY)
        if d is None:
            return None
        sn, pid = d.serial_number or '', d.idProduct
    except Exception:
        return None
    fields = {}
    for part in sn.split(' '):
        k, sep, v = part.partition(':')
        if sep:
            fields[k] = v.strip('[]')
    q = {'MODE': 'DFU' if pid == 0x1227 else 'Recovery'}
    for k in ('CPID', 'BDID', 'ECID', 'IBFL', 'SRTG', 'NONC', 'SNON'):
        if k in fields:
            q[k] = fields[k]
    if 'PWND' in fields and q['MODE'] == 'DFU':
        q['PWND'] = fields['PWND']
    return q or None

def irec_query():
    if IS_MACOS and shutil.which('irecovery'):
        if not dfu_or_recovery_on_usb():
            return None
        r = subprocess.run(['irecovery', '-q'], capture_output=True, text=True)
        if r.returncode:
            return None
        d = {}
        for l in r.stdout.splitlines():
            if ':' in l:
                k, v = l.split(':', 1)
                d[k.strip()] = v.strip()
        return d or None
    return _pymd3_irec_query() or _usb_serial_query()

def irec_getenv(name):
    """One iBoot environment variable, or None outside Recovery/Restore or when iBoot refuses it.

    Stock Recovery answers too: that is how the panic a failed jump left in NVRAM is read without a pwn."""
    if IS_MACOS and shutil.which('irecovery'):
        r = subprocess.run(['irecovery', '-c', f'getenv {name}'], capture_output=True, text=True)
        return r.stdout.strip().encode() if r.returncode == 0 and r.stdout.strip() else None
    try:
        from pymobiledevice3.irecv import IRecv
    except Exception:
        return None
    try:
        with IRecv(timeout=0) as d:
            v = d.getenv(name)
            return bytes(v).split(b'\0')[0] if v is not None else None
    except Exception:
        return None

def irec_upload(path, desc=None):
    try:
        from pymobiledevice3.irecv import IRecv
    except Exception:
        IRecv = None
    err = ''
    if IRecv is not None and not (IS_MACOS and shutil.which('irecovery')):
        try:
            with IRecv(timeout=0) as d:
                d.send_buffer(open(path, 'rb').read(), desc=desc or os.path.basename(path))
            return True, ''
        except Exception as e:
            err = f'{type(e).__name__}: {e}'
    if shutil.which('irecovery'):
        r = subprocess.run(['irecovery', '-f', path], capture_output=True, text=True)
        if not r.returncode:
            return True, ''
        err = (r.stderr or r.stdout).strip() or err
    return False, err or 'neither pymobiledevice3 IRecv nor irecovery is available'

BOOT_COMMANDS = ('go', 'bootx', 'reboot', 'memboot')   # libirecovery's irecv_command_is_breq()

def irec_command(cmd, may_disconnect=False, boot_args=None):
    """Send one iBoot command. boot_args, when given, is set with `setenvnp boot-args` (falling back to
    `setenv` on old iBoots) in the same IRecv session as a following `bootx`: the restore flow sends the
    kernel, a zero-length DNLOAD, the boot-args, then bootx, and only that order lets iBoot start the
    ramdisk kernel. Without `rd=md0 ... -restore` the kernel has no root device and panics instead."""
    try:
        from pymobiledevice3.irecv import IRecv
    except Exception:
        IRecv = None
    err = ''
    if IRecv is not None and not (IS_MACOS and shutil.which('irecovery')):
        word = cmd.split()[0] if cmd.split() else ''
        try:
            with IRecv(timeout=0) as d:
                # iBoot takes go/bootx/reboot/memboot on bRequest 1 (as the irecovery CLI sends them);
                # bRequest 0 stalls. The empty DNLOAD order differs: `go` takes it after the command
                # (it starts the uploaded iBEC), while `bootx` takes it after the kernel upload and
                # before the command (it finalises that upload). Sending it on the wrong side leaves
                # iBoot at the Recovery prompt without starting the kernel.
                if word == 'bootx':
                    # bootx finalises the kernel upload with this empty DNLOAD; without it iBoot
                    # stays at the Recovery prompt. A failure here is a failed boot, not a boot
                    # command that reset USB, so it must not be classified as accepted below.
                    try:
                        d.send_zero_length_download()
                    except Exception as e:
                        return False, (f'zero-length DNLOAD before bootx failed: '
                                       f'{type(e).__name__}: {e}')
                    if boot_args:
                        try:
                            d.send_command(f'setenvnp boot-args {boot_args}')
                        except Exception:
                            try:
                                d.send_command(f'setenv boot-args {boot_args}')
                            except Exception as e:
                                return False, (f'boot-args could not be set before bootx: '
                                               f'{type(e).__name__}: {e}')
                        # iBoot protects some names (it stalls `setenv boot-breadcrumbs`), and a refused
                        # boot-args boots a kernel with no rd=md0/-v: the panic then has no readable
                        # output and costs a DFU cycle. Verify the write before the jump.
                        try:
                            readback = d.getenv('boot-args')
                        except Exception:
                            readback = None
                        if readback is not None:
                            got = bytes(readback).decode('ascii', 'replace').strip('\x00').strip()
                            if got != boot_args.strip():
                                return False, f'boot-args did not stick: iBoot has {got!r}'
                            print(f'   boot-args verified: {got}', flush=True)
                d.send_command(cmd, b_request=1 if word in BOOT_COMMANDS else 0)
                if word == 'go':
                    try:
                        d.send_zero_length_download()
                    except Exception:
                        pass
            return True, ''
        except Exception as e:
            err = f'{type(e).__name__}: {e}'
            low = err.lower()
            accepted = word in BOOT_COMMANDS and (
                'libusb_error_pipe' in low or 'stalled' in low or
                'timeout' in low or 'no device' in low)
            if may_disconnect and (accepted or not dfu_or_recovery_on_usb()):
                return True, ''
    if shutil.which('irecovery'):
        r = subprocess.run(['irecovery', '-c', cmd], capture_output=True, text=True)
        if not r.returncode:
            return True, ''
        err = (r.stderr or r.stdout).strip() or err
    return False, err or 'neither pymobiledevice3 IRecv nor irecovery is available'

def wait_dfu(pwned=True, timeout=None):
    """Block until a device in DFU shows up (pwned DFU if pwned=True)."""
    t0 = time.time(); shown = False
    while True:
        q = irec_query()
        if q and q.get('MODE') == 'DFU' and (not pwned or 'usbliter8' in q.get('PWND', '')):
            return q
        if not shown:
            say("waiting for the iPhone in pwned DFU ...")
            shown = True
        if timeout and time.time() - t0 > timeout:
            die("timed out waiting for pwned DFU")
        time.sleep(1)

# A13 (T8030, CPID 0x8030) boards: iPhone 11 / 11 Pro / 11 Pro Max, iPhone SE (2nd gen), iPad (9th gen) Wi-Fi /
# Cellular. Values from the IPSW BuildManifests (ApBoardID).
A13_BOARDS = {0x04: 'n104ap', 0x06: 'd421ap', 0x02: 'd431ap', 0x10: 'd79ap', 0x18: 'j181ap', 0x1A: 'j182ap'}
BOARD_PRODUCTS = {'n104ap': 'iPhone12,1', 'd421ap': 'iPhone12,3', 'd431ap': 'iPhone12,5', 'd79ap': 'iPhone12,8',
                  'j181ap': 'iPad12,1', 'j182ap': 'iPad12,2'}
BOARD_HELP = 'n104ap | d421ap | d431ap | d79ap | j181ap | j182ap (default: the connected device)'

def _hex(v):
    try: return int(str(v), 16)
    except ValueError: return None

def board_of(q):
    """(cpid, bdid) from irecovery -q -> board name (a profile's, else the A13 table)."""
    cpid, bdid = _hex(q.get('CPID', '')), _hex(q.get('BDID', ''))
    for p in list_profiles():
        if _hex(p['cpid']) == cpid and _hex(p.get('bdid', '')) == bdid:
            return p['board']
    return A13_BOARDS.get(bdid) if cpid == 0x8030 else None

# ----------------------------------------------------------------------------------------------- profiles
def list_profiles():
    out = []
    for d in sorted(os.listdir(PROFILES)) if os.path.isdir(PROFILES) else []:
        f = os.path.join(PROFILES, d, 'profile.json')
        if os.path.exists(f):
            p = json.load(open(f)); p['dir'] = os.path.join(PROFILES, d); p['name'] = d
            out.append(p)
    return out

def find_profile(board, build):
    for p in list_profiles():
        if p['board'] == board and p['build'] == build:
            return p
    return None

def save_state(path, state):
    """Write state.json atomically and keep the previous copy as .bak.

    A kill or power loss between writes must not leave a truncated file that disables every command;
    load_state() falls back to the last good copy."""
    tmp = path + '.tmp'
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(state, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(path):
            os.replace(path, path + '.bak')
        os.replace(tmp, path)
        if not os.path.exists(path + '.bak'):
            shutil.copy2(path, path + '.bak')   # first save: keep a recoverable copy too
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

def load_state(path):
    """state.json as a dict, falling back to the last good copy; {} when neither is readable."""
    for p in (path, path + '.bak'):
        try:
            with open(p, encoding='utf-8') as f:
                s = json.load(f)
            if isinstance(s, dict):
                return s
        except (OSError, ValueError):
            continue
    return {}

# ----------------------------------------------------------------------------------------------- workspace
def clear_dir(path, keep=()):
    """Remove generated files from a previous build, keeping the named markers and every subdirectory.

    A component the current manifest no longer has (TXM/SPTM/WCH after switching chain builds) must not
    survive in the output directory: boot_chain sends every optional firmware file that exists."""
    for name in os.listdir(path):
        p = os.path.join(path, name)
        if name in keep or not os.path.isfile(p):
            continue
        os.remove(p)

class Workspace:
    """~/dualboot-work/<ECID>-<build>: everything device-specific (tickets, builds, ssh key, logs).
    prefix 'os2-' = the 2nd iOS (developing feature), see dualboot.py OS2Workspace."""
    def __init__(self, ecid, profile, prefix=''):
        if not profile or not profile.get('build'):
            raise ValueError(f"Workspace({ecid}, {profile!r}): no usable APFS/iOS profile")
        self.ecid = ecid.lower().replace('0x', '').zfill(16)
        self.profile = profile
        self.root = os.path.join(WORKROOT, f"{prefix}{self.ecid}-{profile['build']}")
        for d in ('out', 'build', 'build/ipsw', 'logs'):
            os.makedirs(os.path.join(self.root, d), exist_ok=True)
        self.state_file = os.path.join(self.root, 'state.json')
        self.state = load_state(self.state_file)

    def p(self, *a): return os.path.join(self.root, *a)
    def save(self):
        """Write state.json atomically: a kill during install must not leave a truncated state."""
        save_state(self.state_file, self.state)

    def env(self, **extra):
        e = dict(os.environ)
        e.update(OSB_WORK=self.p('build'), OSB_OUT=self.p('out'), OSB_IPSW=self.p('build/ipsw'),
                 OSB_PROFILE=self.profile['dir'], OSB_BOARD=self.profile['board'],
                 OSB_TICKET=self.p('out/apticket.installed.der'), OSB_ROOTFS=self.p('rootfs'),
                 OSB_PREBUILT=os.path.join(PAYLOAD, 'boot'), USBLITER8CTL=USBLITER8CTL)
        e.update({k: str(v) for k, v in extra.items()})
        return e

    def py(self, script, *args, extra_env=None, **kw):
        return run(sys.executable, os.path.join(DUALBOOT, script), *args,
                   env=self.env(**(extra_env or {})), **kw)

# ----------------------------------------------------------------------------------------------- serial
SERIAL_GLOB = os.environ.get('OSB_SERIAL') or ('/dev/cu.usbmodem*' if not IS_WINDOWS else '')

def serial_ports():
    want = os.environ.get('OSB_SERIAL')
    if want:
        if glob.has_magic(want):
            return sorted(glob.glob(want))
        if IS_WINDOWS:
            return [want]
        return [want] if os.path.exists(want) else []
    if not IS_WINDOWS:
        return sorted(glob.glob(SERIAL_GLOB))
    try:
        from serial.tools import list_ports
    except ImportError:
        return []
    ports = [p for p in list_ports.comports() if p.vid is not None and 'BTHENUM' not in (p.hwid or '').upper()]
    ports.sort(key=lambda p: (0 if (p.vid == 0x2e8a or 'USB' in (p.description or '').upper()) else 1, p.device))
    return [p.device for p in ports]

class Serial:
    """Raw 115200 8N1 reader for the pwned-DFU board's UART bridge; reconnects if the board re-enumerates."""
    def __init__(self, logpath):
        self.log = open(logpath, 'ab', buffering=0); self.fd = None; self.ser = None; self.buf = b''

    def _open(self):
        if IS_WINDOWS:
            try:
                import serial as pyserial
            except ImportError:
                return False
            for port in serial_ports():
                try:
                    self.ser = pyserial.Serial(port, 115200, timeout=0, write_timeout=0)
                    self.log.write(f"\n==== dualboot serial open {port} {time.ctime()} ====\n".encode())
                    return True
                except Exception:
                    self.ser = None
            return False
        for port in serial_ports():
            try:
                fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
                a = termios.tcgetattr(fd)
                a[0] = 0; a[1] = 0; a[3] = 0
                a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
                a[4] = a[5] = termios.B115200
                termios.tcsetattr(fd, termios.TCSANOW, a)
                self.fd, self.port = fd, port
                self.log.write(f"\n==== dualboot serial open {port} {time.ctime()} ====\n".encode())
                return True
            except OSError:
                pass
        return False

    def available(self):
        """True only when a port can actually be opened. A listed port that another program holds (or that
        a missing driver rejects) used to count as available, and every pump then silently read nothing."""
        if self.ser is not None or self.fd is not None:
            return True
        return self._open()

    def pump(self, secs=1.0):
        """Read for up to secs; returns the new bytes."""
        if IS_WINDOWS:
            if self.ser is None and not self._open():
                time.sleep(secs); return b''
            try:
                self.ser.timeout = secs
                d = self.ser.read(65536)
                if d:
                    self.log.write(d); self.buf += d
                    return d
            except Exception:
                try: self.ser.close()
                except Exception: pass
                self.ser = None
            return b''
        if self.fd is None and not self._open():
            time.sleep(secs); return b''
        try:
            r, _, _ = select.select([self.fd], [], [], secs)
            if r:
                d = os.read(self.fd, 65536)
                if not d:
                    raise OSError('eof')
                self.log.write(d); self.buf += d
                return d
        except (OSError, BlockingIOError):
            try: os.close(self.fd)
            except OSError: pass
            self.fd = None
        return b''

    def wait_for(self, needles, timeout, progress=None, fail=()):
        """Pump until one of needles (bytes) appears in the accumulated buffer; returns it or None.
        A marker from `fail` (e.g. a kernel panic) also returns immediately, so callers can report it
        instead of waiting out the full timeout."""
        t0 = time.time()
        while time.time() - t0 < timeout:
            self.pump(1.0)
            for n in needles:
                if n in self.buf:
                    return n
            for f in fail:
                if f in self.buf:
                    return f
            if progress:
                progress(self.buf)
        return None

    def close(self):
        """Release the port (and its log file) so the next stage can open it again."""
        if self.ser is not None:
            try: self.ser.close()
            except Exception: pass
            self.ser = None
        if self.fd is not None:
            try: os.close(self.fd)
            except OSError: pass
            self.fd = None
        try: self.log.close()
        except Exception: pass

# ----------------------------------------------------------------------------------------------- ssh
SSH_PORT = int(os.environ.get('OSB_SSH_PORT', '2222'))

def _port_open(host, port, timeout=0.2):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False

class SSH:
    _forwards = {}

    def __init__(self, ws, udid):
        self.ws, self.udid = ws, udid
        self.key = ws.p('out/osb_ssh/id_ed25519')

    def _iproxy(self):
        if IS_MACOS and shutil.which('iproxy'):
            if subprocess.run(['pgrep', '-f', f'iproxy -u {self.udid} {SSH_PORT} 22'], capture_output=True).returncode:
                subprocess.run(['pkill', '-f', f'iproxy.* {SSH_PORT} 22'], capture_output=True)
                subprocess.Popen(['iproxy', '-u', self.udid, str(SSH_PORT), '22'],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(1)
            return
        key = (self.udid, SSH_PORT)
        p = SSH._forwards.get(key)
        if p is not None and p.poll() is None:
            return
        if _port_open('127.0.0.1', SSH_PORT):
            return
        flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        SSH._forwards[key] = subprocess.Popen(
            pymd3_cmd('usbmux', 'forward', '--udid', self.udid, str(SSH_PORT), '22'),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
        for _ in range(60):
            if _port_open('127.0.0.1', SSH_PORT):
                return
            if SSH._forwards[key].poll() is not None:
                return
            time.sleep(0.2)

    def _base(self):
        null = 'NUL' if IS_WINDOWS else '/dev/null'
        return ['-i', self.key, '-o', 'StrictHostKeyChecking=no', '-o', f'UserKnownHostsFile={null}',
                '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=15']

    def run(self, cmd, check=True, timeout=600):
        self._iproxy()
        return run('ssh', *self._base(), '-p', SSH_PORT, 'root@localhost', cmd, check=check, capture=True,
                   timeout=timeout)

    def put(self, src, dst, check=True):
        self._iproxy()
        return run('scp', '-r', *self._base(), '-P', SSH_PORT, src, f'root@localhost:{dst}', check=check,
                   capture=True)

    def wait(self, timeout=600, tick=None):
        """Wait for SSH, calling tick() between attempts. tick() may return False to stop early (used
        to watch the UART for a kernel panic while waiting)."""
        t0 = time.time()
        while time.time() - t0 < timeout:
            if tick is not None and tick() is False:
                return False
            self._iproxy()
            r = subprocess.run(['ssh', *self._base(), '-p', str(SSH_PORT), 'root@localhost', 'echo ok'],
                               capture_output=True, text=True, timeout=30)
            if r.returncode == 0 and 'ok' in r.stdout:
                return True
            if tick is not None and tick() is False:
                return False
            time.sleep(5)
        return False

def _pymd3_json(*args):
    r = subprocess.run(pymd3_cmd(*args), capture_output=True, text=True)
    if r.returncode:
        return []
    try:
        d = json.loads(r.stdout or '[]')
    except ValueError:
        return []
    return d if isinstance(d, list) else [d]

def usbmux_udids(usb_only=True):
    return [str(x) for x in _pymd3_json('usbmux', 'list', *(['--usb'] if usb_only else []), '--simple')]

def usbmux_info(usb_only=True):
    return [x for x in _pymd3_json('usbmux', 'list', *(['--usb'] if usb_only else [])) if isinstance(x, dict)]

def device_udid(ecid):
    """usbmuxd UDID for this ECID (A12+: <CPID 8 hex>-<ECID 16 hex>)."""
    e = ecid.lower().replace('0x', '').zfill(16)
    if not IS_WINDOWS and shutil.which('idevice_id'):
        r = subprocess.run(['idevice_id', '-l'], capture_output=True, text=True)
        for l in r.stdout.split():
            if l.lower().endswith(e):
                return l
    return next((u for u in usbmux_udids() if u.lower().endswith(e)), None)

def pair_device(udid, timeout=None):
    if not IS_WINDOWS and shutil.which('idevicepair'):
        v = subprocess.run(['idevicepair', '-u', udid, 'validate'], capture_output=True, text=True)
        if v.returncode == 0:
            return True, 'SUCCESS'
        r = subprocess.run(['idevicepair', '-u', udid, 'pair'], capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or '') + (r.stderr or '')
        return r.returncode == 0 or 'SUCCESS' in out, out
    try:
        r = subprocess.run(pymd3_cmd('lockdown', 'info', '--udid', udid), capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, f'no answer after {timeout}s - was the Trust prompt accepted on the iPhone?'
    return r.returncode == 0, (r.stdout or '') + (r.stderr or '')

# ----------------------------------------------------------------------------------------------- serial (file)
class SerialFileTail:
    """Same interface as Serial, but follows a log file another UART logger is writing (the port can only have one
    reader). Set DUALBOOT_SERIAL_LOG=/path/to/log to use it."""
    def __init__(self, path):
        try:
            self.f = open(path, 'rb')
        except OSError as e:
            raise OSError(f"cannot follow the UART log {path!r}: {e}") from e
        self.f.seek(0, 2); self.buf = b''

    def available(self): return True

    def pump(self, secs=1.0):
        d = self.f.read()
        if d:
            self.buf += d; return d
        time.sleep(secs); return b''

    def wait_for(self, needles, timeout, progress=None, fail=()):
        t0 = time.time()
        while time.time() - t0 < timeout:
            self.pump(1.0)
            for n in needles:
                if n in self.buf:
                    return n
            for f in fail:
                if f in self.buf:
                    return f
            if progress:
                progress(self.buf)
        return None

    def close(self):
        try: self.f.close()
        except Exception: pass

class NullSerial:
    """Same interface as Serial for a host with no UART at all: reads nothing and reports unavailable.
    DUALBOOT_NO_UART=1 selects it so no COM port (e.g. the usbliter8 exploit console) is opened by mistake."""
    def __init__(self, logpath):
        self.log = open(logpath, 'ab', buffering=0); self.buf = b''

    def available(self): return False

    def pump(self, secs=1.0):
        time.sleep(secs); return b''

    def wait_for(self, needles, timeout, progress=None, fail=()):
        t0 = time.time()
        while time.time() - t0 < timeout:
            self.pump(1.0)
            for n in needles:
                if n in self.buf:
                    return n
            for f in fail:
                if f in self.buf:
                    return f
            if progress:
                progress(self.buf)
        return None

    def close(self):
        try: self.log.close()
        except Exception: pass

def parse_nonce(value, what='nonce'):
    """Device nonce as bytes: irecovery prints it bare, but a 0x prefix or whitespace would otherwise raise
    a bare ValueError from bytes.fromhex (or, worse, parse a shorter nonce)."""
    s = str(value).strip()
    if s[:2].lower() == '0x':
        s = s[2:]
    if not s or len(s) % 2 or any(c not in '0123456789abcdefABCDEF' for c in s):
        raise ValueError(f"{what}: not a hex byte string (got {value!r})")
    return bytes.fromhex(s)

def serial_source(logpath):
    if os.environ.get('DUALBOOT_NO_UART') == '1':
        return NullSerial(logpath)
    ext = os.environ.get('DUALBOOT_SERIAL_LOG')
    if ext:
        return SerialFileTail(ext)
    return Serial(logpath)

# ----------------------------------------------------------------------------------------------- boot diagnostics
# Only messages that always mean the boot has stopped. `panic(cpu` is XNU's panic header; iBoot can also
# print it when the kernel returns. AMFI failures are not a kernel panic, but they mean the boot cannot reach
# userland (setup ramdisk or OS B), so both setup_boot and the OS B watcher treat them as fatal too.
PANIC_MARKERS = (b'panic(cpu ', b'Kernel panic', b'Debugger called:')
SETUP_FAILURE_MARKERS = PANIC_MARKERS + (b'AMFI: code signature validation failed',)

def boot_failure(buf, markers=PANIC_MARKERS):
    """(marker, offset) of the first fatal boot message in buf, or None."""
    best = None
    for m in markers:
        i = buf.find(m)
        if i >= 0 and (best is None or i < best[1]):
            best = (m, i)
    return best

def boot_failure_text(buf, marker, start=None, before=400, after=6000):
    """The panic/AMFI block around `marker`, decoded from the raw UART bytes for the console."""
    if start is None:
        start = buf.find(marker)
    if start < 0:
        return ''
    chunk = buf[max(0, start - before):start + after].decode('latin1').replace('\r', '')
    return '\n'.join(l.rstrip() for l in chunk.splitlines() if l.strip())

def log_tail(buf, n=40, drop=()):
    """The last `n` non-empty UART lines - used when a boot times out without a known marker.
    `drop` removes noisy lines (e.g. the raw 'TKT <offset> <hex> <crc>' ticket dump)."""
    lines = [l.rstrip() for l in buf.decode('latin1').replace('\r', '').splitlines() if l.strip()]
    if drop:
        lines = [l for l in lines if not any(d in l for d in drop)]
    return '\n'.join(lines[-n:])

def rdsetup_stage(buf):
    """The last real [rdsetup] line (skipping the raw 'TKT <offset> <hex> <crc>' ticket dump), or ''. """
    stage = ''
    for line in buf.decode('latin1').replace('\r', '').splitlines():
        s = line.strip()
        if s.startswith('[rdsetup]') and not s.startswith('[rdsetup] TKT '):
            stage = s
    return stage

# iBoot's `getenv boot-breadcrumbs` value. iBEC writes it with two printf shapes (the writer pair at
# 0xf4b74 / 0xf4ccc): `%x ` for a bare event id and `%x(%x) ` for an id with a detail word, where the
# detail is a number for register faults and a four-character image tag ('rkrn', 'rdsk', ...) for payloads.
# Stage markers are written separately as `<%s> `: BOOT / COMMIT / DONE.
# Only these two ids are attributed; the rest stay raw so a wrong guess cannot hide the real tail.
CRUMB_EVENTS = {
    0x40040006: 'manifest property compare failed (CSEC path, iBEC 0x25c9c)',
    0x4003000e: 'boot abort (source not identified)',
}

def decode_breadcrumbs(raw):
    """Tokenise a boot-breadcrumbs value. Unknown text is skipped, the token order is preserved."""
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode('latin1')
    return re.findall(r'<[^<>]{1,16}>|[0-9a-fA-F]{4,16}(?:\([^)]{0,24}\))?', raw)

def breadcrumbs_report(raw, width=110):
    """Printable lines for a boot-breadcrumbs value: token count, stage order, the wrapped token stream
    and the ids this build can name. The last `<...>` marker is the interesting one - `<COMMIT>` with no
    later marker means iBoot finished validating and never wrote a BOOT for the jump."""
    toks = decode_breadcrumbs(raw)
    if not toks:
        return ['boot-breadcrumbs: <empty>']
    stages = [t for t in toks if t.startswith('<')]
    lines = [f"boot-breadcrumbs: {len(toks)} tokens, "
             f"stages {' '.join(stages) or 'none'}, last {stages[-1] if stages else toks[-1]}"]
    cur = '  '
    for t in toks:
        if len(cur) + len(t) + 1 > width:
            lines.append(cur)
            cur = '    '
        cur += t + ' '
    if cur.strip():
        lines.append(cur.rstrip())
    known = {}
    for t in toks:
        m = re.match(r'([0-9a-fA-F]{4,16})(?:\(|$)', t)
        if m and int(m.group(1), 16) in CRUMB_EVENTS:
            known[int(m.group(1), 16)] = CRUMB_EVENTS[int(m.group(1), 16)]
    lines += [f"  {v:x} = {why}" for v, why in known.items()]
    return lines

# ----------------------------------------------------------------------------------------------- ticket from UART
def parse_ticket(log_bytes):
    """Rebuild the APTicket rdsetup dumped as 'TKT <off> <hex> <crc32>' lines (CRC-checked, several passes).
    Returns (ticket_bytes, dir_hash) or (None, reason)."""
    import binascii, hashlib, re
    log = log_bytes.decode('latin1')
    heads = re.findall(r'TICKET dir=([0-9A-Fa-f]{96}) len=(\d+) sha384=([0-9A-F]{96}) crc=([0-9a-f]{8})', log)
    if not heads:
        return None, 'no TICKET header'
    chunks = {}
    for off, hx, crc in re.findall(r'TKT ([0-9a-f]{5}) ([0-9a-f]{2,96}) ([0-9a-f]{8})', log):
        if len(hx) % 2:
            continue
        b = bytes.fromhex(hx)
        if binascii.crc32(b) == int(crc, 16):
            chunks.setdefault(int(off, 16), b)
    d, n, sha, _ = heads[-1]
    n = int(n)
    data = b''.join(chunks.get(o, b'') for o in range(0, n, 48))
    if len(data) == n and hashlib.sha384(data).hexdigest().upper() == sha:
        return data, d
    missing = [hex(o) for o in range(0, n, 48) if o not in chunks]
    return None, f"incomplete ticket ({len(missing)} chunks missing)"
