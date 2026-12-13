#!/usr/bin/env python3
"""dualboot - tethered dual-boot ("2nd Data") for A13 (T8030) devices: iPhone 11 / 11 Pro / 11 Pro Max,
iPhone SE (2nd gen), iPad (9th gen).

2nd Data = the phone's own stock, sealed System volume + a separate APFS volume "DataB" as /private/var, booted
from pwned DFU with a patched kernel/iBoot and a rootless jailbreak (Procursus, Sileo, ElleKit, all fixes).
Nothing on the stock OS is modified: a normal reboot always returns to stock iOS.

  ./boot.sh                      boot 2nd Data (phone in pwned DFU). Use this every time.
  ./dualboot.py                  same as boot if 2nd Data is installed for this phone, otherwise install
  ./dualboot.py install          first-time setup (only when no DataB exists yet, or to repair)
  ./dualboot.py remove           delete DataB and our Preboot files (back to a single stock OS)
  ./dualboot.py provision        (re)apply all userland fixes over SSH while 2nd Data is running
  ./dualboot.py status | doctor  show workspace / check this computer
  ./dualboot.py versions | select | precheck | profile
                                 pick the iOS build installed on the phone; profiles are generated per build
  ./dualboot.py os2 install|boot|provision|remove|status
                                 DEVELOPING FEATURE (not device-tested): a 2nd iOS 27.x on its own volumes
                                 (OS2System + OS2Data), installed from 2nd Data and booted from pwned DFU
"""
import argparse, glob, json, os, shutil, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, 'lib'))
from common import (serial_source, parse_ticket, SerialFileTail,
                    say, warn, die, run, ask, host_check, irec_query, wait_dfu, board_of,
                    list_profiles, find_profile, Workspace, SSH, SSH_PORT, device_udid, usbmux_info, pair_device,
                    PANIC_MARKERS, SETUP_FAILURE_MARKERS, boot_failure, boot_failure_text, log_tail, rdsetup_stage,
                    IS_WINDOWS, IS_MACOS, WORKROOT, LIB, PAYLOAD, BOARD_PRODUCTS, BOARD_HELP)
import common
from apfs import reader as apfs, stage as apfs_stage

def check_boot_host():
    """Preflight the tools a boot needs, on both hosts. It used to be Windows-only, which meant a Mac with a
    broken libusb/irecovery failed deep inside the chain instead of before it."""
    bad = host_check(need_ipsw=False)
    if bad:
        die(f"boot needs these tools - run {setup_hint()} first:\n      " + "\n      ".join(bad))

def setup_hint():
    """The setup script of this host (setup.cmd on Windows, setup.sh elsewhere)."""
    return './setup.cmd' if common.IS_WINDOWS else './setup.sh'

def menu_cmd(*args):
    """The menu launcher of this host. Both launchers forward CLI args, so `menu_cmd('retry')` is pasteable."""
    base = 'dualboot.cmd' if IS_WINDOWS else './dualboot.sh'
    return ' '.join((base, *args))

def py_cmd(*rel):
    """A repo-relative Python tool as a pasteable command, with this host's separator and interpreter.

    The venv interpreter is named when it exists - `python` on a Mac is a system shim without pyimg4, and the
    same command has to work for someone who never activated .venv."""
    root = os.path.dirname(os.path.abspath(__file__))
    rel = os.path.join(*rel)
    exe = (os.path.join('.venv', 'Scripts', 'python.exe') if IS_WINDOWS
           else os.path.join('.venv', 'bin', 'python3'))
    exe = exe if os.path.exists(os.path.join(root, exe)) else ('python' if IS_WINDOWS else 'python3')
    return f'{exe} {rel}'

def env_cmd(name, value):
    """Set one environment variable for the current terminal, in this host's shell."""
    if IS_WINDOWS:
        return f'$env:{name}="{value}"'
    return f'export {name}="{value}"'

def host_tools_message(bad):
    return f"this computer is missing tools - run {setup_hint()} first:\n      " + "\n      ".join(bad)

# ------------------------------------------------------------------------------------------- workspaces
def workspaces_for(ecid):
    e = ecid.lower().replace('0x', '').zfill(16)
    out = []
    for d in sorted(glob.glob(os.path.join(WORKROOT, e + '-*'))):
        st = os.path.join(d, 'state.json')
        s = common.load_state(st)
        out.append((d, s))
    return out

def installed_ws(q, need_boot=True):
    """Workspace of this phone that has a bootable 2nd Data build, or None. need_boot=False also accepts one
    whose DataB exists but whose boot artifacts were not finished (a failed build_osb), so an update/remove
    still recognizes it."""
    board = board_of(q)
    for d, s in reversed(workspaces_for(q['ECID'])):
        if s.get('installed') and (not need_boot or os.path.exists(os.path.join(d, 'build/osbjb/Kernelcache.img4'))):
            prof = find_profile(s.get('board', board), s['build'])
            if prof:
                return Workspace(q['ECID'], prof)
    return None

def profile_or_die(board, build):
    """The profile for board/build, or a clear error instead of Workspace(None)."""
    prof = find_profile(board, build)
    if prof is None:
        die(f"no profile for {board or 'this board'} build {build or '?'} - generate it first:\n"
            f"    ./dualboot.py profile --ipsw <ipsw> --board {board or '<board>'}")
    return prof

def choose_index(prompt, count):
    """Prompt for a 1-based menu entry; an invalid answer (or EOF) asks again."""
    while True:
        try:
            raw = input(prompt).strip()
        except EOFError:
            die("no input")
        if raw.isdigit() and 1 <= int(raw) <= count:
            return int(raw) - 1
        warn(f"enter a number between 1 and {count}")

def version_key(text):
    """Sort key for iOS versions that orders 27.10 after 27.9 (plain strings do not)."""
    parts = []
    for piece in str(text or '').replace('-', '.').replace('_', '.').split('.'):
        parts.append((0, int(piece)) if piece.isdigit() else (1, piece))
    return parts

def current_device(allow_ibec=True):
    """irecovery view of the phone: pwned DFU, or (allow_ibec) our iBEC already running from an earlier try.
    A device that is re-enumerating can miss the first query, so keep looking briefly before waiting for DFU."""
    end = time.time() + 5
    while True:
        q = irec_query()
        if q and q.get('MODE') == 'DFU' and 'usbliter8' in q.get('PWND', ''):
            return q, False
        if allow_ibec and q and q.get('MODE') == 'Recovery' and 'NONC' in q and 'PWND' not in q:
            return q, True
        if time.time() >= end:
            break
        time.sleep(0.5)
    return wait_dfu(pwned=True), False

def uart_log(ser, fallback):
    """Path of the log file behind a serial_source() result."""
    return (getattr(getattr(ser, 'log', None), 'name', None) or
            getattr(getattr(ser, 'f', None), 'name', None) or fallback)

def open_uart(ws, label):
    """The pwned-DFU board's UART, or (None, logpath) when this host has none. A normal boot does not
    require it (SSH is enough); setup_boot opens the port itself because rdsetup's result comes over it."""
    logpath = ws.p('logs', f'{label}-{time.strftime("%Y%m%d-%H%M%S")}.log')
    try:
        ser = serial_source(logpath)
        if not isinstance(ser, SerialFileTail) and not ser.available():
            ser.close()
            ser = None
    except OSError as e:
        warn(f"UART log not available ({e}) - waiting for SSH only")
        ser = None
    return ser, (uart_log(ser, logpath) if ser else logpath)

def chain_needs_pwn(ws, kind):
    """True when the last chain run already sent firmware, so the iBEC it left cannot be resumed (dirty state)."""
    return os.path.exists(ws.p('build', kind, '.needs-pwn'))

def setup_chain_dir():
    """The chain a run boots. `DUALBOOT_CHAIN` names any built arm under build/ (the same-build/A-B arms
    mk_stockchain leaves behind, e.g. chain-stock-whole24B119) or an absolute path; `DUALBOOT_STOCK_CHAIN=1`
    is the old shorthand for chain-stock."""
    name = os.environ.get('DUALBOOT_CHAIN')
    if name:
        return name
    return 'chain-stock' if os.environ.get('DUALBOOT_STOCK_CHAIN') == '1' else 'chain'

def run_boot_chain(ws, args=(), ser=None, chain_dir=None):
    """Run lib/boot_chain.py while draining the UART, keeping a timestamped copy of its output next to the
    UART log. boot_chain sleeps between stages, and a panic printed in those seconds would otherwise sit in
    the USB-serial buffer (or be dropped) until it returns. Returns (exit code, log path)."""
    logpath = ws.p('logs', f'bootchain-{time.strftime("%Y%m%d-%H%M%S")}.log')
    log = open(logpath, 'w', encoding='utf-8', errors='replace')
    env = ws.env()
    if chain_dir:
        # scoped to this child: a stock diagnostic chain must not leak into the later OS B boot
        env['OSB_CHAIN_DIR'] = chain_dir
    p = subprocess.Popen([sys.executable, os.path.join(LIB, 'boot_chain.py'), *args], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, errors='replace', bufsize=1)
    def copy_output():
        for line in p.stdout:
            print(line, end='', flush=True)
            log.write(f"[{time.strftime('%H:%M:%S')}] {line}")
    t = threading.Thread(target=copy_output, daemon=True)
    t.start()
    try:
        while p.poll() is None:
            if ser is not None:
                ser.pump(0.2)
            else:
                time.sleep(0.2)
    except BaseException:
        p.terminate(); p.wait()
        raise
    finally:
        t.join(timeout=2)
        log.close()
    return p.returncode, logpath

def wait_for_second_data(ws, ecid, timeout=300, ser=None, logpath='', label='2nd Data'):
    """Wait for 2nd Data's SSH while watching the UART. A kernel panic is printed and aborts the wait
    instead of hiding behind the SSH timeout. Returns the UDID, or None if SSH never came up."""
    panicked = []
    def tick():
        if ser is None:
            return True
        ser.pump(0.2)
        f = boot_failure(ser.buf, SETUP_FAILURE_MARKERS)
        if f:
            panicked.append(f)
            return False
        return True
    t0 = time.time()
    while time.time() - t0 < timeout:
        if tick() is False:
            break
        udid = device_udid(ecid)
        if udid:
            left = max(5, int(timeout - (time.time() - t0)))
            if SSH(ws, udid).wait(timeout=min(30, left), tick=tick if ser else None):
                return udid
        if tick() is False:
            break
        time.sleep(2)
    if panicked:
        marker, start = panicked[0]
        print(boot_failure_text(ser.buf, marker, start))
        what = "kernel panic" if marker in PANIC_MARKERS else "code-signing failure"
        die(f"{label} {what} during boot - full log: {logpath}")
    return None

# ------------------------------------------------------------------------------------------- boot
def cmd_boot(a):
    check_boot_host()
    q, resume = current_device()
    ws = installed_ws(q)
    if not ws:
        die(f"2nd Data is not installed for this iPhone (no workspace in {WORKROOT}).\n"
            f"    Run the install here ({menu_cmd()}). It builds the APFS images and the patched daemons\n"
            "    natively; the stock rootfs is extracted from the IPSW.")
    if resume and chain_needs_pwn(ws, 'osbjb'):
        say("the last boot chain already sent firmware - that iBEC is not reusable; waiting for a fresh pwned DFU ...")
        q = wait_dfu(pwned=True); resume = False
    say(f"iPhone ECID {q['ECID']}  board {ws.profile['board']}  iOS {ws.profile['version']} ({ws.profile['build']})")
    sel = load_selected()
    if sel.get('board') == ws.profile['board'] and sel.get('build') and sel['build'] != ws.profile['build']:
        hint = (f"use Start ({menu_cmd()}), it updates 2nd Data and keeps DataB. If the selection is wrong: "
                f"{menu_cmd()} -> Select iOS version.")
        die(f"the iPhone was last seen running iOS {sel.get('version', '')} ({sel['build']}), 2nd Data is built for "
            f"{ws.profile['build']} - not booting a mismatched kernel/System. If stock iOS was updated: {hint}")
    if getattr(a, 'uart_ready', False):
        ser, logpath = a.uart, a.uart_log
    else:
        ser, logpath = open_uart(ws, 'boot')
        a.uart, a.uart_log, a.uart_ready = ser, logpath, True
    say("Boot 2nd Data ..." + (" (iBEC already running - continuing from the firmware stage)" if resume else ""))
    args = ['--osbjb'] + (['--resume'] if resume else [])
    r, chainlog = run_boot_chain(ws, args, ser)
    if r:
        retry = 'boot.cmd' if IS_WINDOWS else './boot.sh'
        die(f"sending the boot chain failed - put the phone back into pwned DFU and run {retry} again\n"
            f"    boot chain output: {chainlog}")
    ws.state['last_boot'] = time.strftime('%Y-%m-%d %H:%M:%S'); ws.save()
    if a.no_wait:
        say("Chain sent. 2nd Data is booting.")
        if ser: say(f"UART log: {logpath}")
        return
    say("Waiting for 2nd Data (SSH) ...")
    if wait_for_second_data(ws, q['ECID'], 300, ser, logpath):
        say("2nd Data is up. Jailbreak ready (SSH: ./dualboot.py ssh).")
        retry = 'boot.cmd' if IS_WINDOWS else './boot.sh'
        say(f"A normal reboot returns to stock iOS. To boot 2nd Data again: pwned DFU -> {retry}")
    else:
        if ser:
            tail = log_tail(ser.buf)
            if tail: print(tail)
            warn(f"no SSH after 5 minutes - last UART lines above; full log: {logpath}")
        else:
            warn("no SSH after 5 minutes - check the screen (verbose boot) or connect the UART")

# ------------------------------------------------------------------------------------------- retry (no re-pwn loop)
def retry_workspace(q):
    """Newest workspace for this phone that has the chain retry() sends. `installed` is False until the setup
    ramdisk has created DataB, so it must not be required here - this is the diagnose-the-setup-chain path."""
    chain = setup_chain_dir()
    for d, s in reversed(workspaces_for(q['ECID'])):
        if os.path.isdir(os.path.join(d, 'build', chain)):
            return Workspace(q['ECID'], profile_or_die(s.get('board') or board_of(q), s.get('build')))
    return None

def retry_probe(ws):
    """What the device says about itself, before anything is sent: the panic from the last jump, the args the
    running iBEC would use, and whether the chain on disk can pass bootx at all."""
    chain = setup_chain_dir()
    chain_build = ws.state.get('chain_build') or ws.profile['build']
    say(f"  chain: {chain}  build: {chain_build}  (device runs {ws.profile['build']})")
    if chain_build != ws.profile['build']:
        if chain == 'chain-stock':
            warn("chain-stock is the same-build diagnostic arm: its kernel/DeviceTree can come from the device's "
                 "build while SEP and firmware stay on the signed chain. An early panic is not automatically "
                 "kernel/DT skew - read the build-version line and the chaincheck rows below before rebuilding.")
        else:
            warn("the chain's kernel/DeviceTree/SEP come from a different build than the device. The patched iBoot "
                 "accepts it, but a kernel that dies in the first second is often this skew - the same-build arm "
                 "is the cheapest way to rule it out (README: Retrying a chain without a re-pwn).")
    for k in ('build-version', 'boot-args', 'ramdisk-size'):
        v = common.irec_getenv(k)
        if v:
            say(f"  {k}: {v.decode('ascii', 'replace')}")
    panic = common.irec_getenv('panic')
    if panic:
        say(f"  NVRAM panic from the last run: {panic.decode('ascii', 'replace')[:600]}")
    import chaincheck
    rows, problems = chaincheck.analyse(ws.p('build', setup_chain_dir()), ticket=ws.p('out/apticket.im4m'))
    for name, fourcc, state, detail in rows:
        if state != 'ok':
            say(f"  {state:8s} {name:22s} {fourcc or '-':5s} {detail}")
    if problems:
        for p in problems:
            warn(f"chain: {p}")
    else:
        say("chain on disk is sendable (every tag is in the ticket, stock digests match)")
    return problems

def retry_jump(ws):
    """bootx again with the payloads the running iBEC already holds: no upload, no pwn, no DFU."""
    ser, _ = open_uart(ws, 'retry')
    r, chainlog = run_boot_chain(ws, ('--jump',), ser, chain_dir=setup_chain_dir())
    if r:
        die(f"the jump retry failed\n    boot chain output: {chainlog}")
    say(f"boot chain output: {chainlog}")

def retry_full(ws, a):
    """The normal path: pwned DFU, every stage, then follow rdsetup."""
    buf = setup_boot(ws, getattr(a, 'mode', 'install'))
    return buf

def cmd_retry(a):
    """Re-run the setup chain from whatever state the phone is in, sending only what that state needs.

    pwned DFU       -> full chain [1]-[6]
    our iBEC up     -> firmware stage only (no pwn), or bootx only once firmware is already loaded
    stock Recovery  -> read the last panic/breadcrumbs from NVRAM, print the DFU steps (no pwn needed to read)
    Restore mode    -> the ramdisk is already running; watch its output instead of rebooting it
    """
    end = time.time() + 4
    q = None
    while time.time() < end:
        q = irec_query()
        if q:
            break
        time.sleep(0.5)
    if not q:
        die("no device on USB - plug the iPad in. Recovery, Restore and pwned DFU all answer; DFU alone does not.")
    ws = retry_workspace(q) or die(
        f"no workspace with build/{setup_chain_dir()} for ECID {q['ECID']} - build the chain first "
        f"(run the install from {menu_cmd()}, once).")
    mode = (q.get('MODE') or '').upper()
    say(f"ECID {q['ECID']}  MODE {mode}  PWND {(q.get('PWND') or '-')}  chain {setup_chain_dir()}")
    problems = retry_probe(ws)
    if problems and not getattr(a, 'force', False):
        die("nothing was sent: the chain on disk would be rejected at bootx (--force to send anyway)")
    if mode == 'DFU':
        if 'usbliter8' not in (q.get('PWND') or ''):
            die("DFU but not pwned - the usbliter8 board pwns it on entry; replug and let it run")
        chain = setup_chain_dir()
        if os.path.exists(ws.p('build', chain, '.needs-pwn')) and not getattr(a, 'now', False):
            # a chain that reached [3] and now sits in DFU did not return to iBoot: it jumped and the SoC
            # reset. That is an early kernel panic, and the only copy is the NVRAM panic string.
            say("this DFU is a reset after a jump, not a fresh start:")
            say("  the chain sent firmware and bootx, the kernel died (~1 s) and the SoC reset into DFU.")
            say("  the panic string is in NVRAM and a pwn overwrites the boot nonce, so reading it first")
            say("  is the difference between a guess and a fix:")
            say("    1. hold Power + Home until the screen goes black")
            say("    2. Power + Home again until the Apple logo, then release - Recovery, not DFU")
            say(f"    3. `{menu_cmd('retry')}` prints the panic and does not send anything")
            if not common.ask("send the chain now anyway?", default=False):
                return
        say("pwned DFU - full chain, [1]-[6]")
        retry_full(ws, a)
        say("chain sent; rdsetup output follows over the relay")
        return
    if mode == 'RECOVERY':
        ours = (common.irec_getenv('build-version') or b'').upper().endswith(b'.X')
        if not ours:
            say("stock Recovery - this iBoot cannot boot the patched chain, so there is nothing to send")
            steps = [
                "1. hold Power + Home until the screen goes black, then ~2 s more",
                "2. black screen: Home + Power for 10 s, release Power, keep Home ~5 s (DFU)",
                "3. the usbliter8 board pwns it on entry; the chain starts as soon as PWND shows",
            ]
            for s in steps:
                say("   " + s)
            if getattr(a, 'wait', False):
                say("waiting for pwned DFU ...")
                wait_dfu(pwned=True)
                retry_full(ws, a)
            return
        if chain_needs_pwn(ws, setup_chain_dir()) or getattr(a, 'jump', False):
            say("our iBEC is up and the firmware is already loaded - bootx only, no upload, no pwn")
            retry_jump(ws)
            return
        say("our iBEC is up - continuing at the firmware stage (no pwn)")
        retry_full(ws, a)
        return
    if mode == 'RESTORE':
        say("the restore ramdisk is already up (MODE Restore) - nothing to send; rdsetup is writing to the relay")
        say(f"  relay/pair logs: {ws.p('logs')}")
        return
    die(f"MODE {mode!r} is not a bootable state - put the phone into Recovery, Restore or pwned DFU")

# ------------------------------------------------------------------------------------------- status / doctor
def cmd_status(a):
    say(f"workspace root: {WORKROOT}")
    for p in list_profiles():
        say(f"profile {p['name']}: {', '.join(p['product_types'])} iOS {p['version']} ({p['build']})"
            f"{'' if p.get('tested') else '  [not device-tested]'}")
    for d in sorted(glob.glob(os.path.join(WORKROOT, '*'))):
        st = os.path.join(d, 'state.json')
        if not os.path.exists(st):
            continue
        s = common.load_state(st)
        say(f"  {os.path.basename(d)}: installed={s.get('installed', False)} last_boot={s.get('last_boot', '-')}")
    q = irec_query()
    if q:
        say(f"device: MODE={q.get('MODE')} CPID={q.get('CPID')} BDID={q.get('BDID')} ECID={q.get('ECID')} "
            f"PWND={q.get('PWND', '-')}")

def cmd_doctor(a):
    bad = host_check()
    if bad:
        warn("missing:"); [print("     -", b) for b in bad]; sys.exit(1)
    if IS_WINDOWS:
        say("Windows OK: pymobiledevice3 (IRecv/usbmux), OpenSSH, ipsw, pyimg4, pyusb, pyserial, usbliter8ctl")
        say("boot/ssh/provision/status/precheck/profile/install/rebuild/remove work here; patched daemons are "
            "re-signed natively from the stock rootfs")
    else:
        say("Mac OK: all tools present (irecovery, iproxy, ipsw, pyimg4, pyusb, usbliter8ctl)")

def cmd_ssh(a):
    q = irec_query()
    ecid = a.ecid or (q or {}).get('ECID')
    cands = [Workspace(os.path.basename(d).split('-')[0], profile_or_die(s.get('board'), s.get('build')))
             for d, s in (workspaces_for(ecid) if ecid else []) if s.get('installed')]
    if not cands:
        # phone is booted (not in irecovery): take the only installed workspace
        alls = [(d, common.load_state(os.path.join(d, 'state.json'))) for d in glob.glob(os.path.join(WORKROOT, '*'))
                if not os.path.basename(d).startswith(OS2_PREFIX)]
        alls = [(d, s) for d, s in alls if s.get('installed')]
        if len(alls) != 1: die("cannot tell which phone - use --ecid")
        d, s = alls[0]; cands = [Workspace(os.path.basename(d).split('-')[0], profile_or_die(s['board'], s['build']))]
    ws = cands[-1]
    udid = device_udid(ws.ecid) or die("no iPhone on USB (is 2nd Data booted?)")
    ssh = SSH(ws, udid); ssh._iproxy()
    exe = shutil.which('ssh') or die("OpenSSH client not found (Windows: Settings > Apps > Optional features > "
                                     "OpenSSH Client)")
    os.execv(exe, [exe, *ssh._base(), '-p', str(SSH_PORT), 'root@localhost', *a.remote])

def build_osb(ws):
    if any(not os.path.exists(ws.p('build/daemons', n)) for n in DAEMON_FILES):
        ensure_daemons(ws)          # a failed preflight must not leave mk_osbjb with missing daemons
    # The chain may come from a different (still-signed) build, but OS B boots this phone's stock System volume:
    # keep its trust caches on the profile build so a borrowed chain cannot drop the System's CDHashes.
    extra = {'OSB_SYSTEM_IPSW': ws.p('build/ipsw')}
    if ws.state.get('chain_ipsw'):
        extra['OSB_IPSW'] = ws.state['chain_ipsw']
    ws.py('mk_osb.py', capture=True, extra_env=extra)
    r = ws.py('mk_osbjb.py', capture=True, extra_env=extra)
    for l in r.stdout.strip().splitlines()[-4:]:
        print('    ' + l)

def only_installed_ws(ecid=None):
    alls = []
    for d in sorted(glob.glob(os.path.join(WORKROOT, '*'))):
        st = os.path.join(d, 'state.json')
        if os.path.exists(st) and not os.path.basename(d).startswith(OS2_PREFIX):
            s = common.load_state(st)
            if s.get('installed') and (not ecid or os.path.basename(d).startswith(ecid.lower().replace('0x', '').zfill(16))):
                alls.append((d, s))
    if len(alls) != 1:
        die("need exactly one installed workspace (use --ecid)")
    d, s = alls[0]
    return Workspace(os.path.basename(d).split('-')[0], profile_or_die(s['board'], s['build']))

def cmd_rebuild(a):
    ws = only_installed_ws(a.ecid)
    say(f"rebuilding the 2nd Data artifacts in {ws.root}")
    build_osb(ws)

# ------------------------------------------------------------------------------------------- auto
def _in_pwned_dfu(q):
    return bool(q) and ((q.get('MODE') == 'DFU' and 'usbliter8' in q.get('PWND', ''))
                        or (q.get('MODE') == 'Recovery' and 'NONC' in q and 'PWND' not in q))

def _select_from_running_ios(det):
    """The phone is booted into iOS on USB: take its board and build as the selection (2nd Data must match it)."""
    board = {v: k for k, v in BOARD_PRODUCTS.items()}.get(det[0]) or die(f"{det[0]} is not supported (A13 only)")
    sel = load_selected()
    if (sel.get('board'), sel.get('build')) != (board, det[2]):
        save_selected(board=board, build=det[2], version=det[1], ipsw='')
    say(f"{det[0]} ({board}) on iOS {det[1]} ({det[2]})")

def cmd_auto(a):
    """One button: find the phone, install 2nd Data on first use, boot it every time after. The user only puts the
    phone into pwned DFU when asked (install asks once more, for the first 2nd Data boot)."""
    for k, v in (('build', None), ('ipsw', None), ('skip_precheck', False), ('no_wait', False)):
        if not hasattr(a, k):
            setattr(a, k, v)
    q = irec_query()
    seen = None                                     # build the phone runs, when it was seen booted into iOS
    if not _in_pwned_dfu(q):
        det = detect_installed()
        if det:
            _select_from_running_ios(det); seen = det[2]
        else:
            say("Waiting for the iPhone: plug it in booted into iOS (its version is read) or already in pwned DFU ...")
            while True:
                q = irec_query()
                if _in_pwned_dfu(q):
                    break
                det = detect_installed()
                if det:
                    _select_from_running_ios(det); seen = det[2]
                    break
                time.sleep(1)
    q, resume = current_device()            # "waiting for the iPhone in pwned DFU ..." until it shows up
    ws = installed_ws(q)
    # the build the phone runs: seen now, else the one saved the last time it was seen booted into iOS
    sel = load_selected()
    seen = seen or (sel.get('build') if sel.get('board') == (ws.profile['board'] if ws else None) else None)
    if ws and seen and seen != ws.profile['build']:
        say(f"stock iOS was updated ({ws.profile['build']} -> {seen}): updating 2nd Data for it, DataB is kept")
        return cmd_install(a)
    if ws:
        return cmd_boot(a)
    say("No 2nd Data on this iPhone yet -> installing it (DataB, first boot, jailbreak)")
    return cmd_install(a)

# ------------------------------------------------------------------------------------------- prepare (host side)
IPSW_KEYS = ['BuildManifest.plist']   # + every BuildManifest component the chains use (see osbcfg)

# ------------------------------------------------------------------------------------------- iOS versions
# OS B runs on the phone's own stock System volume (same cryptexes, same static trust cache), so it must be the
# build that is installed on the phone. Any iOS 27.x build can be selected: its profile (every patch site) is
# generated from that build's IPSW by lib/mkprofile.py (lib/patchfinder + lib/kpatchfind.py), never copied.
SELECTED = os.path.join(WORKROOT, 'selected-version.json')

def load_selected():
    try:
        return json.load(open(SELECTED))
    except Exception:
        return {}

def save_selected(**kw):
    os.makedirs(WORKROOT, exist_ok=True)
    json.dump(kw, open(SELECTED, 'w'), indent=1)

def public_builds(product):
    """iOS 27.x IPSWs Apple published for this product (ipsw.me), newest first."""
    import urllib.request
    try:
        d = json.load(urllib.request.urlopen(f'https://api.ipsw.me/v4/device/{product}?type=ipsw', timeout=15))
    except Exception as e:
        warn(f"could not get the IPSW list from ipsw.me ({e})")
        return []
    return [dict(version=f['version'], build=f['buildid'], signed=bool(f['signed']), url=f['url'])
            for f in d.get('firmwares', []) if f['version'].split('.')[0] == '27']

def detect_installed():
    """(product type, version, build) of a phone booted into iOS and connected over USB, else None."""
    if not IS_WINDOWS and shutil.which('ideviceinfo'):
        vals = []
        for k in ('ProductType', 'ProductVersion', 'BuildVersion'):
            r = run('ideviceinfo', '-k', k, check=False, capture=True)
            vals.append(r.stdout.strip() if r.returncode == 0 else '')
        return tuple(vals) if all(vals) else None
    for d in usbmux_info():
        vals = tuple(str(d.get(k) or '') for k in ('ProductType', 'ProductVersion', 'BuildVersion'))
        if all(vals):
            return vals
    return None

def detect_board():
    """Board of the iPhone on USB: from DFU/recovery (CPID/BDID) or from iOS (ProductType); None if unknown."""
    q = irec_query()
    if q and q.get('CPID'):
        return board_of(q)
    det = detect_installed()
    return {v: k for k, v in BOARD_PRODUCTS.items()}.get(det[0]) if det else None

def pick_board(a=None):
    """--board, else the connected iPhone, else the last selection, else iPhone 11 Pro."""
    return (getattr(a, 'board', None) or detect_board() or load_selected().get('board') or 'd421ap').lower()

def version_choices(board):
    """[(build, version, label)] - local profiles + Apple's iOS 27.x builds for the board."""
    local = {p['build']: p for p in list_profiles() if p['board'] == board}
    pub = {b['build']: b for b in public_builds(BOARD_PRODUCTS.get(board, 'iPhone12,3'))}
    out = []
    for build in sorted(set(local) | set(pub),
                        key=lambda b: (version_key(pub.get(b, local.get(b, {})).get('version', '')), b), reverse=True):
        p, b = local.get(build), pub.get(build)
        ver = (b or p)['version']
        out.append((build, ver, f"iOS {ver} ({build})"))
    return out

def ensure_profile(board, build, version='', ipsw=None):
    """Profile for board/build; generated from the IPSW when this build has none yet."""
    prof = find_profile(board, build)
    if prof:
        return prof
    pseudo = {'board': board, 'build': build, 'version': version, 'product_types': [BOARD_PRODUCTS.get(board, '')]}
    ipsw = find_ipsw(pseudo, ipsw)
    say(f"no profile for iOS {version} ({build}) yet: resolving every patch site in its IPSW ...")
    run(sys.executable, os.path.join(LIB, 'mkprofile.py'), '--ipsw', ipsw, '--board', board)
    return find_profile(board, build) or die(f"could not generate a profile for {build}")

def complete_profile(ws):
    """Daemon (userland) records need the root filesystem; fill them in once prepare_rootfs has run."""
    if ws.profile.get('pending_userland'):
        say("profile: resolving the daemon patches (commcenter, coreauthd, ctkd, mobileactivationd) ...")
        run(sys.executable, os.path.join(LIB, 'mkprofile.py'), '--userland', ws.profile['dir'],
            '--rootfs', ws.p('rootfs'))
        ws.profile = find_profile(ws.profile['board'], ws.profile['build']) or die(
            f"the profile for {ws.profile['build']} disappeared while resolving its daemon patches")

def cmd_versions(a):
    board = pick_board(a)
    ch = version_choices(board)
    if getattr(a, 'plain', False):
        for build, ver, label in ch:
            print(f"{build}|{ver}|{label}")
        return
    sel = load_selected()
    det = detect_installed()
    say(f"Board {board}. Selected: {('iOS ' + sel['version'] + ' (' + sel['build'] + ')') if sel.get('build') else 'none'}")
    if det:
        say(f"iPhone running iOS (USB): {det[0]} iOS {det[1]} ({det[2]})")
    for build, ver, label in ch:
        print(f"   {'*' if sel.get('build') == build else ' '} {label}")

def cmd_select(a):
    board = pick_board(a)
    if a.auto:
        det = detect_installed() or die("no iPhone running iOS on USB (unlock it and tap Trust)")
        board = {v: k for k, v in BOARD_PRODUCTS.items()}.get(det[0]) or die(f"{det[0]} is not supported")
        build, ver = det[2], det[1]
    elif a.ipsw:
        import zipfile, plistlib
        m = plistlib.loads(zipfile.ZipFile(a.ipsw).read('BuildManifest.plist'))
        build, ver = m['ProductBuildVersion'], m['ProductVersion']
    elif a.build:
        build = a.build
        ver = next((v for b, v, _ in version_choices(board) if b == build), '')
        if not ver:     # a beta / RC (not on ipsw.me): AppleDB
            import precheck
            ver = (precheck.apple_build(BOARD_PRODUCTS.get(board, ''), build) or {}).get('version', '')
    else:
        ch = version_choices(board)
        for i, (_, _, label) in enumerate(ch):
            print(f"   {i + 1}. {label}")
        build, ver = ch[choose_index("   number: ", len(ch))][:2]
    if not ver.startswith('27'):
        warn(f"iOS {ver or '?'}: this tool targets iOS 27.x (T8030)")
    save_selected(board=board, build=build, version=ver, ipsw=os.path.abspath(a.ipsw) if a.ipsw else '')
    say(f"selected iOS {ver} ({build}) for {board}. It MUST be the iOS version installed on the phone.")
    if not a.no_precheck and not run_precheck(board, build, a.ipsw):
        warn("pre-check failed - see above; install will refuse this build until it passes")

def run_precheck(board, build, ipsw=None):
    """lib/precheck.py: every patcher on this build's boot components (fetched with ipsw --remote), no device."""
    r = run(sys.executable, os.path.join(LIB, 'precheck.py'), '--build', build, '--board', board,
            *(['--ipsw', ipsw] if ipsw else []), check=False)
    return r.returncode == 0

def cmd_precheck(a):
    sel = load_selected()
    build = a.build or sel.get('build') or die("no iOS version selected (dualboot.py select)")
    board = a.board or sel.get('board') or pick_board(a)
    sel_ipsw = sel.get('ipsw') if sel.get('build') == build else None
    sys.exit(0 if run_precheck(board, build, a.ipsw or sel_ipsw) else 1)

def cmd_profile(a):
    run(sys.executable, os.path.join(LIB, 'mkprofile.py'), '--ipsw', a.ipsw, '--board', pick_board(a),
        *(['--force'] if a.force else []), *(['--rootfs', a.rootfs] if a.rootfs else []))

# All boot components a restore chain sends; missing keys are skipped per board/build.
BOOT_COMPONENTS = ('iBSS', 'iBEC', 'KernelCache', 'DeviceTree', 'RestoreSEP', 'RestoreRamDisk',
                   'RestoreTrustCache', 'ANE', 'AOP', 'AVE', 'Ap,SecurePageTableMonitor',
                   'Ap,TrustedExecutionMonitor', 'GFX', 'ISP', 'PMP', 'StaticTrustCache', 'SIO',
                   'WCHFirmwareUpdater')

def cmd_parts(a):
    """Fetch one build's boot components into ipsw-parts/, the same cache prepare_tickets uses.

    This is how the same-build arm is built: the setup chain normally borrows the still-signed build, so its
    kernel/DeviceTree/SEP are one version older than the device. Fetching the device's own build lets
    mk_stockchain.py build a chain with no kernel/DeviceTree skew, without a reinstall and without a pwn.
    Only those two components are swapped: the firmware stays on the signed chain's tree, whose payloads
    match the borrowed ticket. Setting OSB_IPSW to this tree instead also swaps AOP/StaticTrustCache and
    chaincheck rejects the result."""
    import precheck, plistlib
    board = (a.board or (load_selected() or {}).get('board') or pick_board(a)).lower()
    build = a.build
    if not build:
        sel = load_selected() or {}
        build = sel.get('build') or die("no build given - pass --build <build> (dualboot.py versions)")
    product = BOARD_PRODUCTS.get(board) or die(f"{board} is not a supported board ({BOARD_HELP})")
    url = a.ipsw
    if not url or not url.startswith(('http://', 'https://')):
        if a.ipsw:
            die("--ipsw must be a URL here: a local IPSW is not needed, only its boot components are fetched")
        apple = precheck.apple_build(product, build) or die(
            f"{build}: not found on ipsw.me or AppleDB for {product} (or offline) - pass --ipsw <URL>")
        url = apple['url']
    say(f"fetching iOS {build} boot components for {board} ...")
    d = precheck.fetch_parts(url, build, board, [])
    man = plistlib.load(open(os.path.join(d, 'BuildManifest.plist'), 'rb'))
    ident = [b for b in man['BuildIdentities']
             if b['Info'].get('DeviceClass', '').lower() == board
             and b['Info'].get('RestoreBehavior') == 'Erase']
    if not ident:
        die(f"{build} has no Erase identity for {board}")
    want = [k for k in BOOT_COMPONENTS if k in ident[0]['Manifest']]
    say(f"fetching {len(want)} boot components: {', '.join(want)}")
    d = precheck.fetch_parts(url, build, board, want)
    say(f"parts in {d}")
    say("build a chain from it with:")
    say(f'   {env_cmd("OSB_KERNEL_IPSW", d)}')
    say(f'   {py_cmd("lib", "mk_stockchain.py")} install    '
        '(kernel/DT from this tree; firmware stays on the signed chain)')
    say(f'   {py_cmd("lib", "chaincheck.py")} {os.path.join("build", "chain-stock")}')

def audit_workspaces(ecid=None):
    """Every workspace that has a chain directory, oldest first. A phone can have more than one (a 23F84 tree
    next to the current 24B119 one), so an audit walks them all instead of making the user pick."""
    pattern = (ecid.lower().replace('0x', '').zfill(16) + '-*') if ecid else '*'
    found = []
    for d in sorted(glob.glob(os.path.join(WORKROOT, pattern))):
        st = os.path.join(d, 'state.json')
        if not os.path.exists(st) or os.path.basename(d).startswith(OS2_PREFIX):
            continue
        if any(os.path.isdir(os.path.join(d, 'build', n)) for n in ('chain', 'chain-stock')):
            found.append((d, common.load_state(st)))
    if not found:
        die(f"no built chain under {WORKROOT} - run the install once, or `parts` for the same-build arm")
    return [Workspace('0x' + os.path.basename(d).split('-')[0], profile_or_die(s['board'], s['build']))
            for d, s in found]

def cmd_audit(a):
    """The chain on disk, checked against the ticket alone: every IM4P tag present, every stock digest equal,
    iBSS.raw there. No phone, no upload, so it can be run on a laptop before the iPad is even plugged in."""
    import chaincheck
    names = a.chain or (['chain', 'chain-stock'] if a.all else [setup_chain_dir()])
    bad = 0
    for ws in audit_workspaces(a.ecid):
        for name in names:
            d = name if os.path.isdir(name) else ws.p('build', name)
            if not os.path.isdir(d):
                if a.chain:
                    warn(f"{name}: no chain directory at {d}")
                    bad += 1
                continue
            problems = chaincheck.report(d, ws.p('out/apticket.im4m'), a.strict_nonce)
            bad += 1 if problems else 0
    sys.exit(1 if bad else 0)

def ipsw_products(path):
    """SupportedProductTypes of an IPSW's BuildManifest (iPad IPSWs are named by marketing name, not iPad12,1)."""
    import zipfile, plistlib
    try:
        with zipfile.ZipFile(path) as z:
            return plistlib.loads(z.read('BuildManifest.plist')).get('SupportedProductTypes', [])
    except Exception:
        return []

def clean_path(p):
    """A path typed or dropped into Terminal: Terminal adds a trailing space and escapes spaces/brackets with '\\';
    some shells quote it. Windows paths keep their backslashes."""
    import re
    q = p.strip()
    if len(q) > 1 and q[0] == q[-1] and q[0] in '\'"':
        q = q[1:-1]
    q = os.path.expanduser(q)
    if os.path.exists(q) or IS_WINDOWS:
        return q
    unescaped = re.sub(r'\\(.)', r'\1', q)
    return unescaped if os.path.exists(unescaped) else q

def find_ipsw(prof, given=None):
    if given:
        return given if os.path.exists(given) else die(f"IPSW not found: {given}")
    names = [prof.get('ipsw_name', '')]
    for d in (os.path.expanduser('~/Downloads'), os.path.expanduser('~/Desktop'), os.path.join(WORKROOT, 'ipsw')):
        for n in names:
            if n and os.path.exists(os.path.join(d, n)):
                return os.path.join(d, n)
        for f in glob.glob(os.path.join(d, f"*_{prof['build']}_Restore.ipsw")):
            if any(pt in f for pt in prof['product_types']) or set(prof['product_types']) & set(ipsw_products(f)):
                return f
    dst = os.path.join(WORKROOT, 'ipsw'); os.makedirs(dst, exist_ok=True)
    say(f"downloading the IPSW {prof['product_types'][0]} {prof['build']} (~11 GB) into {dst} ...")
    run('ipsw', 'download', 'ipsw', '--device', prof['product_types'][0], '--build', prof['build'], '--output', dst, check=False)
    got = glob.glob(os.path.join(dst, f"*{prof['build']}*.ipsw"))
    if not got:     # betas / RCs are not on ipsw.me: AppleDB has their Apple CDN links
        run('ipsw', 'download', 'appledb', '--os', 'iPadOS' if prof['product_types'][0].startswith('iPad') else 'iOS',
            '--device', prof['product_types'][0], '--build', prof['build'],
            '--output', dst, '--confirm', check=False)
        got = glob.glob(os.path.join(dst, '**', f"*{prof['build']}*.ipsw"), recursive=True)
    return got[0] if got else die("IPSW download failed")

def extract_ipsw(ws, ipsw, extra_keys=()):
    import zipfile, plistlib
    out = ws.p('build/ipsw'); os.makedirs(out, exist_ok=True)
    z = zipfile.ZipFile(ipsw)
    z.extract('BuildManifest.plist', out)
    m = plistlib.load(open(os.path.join(out, 'BuildManifest.plist'), 'rb'))
    if m.get('ProductBuildVersion') != ws.profile['build']:
        die(f"the IPSW is {m.get('ProductBuildVersion')}, the profile needs {ws.profile['build']}")
    keys = ['ANE', 'AOP', 'AVE', 'Ap,SecurePageTableMonitor', 'Ap,TrustedExecutionMonitor', 'GFX', 'ISP', 'PMP',
            'StaticTrustCache', 'SIO', 'WCHFirmwareUpdater', 'KernelCache', 'DeviceTree', 'iBEC', 'iBSS',
            'RestoreRamDisk', 'RestoreTrustCache', 'RestoreSEP'] + list(extra_keys)
    ident = [b for b in m['BuildIdentities'] if b['Info'].get('DeviceClass', '').lower() == ws.profile['board']
             and b['Info'].get('RestoreBehavior') == 'Erase']
    if not ident:
        die(f"the IPSW {m.get('ProductBuildVersion')} has no Erase identity for {ws.profile['board']}")
    ident = ident[0]
    keys = [k for k in keys if k in ident['Manifest']]     # iPads have no WCHFirmwareUpdater (wireless charging)
    for k in keys:
        path = ident['Manifest'][k]['Info']['Path']
        if not os.path.exists(os.path.join(out, path)):
            z.extract(path, out)
    say(f"IPSW: extracted {len(keys)} components")

def extract_plain_dmg(ipsw, kind, tmp, what):
    """`ipsw extract --dmg <kind>` (fs, sys = OS cryptex, app = App cryptex) into tmp, decrypted; returns its path."""
    r = run('ipsw', 'extract', '--dmg', kind, '-o', tmp, ipsw, capture=True)
    log = r.stdout + r.stderr
    dmgs = glob.glob(os.path.join(tmp, '**', '*.dmg'), recursive=True)
    # iOS 18+ IPSWs carry the filesystem as an AEA archive and `ipsw extract --dmg` leaves it encrypted (.dmg.aea):
    # `ipsw fw aea` fetches its key from Apple (fcs-key URL in the archive header) and writes the plain .dmg
    for aea in [] if dmgs else glob.glob(os.path.join(tmp, '**', '*.dmg.aea'), recursive=True):
        say(f"{what}: decrypting {os.path.basename(aea)} ...")
        r = run('ipsw', 'fw', 'aea', '-o', tmp, aea, check=False, capture=True)
        log += r.stdout + r.stderr
        os.remove(aea)
        dmgs = glob.glob(os.path.join(tmp, '**', '*.dmg'), recursive=True)
    if not dmgs:
        die(f"could not extract the {what} DMG (ipsw output below; the AEA key needs network access)\n" + log[-1500:])
    return dmgs[0]

def apfs_source(ws):
    """The workspace's stock filesystem image, when it was kept for native staging."""
    p = ws.state.get('rootfs_dmg')
    return p if p and os.path.exists(p) else None

def native_stream(ssh, source, dest, paths=None, excludes=(), strip='', what=''):
    """Tar an APFS image straight over SSH (no hdiutil, no mountpoint, no temp copy)."""
    ssh._iproxy()
    cmd = (f'mkdir -p {dest} && tar --numeric-owner --warning=no-unknown-keyword '
           f'-C {dest} -xpf - && echo STREAM-OK')
    err = tempfile.TemporaryFile()
    proc = subprocess.Popen(ssh_argv(ssh) + ['-o', 'Compression=no', cmd],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
    error = None
    try:
        apfs_stage.stream_image(source, proc.stdin, paths=paths, excludes=excludes, strip=strip)
    except Exception as e:                       # BrokenPipe, APFSError, tarfile ...
        error = e
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
    out, _ = proc.communicate()
    err.seek(0)
    detail = err.read().decode('utf-8', 'replace')
    err.close()
    if proc.returncode or b'STREAM-OK' not in (out or b''):
        warn(f"copying {what or source} to {dest} failed: "
             f"{error or detail.strip()[-400:]}")
        return False
    return True

def _image_rel(path):
    """'./private/var' / '/private/var' -> 'private/var' (keeps a leading dot like .fseventsd)."""
    path = path.strip()
    if path.startswith('./'):
        path = path[2:]
    return path.strip('/')

def prepare_rootfs(ws, ipsw, dmg=None):
    """Stock binaries the patched daemons are built from, the launchd job cache (System/Library/xpc) and the system
    apps (private/var/staged_system_apps: the restore moves them off the System volume, so rdsetup cannot copy them
    from the phone; install_system_apps uploads them to DataB). dmg: an already decrypted filesystem DMG (2nd iOS)."""
    if IS_MACOS:
        _prepare_rootfs_macos(ws, ipsw, dmg)
    else:
        _prepare_rootfs_native(ws, ipsw, dmg)

def _prepare_rootfs_macos(ws, ipsw, dmg=None):
    need = [p.lstrip('/') for _, p, _ in DAEMONS] + ['System/Library/xpc', 'private/var/staged_system_apps']
    if all(os.path.exists(ws.p('rootfs', n)) for n in need):
        return
    tmp = ws.p('build/fsdmg'); shutil.rmtree(tmp, ignore_errors=True); os.makedirs(tmp)
    if not dmg:
        say("rootfs: extracting + decrypting the filesystem DMG (needs network for the AEA key; a few minutes, ~10 GB temporary) ...")
        dmg = extract_plain_dmg(ipsw, 'fs', tmp, 'rootfs')
    mnt = ws.p('build/fsmnt'); os.makedirs(mnt, exist_ok=True)
    run('hdiutil', 'attach', '-readonly', '-nobrowse', '-noverify', '-mountpoint', mnt, dmg, capture=True)
    try:
        for n in need:
            src, dst = os.path.join(mnt, n), ws.p('rootfs', n)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if not os.path.lexists(src):
                warn(f"rootfs: the filesystem DMG has no /{n}")
            elif os.path.isdir(src):
                shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
            else:
                shutil.copy2(src, dst)
    finally:
        run('hdiutil', 'detach', mnt, check=False, capture=True)
        shutil.rmtree(tmp, ignore_errors=True)
    say("rootfs: done")

def _prepare_rootfs_native(ws, ipsw, dmg=None):
    """Windows: keep the filesystem image and stream the big app bundles from it later.

    Extracting staged_system_apps (~1.2 GB) to NTFS would lose the executable bits and make a second copy;
    only the launchd job cache and the stock daemons (for profile generation) are materialised.
    """
    need = [p.lstrip('/') for _, p, _ in DAEMONS] + ['System/Library/xpc']
    cached = apfs_source(ws)
    staged = os.path.isdir(ws.p('rootfs/private/var/staged_system_apps'))
    if all(os.path.exists(ws.p('rootfs', n)) for n in need) and (staged or cached):
        return
    tmp = ws.p('build/fsdmg'); os.makedirs(tmp, exist_ok=True)
    if not dmg:
        say("rootfs: extracting + decrypting the filesystem DMG (needs network for the AEA key; a few minutes, ~10 GB) ...")
        extracted = extract_plain_dmg(ipsw, 'fs', tmp, 'rootfs')
        dmg = os.path.join(tmp, os.path.basename(extracted))
        if os.path.abspath(extracted) != os.path.abspath(dmg):
            shutil.move(extracted, dmg)
    # a caller-provided image (the 2nd iOS keeps build/os2img/fs.dmg) stays where it is
    say("rootfs: reading the launchd cache and stock daemons from the filesystem image ...")
    try:
        apfs_stage.extract_tree(dmg, ws.p('rootfs'), paths=need)
    except apfs.APFSError as e:
        die(f"cannot read the filesystem image {dmg}: {e}")
    ws.state['rootfs_dmg'] = os.path.abspath(dmg)
    ws.save()
    say("rootfs: done (system apps stream from the image during provisioning)")

def ticket_matches_device(path, q):
    """True when the cached IM4M was personalised for the nonces the phone reports right now. A ticket from
    an earlier boot (or copied from another machine's workspace) makes iBoot reject the setup chain at bootx."""
    if not q or 'NONC' not in q or 'SNON' not in q:
        return False
    try:
        import img4compat  # noqa: F401  (pins pyimg4's decoder before it is imported)
        from pyimg4 import IM4M
        m = IM4M(open(path, 'rb').read())
        return (m.apnonce.hex() == q['NONC'].lower().removeprefix('0x') and
                m.sepnonce.hex() == q['SNON'].lower().removeprefix('0x') and
                m.ecid == int(q['ECID'], 16))
    except Exception:
        return False

def prepare_tickets(ws):
    """TSS-personalised IM4M (for the setup chain and the SEP image) + rsep.img4. Needs the phone in (pwned) DFU.

    When the profile's build is no longer signed, the whole boot chain (iBoot, kernel, DT, SEP, firmware and the
    restore ramdisk) is borrowed from the newest signed build, so the ticket's image digests all match. The
    profile's rootfs stays the stock one: the setup ramdisk and its SYSBUILD check are unchanged."""
    import precheck
    import plistlib
    product = ws.profile['product_types'][0]
    me = precheck.apple_build(product, ws.profile['build'])
    manifest = ws.p('build/ipsw/BuildManifest.plist')
    sep = glob.glob(ws.p('build/ipsw/Firmware/all_flash/sep-firmware.*.RELEASE.im4p'))
    chain_ipsw = None
    chain_build = ws.profile['build']
    if me is not None and not me['signed']:
        # The patched iBoot does not verify AP images, but the SEP bootrom does: send the signed build's SEP with its
        # own ticket, and the rest of the chain from the same build so bootx does not mix manifest versions.
        latest = precheck.latest_signed(product) or die(f"Apple signs no iOS build for {product} right now")
        say(f"iOS {ws.profile['version']} is no longer signed: using the APTicket and the signed boot chain of "
            f"iOS {latest['version']} ({latest['build']}) for the setup chain")
        # first fetch the manifest alone, then every boot component this board actually has
        d = precheck.fetch_parts(latest['url'], latest['build'], ws.profile['board'], [])
        man = os.path.join(d, 'BuildManifest.plist')
        m = plistlib.load(open(man, 'rb'))
        ident = [b for b in m['BuildIdentities'] if b['Info'].get('DeviceClass', '').lower() == ws.profile['board']
                 and b['Info'].get('RestoreBehavior') == 'Erase']
        if not ident:
            die(f"the signed IPSW {latest['build']} has no Erase identity for {ws.profile['board']}")
        ident = ident[0]
        fw = [k for k in ('ANE', 'AOP', 'AVE', 'Ap,SecurePageTableMonitor', 'Ap,TrustedExecutionMonitor', 'GFX',
                          'ISP', 'PMP', 'StaticTrustCache', 'SIO', 'WCHFirmwareUpdater') if k in ident['Manifest']]
        want = ['iBSS', 'iBEC', 'KernelCache', 'DeviceTree', 'RestoreSEP', 'RestoreRamDisk', 'RestoreTrustCache'] + fw
        d = precheck.fetch_parts(latest['url'], latest['build'], ws.profile['board'],
                                 [k for k in dict.fromkeys(want) if k in ident['Manifest']])
        manifest = os.path.join(d, 'BuildManifest.plist')
        sep = glob.glob(os.path.join(d, 'Firmware/all_flash/sep-firmware.*.RELEASE.im4p'))
        chain_ipsw = d
        chain_build = latest['build']
    if ws.state.get('chain_build') != chain_build or ws.state.get('chain_ipsw') != chain_ipsw:
        ws.state['chain_build'] = chain_build
        ws.state['chain_ipsw'] = chain_ipsw
        ws.save()
    # The setup chain is built from the Erase identity (osbcfg, mk_chain), so the ticket must be too: an Update
    # ticket carries different RestoreRamDisk/RestoreTrustCache digests and iBoot rejects the chain at bootx.
    behavior = 'Erase'
    if (os.path.exists(ws.p('out/apticket.im4m')) and os.path.exists(ws.p('out/rsep.img4')) and
            ws.state.get('ticket_build') == chain_build and
            ws.state.get('ticket_behavior') == behavior and
            ticket_matches_device(ws.p('out/apticket.im4m'), irec_query())):
        return
    say("TSS: requesting an APTicket for this phone from Apple ...")
    r = run(sys.executable, os.path.join(LIB, 'get_apticket.py'), manifest,
            ws.p('out/apticket.im4m'), '--board', ws.profile['board'], '--behavior', behavior,
            check=False, capture=True)
    if r.returncode or not os.path.exists(ws.p('out/apticket.im4m')):
        die("TSS request failed\n" + (r.stdout + r.stderr)[-800:])
    if not sep:
        die("sep-firmware not found")
    run(sys.executable, os.path.join(LIB, 'mkimg4.py'), sep[0], ws.p('out/apticket.im4m'), ws.p('out/rsep.img4'),
        '--tag', 'rsep', capture=True)
    ws.state['ticket_build'] = chain_build
    ws.state['ticket_behavior'] = behavior
    ws.save()

def chain_ipsw(ws):
    """The IPSW tree the boot chain is built from: the signed build's parts when the profile is unsigned."""
    return ws.state.get('chain_ipsw') or ws.p('build/ipsw')

def prepare_iboot(ws):
    from pyimg4 import IM4P
    import plistlib
    ipsw = chain_ipsw(ws)
    m = plistlib.load(open(os.path.join(ipsw, 'BuildManifest.plist'), 'rb'))
    ident = [b for b in m['BuildIdentities'] if b['Info'].get('DeviceClass', '').lower() == ws.profile['board']
             and b['Info'].get('RestoreBehavior') == 'Erase'][0]
    # cache marker: a borrowed chain (24B156) must not reuse the profile build's (24B119) patched iBoots;
    # the revision suffix forces existing output to be re-patched when a patch is added or changed
    salt = os.environ.get('DUALBOOT_CRUMB_SALT') == '1'
    lr = os.environ.get('DUALBOOT_CRUMB_LR') == '1'
    marker = ws.p('out/iBoot.chain-build')
    rev = '/p8' if lr else ('/p7' if salt else '/p6')
    want = (ws.state.get('chain_build') or ws.profile['build']) + rev
    force = not (os.path.exists(marker) and open(marker).read().strip() == want)
    if force:
        for out in ('iBoot.min.raw', 'iBoot.osb.raw'):
            try:
                os.remove(ws.p('out', out))
            except FileNotFoundError:
                pass
    for key, out, args in (('iBSS', 'iBoot.min.raw', 'rd=md0 -v wdt=-1 serial=3 debug=0x2014e'),
                           ('iBEC', 'iBoot.osb.raw', '-v serial=3 debug=0x2014e launchd_unsecure_cache=1 wdt=-1')):
        if os.path.exists(ws.p('out', out)):
            continue
        p = IM4P(open(os.path.join(ipsw, ident['Manifest'][key]['Info']['Path']), 'rb').read())
        try:
            p.payload.decompress()
        except Exception:
            pass
        raw = ws.p('build', key + '.stock.raw'); open(raw, 'wb').write(p.payload.output().data)
        # --no-autoboot mirrors the restore flow's `setenv auto-boot false`: without it iBoot can leave
        # the recovery prompt by itself (back to the NAND) while the host is still uploading the chain.
        extra = ['--crumb-lr'] if lr else (['--crumb-salt'] if salt else [])
        run(sys.executable, os.path.join(LIB, 'patch_iboot.py'), '--no-fsboot', '--no-autoboot',
            f'--boot-args={args}', *extra, raw, ws.p('out', out), capture=True)
    open(marker, 'w').write(want)
    return force

def build_setup_chain(ws, mode):
    extra = {'OSB_IPSW': ws.state['chain_ipsw']} if ws.state.get('chain_ipsw') else {}
    ws.py('mk_setuprd.py', mode, capture=True, extra_env={'OSB_SETUP_ECID': ws.ecid, **extra})
    if os.environ.get('DUALBOOT_STOCK_CHAIN') == '1':
        # diagnostic (see lib/mk_stockchain.py): stock kernel/DT under our setup ramdisk/trust cache.
        # Self-contained, so it cannot reuse a stale or wrong-mode build/chain.
        ws.py('mk_stockchain.py', mode, capture=True, extra_env=extra)
        return
    ws.py('mk_chain.py', mode, capture=True, extra_env=extra)
    ws.py('mk_kernel.py', capture=True, extra_env=extra)   # after mk_chain: replaces its stock kernel/TXM with the patched ones

def show_prior_setup_log(path, data):
    """Print the setup log saved by an earlier run under a clear separator, and keep a copy on the host."""
    from setup_usb import prior_lines
    say("the setup ramdisk kept the log of the previous setup run; it is shown below and is not part of this run:")
    for line in prior_lines(data):
        print(f"     | {line}", flush=True)
    try:
        with open(path, 'wb') as f:
            f.write(data)
    except OSError as exc:
        warn(f"cannot save the previous setup log: {exc}")
        print("     | end of previous log", flush=True)
        return
    print(f"     | end of previous log (copy: {path})", flush=True)

def setup_boot(ws, mode, rebuilt=False):
    """Boot the setup ramdisk and follow rdsetup on the UART and/or the USB relay. Returns the captured bytes.

    `rebuilt` says the patched iBoots were re-generated in this process: an iBEC that is already running
    is then a different payload (missing the new patches), so it must not be resumed - wait for a fresh
    pwned DFU instead."""
    from setup_usb import Relay, ramdisk_uses_relay
    stamp = time.strftime('%Y%m%d-%H%M%S')
    logpath = ws.p('logs', f'setup-{mode}-{stamp}.log')
    try:
        ser = serial_source(logpath)
    except OSError as e:                 # DUALBOOT_SERIAL_LOG points at a log that is not there
        die(f"{e}\n    fix DUALBOOT_SERIAL_LOG (or unset it to read the board's own UART)")
    logpath = uart_log(ser, logpath)
    relay_log = ws.p('logs', f'setup-{mode}-relay-{stamp}.log')
    relay = (Relay(ws.ecid, mode, relay_log)
             if ramdisk_uses_relay(ws, mode) else None)
    logs = f'{logpath}, {relay_log}' if relay else logpath
    if not ser.available() and relay is None:
        if os.environ.get('DUALBOOT_NO_UART') == '1':
            die("DUALBOOT_NO_UART is set but this setup ramdisk has no USB relay - rebuild it with the relay "
                "(unset OSB_NO_USB_RELAY, keep payload/setup/rdsetup_usbrelay, then rerun install)")
        die("no serial port and no USB setup relay - the setup result cannot be read.\n"
            "    Rebuild the setup ramdisk with the relay, or connect a UART / set DUALBOOT_SERIAL_LOG")
    if not ser.available():
        say("no UART - reading the setup result over the USB relay only")
    _, resume = current_device()      # keeps looking briefly, like cmd_install/cmd_boot, for a re-enumerating device
    chain = setup_chain_dir()
    if resume and rebuilt:
        say("the patched iBoots were rebuilt in this run - the running iBEC is the old payload; "
            "waiting for a fresh pwned DFU ...")
        wait_dfu(pwned=True); resume = False
    if resume and chain_needs_pwn(ws, chain):
        say("the last setup chain already sent firmware - that iBEC is not reusable; waiting for a fresh pwned DFU ...")
        wait_dfu(pwned=True); resume = False
    say("boot setup ramdisk ..." + (" (iBEC already running - continuing from the firmware stage)" if resume else ""))
    r, chainlog = run_boot_chain(ws, ('--resume',) if resume else (), ser, chain_dir=chain)
    if r:
        if relay:
            relay.close()
        die("sending the setup chain failed - put the phone back into pwned DFU and retry\n"
            f"    boot chain output: {chainlog}")
    done = [b'SETUP DONE', b'SETUP FAILED'] if mode == 'install' else [b'REMOVE DONE', b'REMOVE FAILED']
    timeout = 2700 if mode == 'install' else 1800
    say(f"waiting for rdsetup ({'create DataB + copy data + read the APTicket' if mode == 'install' else 'delete DataB'}) "
        f"- up to {timeout // 60} minutes; every [rdsetup] step is printed as it arrives ...")
    if relay:
        say("reading its output over the USB relay" +
            (" as well" if ser.available() else " (no UART needed)"))
    t0 = time.time()
    st = {'last_data': t0, 'last_beat': t0, 'last_rds': '', 'last_any': '', 'stalled': False}

    def feed(new):
        if not new:
            return
        st['last_data'] = time.time(); st['stalled'] = False
        for raw in new.decode('latin1').replace('\r', '').splitlines():
            line = raw.strip()
            if not line:
                continue
            st['last_any'] = line
            if line.startswith('[rdsetup]'):      # every real step; the raw TKT hex lines are not prefixed
                st['last_rds'] = line
                print(f"    {line[:150]}", flush=True)

    hit = None
    prior_path = ws.p('logs', f'setup-{mode}-prior-{stamp}.log')
    prior_shown = False
    try:
        while time.time() - t0 < timeout:
            feed(ser.pump(0.5))
            if relay:
                new = relay.poll()
                if relay.prior and not prior_shown:
                    # shown separately and never appended to ser.buf: its SETUP DONE belongs to an earlier run
                    prior_shown = True
                    show_prior_setup_log(prior_path, relay.prior)
                    logs = f'{logs}, {prior_path}'
                if new:
                    ser.buf += new             # one combined buffer for ticket/result parsing
                    feed(new)
            hit = next((n for n in done if n in ser.buf), None)
            if hit is not None:
                break
            hit = next((f for f in SETUP_FAILURE_MARKERS if f in ser.buf), None)
            if hit is not None:
                break
            now = time.time()
            if now - st['last_beat'] < 60:
                continue
            st['last_beat'] = now
            elapsed = int(now - t0); idle = int(now - st['last_data'])
            stage = st['last_rds'] or st['last_any'] or '(no device output at all)'
            print(f"   ...  {elapsed // 60}m{elapsed % 60:02d}s elapsed, quiet {idle}s: {stage[:120]}", flush=True)
            if idle >= 180 and not st['stalled']:
                st['stalled'] = True
                print("        no device output for 3 minutes - if this keeps up the setup ramdisk is stuck "
                      "(last step above)", flush=True)
            q = irec_query()
            if q and q.get('MODE') in ('DFU', 'Recovery'):
                print(f"        device is back in {q['MODE']} - the setup boot did not reach the ramdisk", flush=True)
                die(f"bootx failed (device in {q['MODE']}) - boot chain output: {chainlog}, log: {logs}")
    finally:
        if relay:
            relay.close()
    if hit is None:
        stage = rdsetup_stage(ser.buf)
        print(f"    last rdsetup step: {stage[:150]}" if stage else
              "    no [rdsetup] line at all - the ramdisk/kernel did not get that far")
        tail = log_tail(ser.buf, drop=('TKT ',))
        if tail:
            print(tail)
        die(f"no rdsetup result after {timeout // 60} minutes - full log: {logs}\n"
            f"    boot chain output: {chainlog}")
    if hit in SETUP_FAILURE_MARKERS:
        print(boot_failure_text(ser.buf, hit))
        what = "kernel panic" if hit in PANIC_MARKERS else "code-signing failure"
        die(f"{what} during the {mode} boot - full log: {logs}")
    if hit.endswith(b'FAILED'):
        die(f"rdsetup reported an error (see above) - nothing else was changed (full log: {logs})")
    ser.close()
    return ser.buf

def cmd_install(a):
    bad = host_check()
    if bad:
        die(host_tools_message(bad))
    sel = load_selected()
    if sel.get('build') and not getattr(a, 'build', None) and not a.skip_precheck:
        prof = find_profile(sel.get('board') or pick_board(), sel['build'])
        if not (prof and (prof.get('precheck') or {}).get('ok')):
            say(f"pre-check iOS {sel.get('version', '')} ({sel['build']}) before touching the phone ...")
            if not run_precheck(sel.get('board') or pick_board(), sel['build'], sel.get('ipsw') or None):
                die("pre-check failed - nothing was done on the phone (use --skip-precheck to override)")
    q, _ = current_device()     # pwned DFU, or the iBEC a failed earlier attempt left running
    board = board_of(q) or die(f"unsupported device CPID {q.get('CPID')} BDID {q.get('BDID')}")
    sel = load_selected()
    sel = sel if sel.get('board', board) == board else {}
    build = getattr(a, 'build', None) or sel.get('build')
    if not build:
        ch = version_choices(board) or die("no versions available (network?) - use --build or --ipsw")
        for i, (_, _, label) in enumerate(ch):
            print(f"   {i + 1}. {label}")
        build = ch[choose_index("   which number is the iOS installed on the phone? ", len(ch))][0]
    ver = sel.get('version', '') if sel.get('build') == build else \
        next((v for b, v, _ in version_choices(board) if b == build), '')
    given_ipsw = getattr(a, 'ipsw', None) or (sel.get('ipsw') if sel.get('build') == build else None)
    prof = ensure_profile(board, build, ver, given_ipsw)
    say(f"iPhone ECID {q['ECID']}  {board}  -> profile iOS {prof['version']} ({prof['build']})"
        f"{'' if prof.get('tested') else '  [NOT DEVICE-TESTED]'}")
    say("2nd Data shares the System volume with stock iOS, so the phone MUST be running iOS "
        f"{prof['version']} ({prof['build']}). The setup boot checks this again.")
    ws = Workspace(q['ECID'], prof)
    # stock iOS was updated (OTA): 2nd Data runs on the stock System volume, so it is rebuilt for the new build (profile,
    # kernel/iBoot/TXM patches, daemons, APTicket read again by rdsetup) while DataB is kept - rdsetup reuses an
    # existing DataB and skips the template copy. DEVELOPING: not device-tested yet.
    prev = installed_ws(q, need_boot=False)
    prev = prev if prev and prev.profile['build'] != prof['build'] else None
    if prev:
        say(f"2nd Data is built for iOS {prev.profile['version']} ({prev.profile['build']}); the phone runs iOS "
            f"{prof['version']} ({prof['build']}) -> UPDATE 2nd Data: DataB (apps, data, jailbreak) is kept, the boot "
            "chain and the patched daemons are rebuilt for the new build. [developing feature]")
        if not ask("Update 2nd Data to the new iOS (DataB is kept)?", default=True):
            return
        if not os.path.exists(ws.p('out/osb_ssh/id_ed25519')) and os.path.isdir(prev.p('out/osb_ssh')):
            shutil.copytree(prev.p('out/osb_ssh'), ws.p('out/osb_ssh'), dirs_exist_ok=True)   # same SSH key
        ws.state['updated_from'] = prev.profile['build']
    elif ws.state.get('installed') and not ask("This phone already has 2nd Data. Run the installer again (DataB is kept)?"):
        return
    ws.state.update(board=prof['board'], build=prof['build']); ws.save()
    ipsw = find_ipsw(prof, given_ipsw); say(f"IPSW: {ipsw}")
    extract_ipsw(ws, ipsw)
    prepare_rootfs(ws, ipsw)
    complete_profile(ws)
    prepare_tickets(ws)
    rebuilt = prepare_iboot(ws)
    say("build setup chain ..."); build_setup_chain(ws, 'install')
    current_device()        # pwned DFU, or the iBEC a failed earlier attempt left running (setup_boot resumes)
    buf = setup_boot(ws, 'install', rebuilt=rebuilt)
    import re
    m = re.search(rb'SYSBUILD (\S+) SYSVER (\S+)', buf)
    if not m or m.group(1).decode() != prof['build']:
        die(f"the phone runs {m.group(1).decode() if m else '?'} - does not match profile {prof['build']}. "
            "Stopping (DataB was created but is unused; remove it with ./dualboot.py remove).")
    tkt, d = parse_ticket(buf)
    if tkt is None:
        die(f"could not rebuild the APTicket from the device output ({d}) - run install again (DataB is kept)")
    open(ws.p('out/apticket.installed.der'), 'wb').write(tkt)
    say(f"installed APTicket: {d[:16]}... ({len(tkt)} bytes)")
    ws.state['setup'] = time.strftime('%Y-%m-%d %H:%M:%S')
    # DataB exists from here on: mark the workspace installed before building the boot artifacts, so a
    # failed build can still be retried/updated/removed instead of looking like a fresh phone.
    ws.state['installed'] = True
    ws.save()
    say("build 2nd Data ...")
    ensure_daemons(ws); build_osb(ws)
    if prev:
        prev.state.update(installed=False, superseded_by=prof['build']); prev.save()
        os2_resign(ws)
    say("Setup done. Hold the buttons to reset the phone, then put it back into pwned DFU for the first 2nd Data boot.")
    q = wait_dfu(pwned=True)
    ser, logpath = open_uart(ws, 'firstboot')
    a.uart, a.uart_log, a.uart_ready = ser, logpath, True
    a.no_wait = True
    cmd_boot(a)                      # keep the same UART open: the first OS B boot is watched below
    say("First boot: jbloader installs the bootstrap, SSH and activation (~2-3 minutes) ...")
    if not wait_for_second_data(ws, q['ECID'], 900, ser, logpath):
        hint = f"\n    full log: {logpath}" if ser else ""
        die("2nd Data did not come up on SSH - check the screen (verbose boot). Once it is up, run: "
            "./dualboot.py provision" + hint)
    a.ecid = q['ECID']
    cmd_provision(a)
    say("DONE. Finish Setup on the phone (Wi-Fi, Apple ID ...). Reboot = stock iOS; 2nd Data again: pwned DFU -> ./boot.sh")
    warn("If the phone shows 'iPhone Partially Set Up': tap 'Continue with Partial Setup'. "
         "NEVER 'Erase and Start Over'.")

def cmd_remove(a):
    q = wait_dfu(pwned=True)
    cands = [(d, s) for d, s in workspaces_for(q['ECID']) if s.get('installed')]
    if not cands:
        die("no installed 2nd Data workspace for this phone (the setup ramdisk needs the IPSW + ticket) - run "
            "install first or use the computer it was installed from")
    d, s = cands[-1]
    ws = Workspace(q['ECID'], profile_or_die(s.get('board'), s.get('build')))
    staged = [w for w, st in os2_workspaces(q['ECID']) if st.get('staged')]
    if staged:
        die("a 2nd iOS is installed on this phone (" + ', '.join(os.path.basename(w) for w in staged) + "): its "
            "cryptex copy lives in the same Preboot folder that remove deletes. Remove it first: boot 2nd Data, "
            "then ./dualboot.py os2 remove")
    if not ask("REMOVE 2nd Data: delete the DataB volume (all 2nd Data data) and the tool's ob folder in Preboot. "
               "Stock iOS is untouched. Continue?"):
        return
    if not os.path.exists(ws.p('build/ipsw/BuildManifest.plist')):
        extract_ipsw(ws, find_ipsw(ws.profile, getattr(a, 'ipsw', None)))
    prepare_tickets(ws); rebuilt = prepare_iboot(ws)
    say("build setup chain (remove) ..."); build_setup_chain(ws, 'remove')
    q = wait_dfu(pwned=True)
    setup_boot(ws, 'remove', rebuilt=rebuilt)
    ws.state.update(installed=False, provisioned=None, removed=time.strftime('%Y-%m-%d %H:%M:%S')); ws.save()
    say("2nd Data removed. Hold the buttons to reset the phone -> stock iOS boots normally.")

# ------------------------------------------------------------------------------------------- provision
DAEMONS = [  # mkdaemon name, stock program, weak dylib (OS B fix loaded into the daemon)
    ('ctkd', '/System/Library/Frameworks/CryptoTokenKit.framework/ctkd', None),
    ('coreauthd', '/System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd',
     '/private/preboot/Cryptexes/ob/ca.dylib'),
    ('commcenter', '/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter',
     '/private/var/wireless/Library/obfdr.dylib'),
    ('securityd', '/usr/libexec/securityd', '/private/var/Keychains/obkeychain.dylib'),
    ('lockdownd', '/usr/libexec/lockdownd', '/private/var/root/Library/Lockdown/obpair.dylib'),
    ('mobileactivationd', '/usr/libexec/mobileactivationd', None),
]
JOBS = ['com.apple.CommCenter', 'com.apple.CoreAuthentication.daemon', 'com.apple.ctkd', 'com.apple.mobile.lockdown',
        'com.apple.securityd']
DAEMON_FILES = ([n for n, _, _ in DAEMONS] + [l + '.plist' for l in JOBS + ['com.apple.watchdogd']])

def _import_daemons(ws):
    """Copy prebuilt daemons from OSB_DAEMONS into the workspace.

    mkdaemon.py signs natively on every host now, but OSB_DAEMONS is still useful to reuse a Mac-built set or to
    supply daemons without the stock rootfs (typically `<mac-workspace>/build/daemons`)."""
    src = os.environ.get('OSB_DAEMONS')
    if not src:
        return
    if not os.path.isdir(src):
        die(f"OSB_DAEMONS={src} is not a directory (expected the daemons + job plists of <workspace>/build/daemons)")
    dst = ws.p('build/daemons'); os.makedirs(dst, exist_ok=True)
    for name in DAEMON_FILES:
        have, want = os.path.join(dst, name), os.path.join(src, name)
        if not os.path.exists(have) and os.path.exists(want):
            shutil.copy2(want, have)

def check_daemons(ws):
    """Refuse early when the patched daemons are neither buildable here nor prebuilt."""
    _import_daemons(ws)
    if os.path.exists(ws.p('rootfs/usr/libexec/securityd')):
        return
    missing = [n for n in DAEMON_FILES if not os.path.exists(ws.p('build/daemons', n))]
    if not missing:
        return
    shown = ', '.join(missing[:4]) + (', ...' if len(missing) > 4 else '')
    die(f"the patched daemons are missing ({shown}) and there is no stock rootfs ({ws.p('rootfs')}) to build them "
        "from.\n"
        "    Run the installer again so the filesystem DMG is extracted, or point OSB_DAEMONS at a directory with\n"
        f"    the daemons + job plists. Expected in: {ws.p('build/daemons')}")

def ensure_daemons(ws):
    """Patched daemon copies + job plists in <ws>/build/daemons (rebuilt from the rootfs when it is available)."""
    _import_daemons(ws)
    have_rootfs = os.path.exists(ws.p('rootfs/usr/libexec/securityd'))
    os.makedirs(ws.p('build/daemons'), exist_ok=True)
    if have_rootfs:
        for name, path, weak in DAEMONS:
            ws.py('mkdaemon.py', name, path, *(['--weak-dylib', weak] if weak else []), capture=True)
        import plistlib
        c = plistlib.load(open(ws.p('rootfs/System/Library/xpc/launchd.plist'), 'rb'))
        j = dict(c['LaunchDaemons']['/System/Library/LaunchDaemons/com.apple.watchdogd.plist'])
        for k in ('KeepAlive', 'LaunchEvents', '_PanicOnCrash'):
            j.pop(k, None)
        plistlib.dump(j, open(ws.p('build/daemons/com.apple.watchdogd.plist'), 'wb'), fmt=plistlib.FMT_XML)
    check_daemons(ws)

def build_stage(ws):
    st = ws.p('build/stage')
    shutil.rmtree(st, ignore_errors=True)
    for d in ('boot', 'device', 'pkgs', 'daemons', 'jobs', 'scripts'):
        os.makedirs(os.path.join(st, d))
    shutil.copy2(os.path.join(PAYLOAD, 'boot/obhook.dylib'), os.path.join(st, 'boot'))
    for sub in ('device', 'pkgs'):
        for f in os.listdir(os.path.join(PAYLOAD, sub)):
            shutil.copy2(os.path.join(PAYLOAD, sub, f), os.path.join(st, sub, f))
    for name in ('ctkd', 'coreauthd', 'commcenter', 'securityd', 'lockdownd'):
        shutil.copy2(ws.p('build/daemons', name), os.path.join(st, 'daemons', name))
    for l in JOBS + ['com.apple.watchdogd']:
        shutil.copy2(ws.p('build/daemons', l + '.plist'), os.path.join(st, 'jobs', l + '.plist'))
    shutil.copy2(os.path.join(PAYLOAD, 'boot/com.apple.mobileactivationd.plist'), os.path.join(st, 'jobs'))
    for f in ('osb-boot.sh', 'jbjob.sh', 'obhook-restart.sh', 'uicache.wrapper.sh'):
        shutil.copy2(os.path.join(ROOT, 'device', f), os.path.join(st, 'scripts', f))
    shutil.copy2(os.path.join(ROOT, 'device/provision.sh'), st)
    return st

def ssh_argv(ssh):
    return ['ssh', *ssh._base(), '-p', str(SSH_PORT), 'root@localhost']

def stream_tar(ssh, src_dir, names, dest, extra_tar=()):
    """tar src_dir/names | ssh 'tar -x -C dest' (no temp files on either side).

    Both sides' exit codes matter: a host tar that cannot read a file and a phone
    tar that cannot write one must both fail the stream (the old `; echo done`
    made every remote error look like success).
    """
    ssh._iproxy()
    # COPYFILE_DISABLE: macOS tar would add an AppleDouble ._<name> file for every file carrying an xattr (quarantine of a
    # downloaded ZIP checkout, provenance) and the phone's tar extracts them as real files (._*.deb in pkgs/ ...)
    err = tempfile.TemporaryFile()
    tar = subprocess.Popen(['tar', *extra_tar, '-C', src_dir, '-cf', '-', *names], stdout=subprocess.PIPE,
                           stderr=err, env=dict(os.environ, COPYFILE_DISABLE='1'))
    rc = subprocess.run(ssh_argv(ssh) + ['-o', 'Compression=no', f'mkdir -p {dest} && tar -C {dest} -xpf -'],
                        stdin=tar.stdout, capture_output=True, text=True)
    tar.stdout.close()
    host_rc = tar.wait()
    err.seek(0)
    host_err = err.read().decode('utf-8', 'replace').strip()
    err.close()
    if host_rc:
        warn(f"local tar from {src_dir} failed ({host_rc}): {host_err[-400:]}")
    if rc.returncode:
        warn(f"tar on the phone into {dest} failed ({rc.returncode}): {(rc.stderr or '').strip()[-400:]}")
    return host_rc == 0 and rc.returncode == 0

def connect_osb(ecid=None, ws=None):
    ws = ws or only_installed_ws(ecid)
    udid = device_udid(ws.ecid) or die("no iPhone on USB - is 2nd Data booted?"
                                       + (" (Windows: run setup.cmd if pymobiledevice3 is missing)" if IS_WINDOWS else ""))
    ssh = SSH(ws, udid)
    if not ssh.wait(timeout=120):
        die("cannot SSH into 2nd Data (wait until it has booted, then retry)")
    return ws, ssh

def _staged_apps(ws):
    """[(bundle name, CFBundleExecutable)] of the build's staged_system_apps, from the image or an extracted rootfs."""
    import plistlib
    image = apfs_source(ws)
    root = '/private/var/staged_system_apps'
    pairs = []
    if image:
        try:
            apps = [n for n, info in apfs_stage.list_directory(image, root)
                    if info.is_dir and n.endswith('.app')]
            infos = apfs_stage.read_files(image, [f'{root}/{a}/Info.plist' for a in apps])
        except apfs.APFSError as e:
            warn(f"cannot read the rootfs image: {e}"); return []
        for app in apps:
            data = infos.get(f'{root}/{app}/Info.plist')
            if not data:
                continue
            exe = plistlib.loads(data).get('CFBundleExecutable')
            if exe:
                pairs.append(f'{app}:{exe}')
        return pairs
    staged = ws.p('rootfs/private/var/staged_system_apps')
    if not os.path.isdir(staged):
        return []
    for app in sorted(os.listdir(staged)):
        info = os.path.join(staged, app, 'Info.plist')
        if app.endswith('.app') and os.path.exists(info):
            with open(info, 'rb') as f:
                exe = plistlib.load(f).get('CFBundleExecutable')
            if exe:
                pairs.append(f'{app}:{exe}')
    return pairs

def install_system_apps(ws, ssh):
    n = ssh.run('ls -d /private/var/containers/Bundle/Application/*/*.app 2>/dev/null | wc -l', check=False).stdout.strip()
    n = int(n or 0)
    # after an update (stock iOS -> new build, DataB kept) the installed system apps are the old build's: stage the new
    # build's staged_system_apps once and let SystemAppMigrator install them again (developing: not device-tested)
    if ws.state.get('updated_from') and not ws.state.get('sysapps_refreshed'):
        return refresh_system_apps(ws, ssh)
    if n >= 20:
        say(f"system apps: already installed ({n})"); return
    on_dev = ssh.run('ls /private/var/staged_system_apps 2>/dev/null | wc -l', check=False).stdout.strip()
    if int(on_dev or 0) == 0:          # rdsetup copies them into DataB at install; fall back to the rootfs copy
        image = apfs_source(ws)
        staged = ws.p('rootfs/private/var/staged_system_apps')
        if not image and not os.path.isdir(staged):
            warn("neither the phone nor the rootfs has staged_system_apps - skipping system apps"); return
        say("system apps: copying staged_system_apps (~1.2 GB) ...")
        if image:
            ok = native_stream(ssh, image, '/private/var', paths=['private/var/staged_system_apps'],
                               strip='private/var', what='staged_system_apps')
        else:
            ok = stream_tar(ssh, ws.p('rootfs/private/var'), ['staged_system_apps'], '/private/var',
                            extra_tar=('--uid', '0', '--gid', '0'))
        if not ok:
            warn("copying staged_system_apps failed"); return
    say("system apps: installing with SystemAppMigrator (~5 minutes) ...")
    ssh.run('/var/jb/usr/bin/sysapps', check=False, timeout=1200)
    n = ssh.run('ls -d /private/var/containers/Bundle/Application/*/*.app 2>/dev/null | wc -l', check=False).stdout.strip()
    say(f"system apps: {n} apps"); ssh.run('killall -9 SpringBoard', check=False)

def refresh_system_apps(ws, ssh):
    """After a stock update (developing): replace the old build's system apps on DataB in place with this build's
    (device/sysapps-refresh.sh). SystemAppMigrator, even with didUpgrade, cannot update them from 2nd Data."""
    image = apfs_source(ws)
    staged = ws.p('rootfs/private/var/staged_system_apps')
    if not image and not os.path.isdir(staged):
        warn("no staged_system_apps in the rootfs - system apps not refreshed"); return
    pairs = _staged_apps(ws)
    say(f"system apps: updated from {ws.state['updated_from']} - replacing the installed system apps with this "
        f"build's ({len(pairs)} staged) ...")
    T = '/var/jb/tmp/dualboot-sysapps'
    ssh.run(f'rm -rf {T}', check=False)
    if image:
        ok = native_stream(ssh, image, f'{T}/new', paths=['private/var/staged_system_apps'],
                           strip='private/var/staged_system_apps', what='the new system apps')
    else:
        ok = stream_tar(ssh, ws.p('rootfs/private/var/staged_system_apps'), ['.'], f'{T}/new',
                        extra_tar=('--uid', '0', '--gid', '0'))
    if not ok:
        warn("copying the new system apps failed"); return
    st = ws.p('build/stage-sysapps'); shutil.rmtree(st, ignore_errors=True); os.makedirs(st)
    shutil.copy2(os.path.join(ROOT, 'device/sysapps-refresh.sh'), st)
    stream_tar(ssh, st, ['sysapps-refresh.sh'], T)
    bak = f'/var/jb/tmp/sysapps-prev-{ws.state["updated_from"]}'
    r = ssh.run(f'/var/jb/usr/bin/zsh {T}/sysapps-refresh.sh {T}/new {bak} ' + ' '.join(pairs), check=False, timeout=1200)
    print('\n'.join('    ' + l for l in (r.stdout + r.stderr).strip().splitlines()))
    ssh.run(f'rm -rf {T}', check=False)
    if 'REFRESHED' not in r.stdout:
        warn("refreshing the system apps failed (see above)"); return
    ws.state['sysapps_refreshed'] = time.strftime('%Y-%m-%d %H:%M:%S'); ws.save()
    say(f"system apps: done (old bundles kept in {bak} on the phone)")
    ssh.run('/var/jb/usr/bin/sbreload >/dev/null 2>&1 || killall -9 SpringBoard', check=False)

def pair_with_computer(ws, ssh):
    if IS_WINDOWS:
        say("if the iPhone asks, tap 'Trust' (do not touch anything else while the alert is up)")
    ok, out = pair_device(ssh.udid, timeout=120 if IS_WINDOWS else None)
    if ok:
        say("this computer is paired with 2nd Data"); return
    say("On the iPhone: tap 'Trust' (do not touch anything else while the alert is up)")
    for _ in range(3):
        if sys.stdin.isatty():
            input("   -> press Enter after tapping Trust ")
        else:
            time.sleep(20)
        ok, out = pair_device(ssh.udid, timeout=120 if IS_WINDOWS else None)
        if ok:
            say("pair OK"); return
        warn(out.strip()[-400:])
        if 'denied' in out.lower():
            ssh.run('launchctl kickstart -k system/com.apple.mobile.lockdown', check=False)
    warn("pairing not finished - redo it later with: ./dualboot.py provision --apply")

def cmd_provision(a, ws=None):
    ws, ssh = connect_osb(getattr(a, 'ecid', None), ws)
    running = os2_on_device(ssh)            # the daemons are built per iOS build: never push one OS's onto the other
    if isinstance(ws, OS2Workspace) and running != ws.profile['build']:
        die("the phone is not running the 2nd iOS " + ws.profile['build'] + " (boot it with ./dualboot.py os2 boot)")
    if not isinstance(ws, OS2Workspace) and running:
        die(f"the phone is running the 2nd iOS ({running}), not 2nd Data - use ./dualboot.py os2 provision")
    first = not ws.state.get('provisioned')
    say("preparing the patched daemons ..."); ensure_daemons(ws)
    st = build_stage(ws)
    P = '/var/jb/tmp/dualboot-payload'
    say("uploading the payload ...")
    ssh.run(f'rm -rf {P}', check=False)
    if not stream_tar(ssh, st, ['.'], P):
        die("uploading the payload failed")
    say("installing the fixes on the phone ...")
    r = subprocess.run(ssh_argv(ssh) + [f'/var/jb/usr/bin/zsh {P}/provision.sh {P}'])
    if r.returncode:
        die("provision.sh reported errors - see /var/jb/var/log/dualboot-provision.log on the phone")
    if first or getattr(a, 'apply', False):
        # securityd and lockdownd start from the launchd cache override (/cores/daemons) before provision.sh has put
        # obkeychain/obpair on DataB; their weak load found nothing, so restart them now (securityd first). Without
        # this the first boot has no software keychain and lockdownd answers pairing with MissingValue (-12).
        say("restarting securityd + lockdownd so they load obkeychain/obpair ...")
        ssh.run('launchctl kickstart -k system/com.apple.securityd; sleep 3; '
                'launchctl kickstart -k system/com.apple.mobile.lockdown; sleep 3', check=False)
    install_system_apps(ws, ssh)
    ws.state['provisioned'] = time.strftime('%Y-%m-%d %H:%M:%S'); ws.save()
    if first or getattr(a, 'apply', False):
        say("applying now (osb-boot.sh: swap daemons, activation, enable tweaks, respring) ...")
        ssh.run('nohup /var/jb/usr/bin/zsh /var/jb/usr/libexec/osb-boot.sh >/dev/null 2>&1 &', check=False)
        time.sleep(30)
        pair_with_computer(ws, ssh)
    else:
        say("updated. Daemon/boot changes take effect on the next boot (or run: provision --apply)")
    say("provision: done")

# ------------------------------------------------------------------------------------------- 2nd iOS (DEVELOPING)
# A second iOS 27.x build on its own volumes, next to stock iOS and 2nd Data. DEVELOPING FEATURE: written and
# statically checked, NOT device-tested yet.
#   OS2System  APFS role VM (8)    the build's root filesystem (unsealed copy), mounted read-only over "/" by jbinit
#   OS2Data    APFS role Enterprise (512)  its /private/var (role 2 is a stock "User" volume)
#   Preboot:/Cryptexes/ob/os2/<build>/{OS,App}  the build's cryptex content (dyld shared cache ...): the kernel maps a
#              shared cache only from the root or the Preboot volume; OS2System's /System/Cryptexes/{OS,App} point here
# Installing needs 2nd Data (its APTicket, SEP image and SSH key, and a running system to copy ~22 GB onto the new
# volumes over SSH). Booting it is the 2nd Data boot chain built from the other build's IPSW, plus the OS2 DeviceTree
# roles (dt_patch.OS2_OPS), jbinit's OS2 variant and the cryptex trust caches (mk_osbjb.py, OSB_OS2=1).
OS2_PREFIX = 'os2-'
OS2_STAGE = '/var/jb/tmp/dualboot-os2'
OS2_KEYS = ['Cryptex1,SystemTrustCache', 'Cryptex1,AppTrustCache']

class OS2Workspace(Workspace):
    """~/dualboot-work/os2-<ECID>-<build>"""
    def __init__(self, ecid, profile):
        super().__init__(ecid, profile, prefix=OS2_PREFIX)

    def env(self, **extra):
        return super().env(OSB_OS2='1', OSB_OS2_SYSDEV=self.state.get('sysdev', ''), **extra)

def os2_workspaces(ecid=None):
    """[(dir, state)] of the 2nd iOS workspaces (of one phone if ecid is given)."""
    e = ecid.lower().replace('0x', '').zfill(16) if ecid else ''
    out = []
    for d in sorted(glob.glob(os.path.join(WORKROOT, OS2_PREFIX + (e + '-' if e else '') + '*'))):
        st = os.path.join(d, 'state.json')
        out.append((d, common.load_state(st)))
    return out

def os2_ws(ecid=None, need='ready'):
    """The one 2nd iOS workspace whose state has `need` set."""
    c = [(d, s) for d, s in os2_workspaces(ecid) if s.get(need)]
    if len(c) != 1:
        if c:
            die("more than one 2nd iOS workspace: " + ', '.join(os.path.basename(d) for d, _ in c))
        die(f"no 2nd iOS installed for this phone (run: {menu_cmd()} -> 2nd iOS -> Install)")
    d, s = c[0]
    return OS2Workspace(os.path.basename(d)[len(OS2_PREFIX):].split('-')[0],
                        find_profile(s['board'], s['build']) or die(f"no profile for {s['build']}"))

def os2_on_device(ssh):
    """Build of the 2nd iOS when the phone is currently running it (its root has /.dualboot-os2), else ''."""
    return ssh.run('cat /.dualboot-os2 2>/dev/null', check=False).stdout.strip()

def prepare_os2_images(ws, ipsw, imgs=('fs', 'sys', 'app')):
    """Decrypted filesystem DMG and OS/App cryptex DMGs of the build, kept in <ws>/build/os2img (~16 GB)."""
    d = ws.p('build/os2img'); os.makedirs(d, exist_ok=True)
    names = {'fs': 'fs.dmg', 'sys': 'os.dmg', 'app': 'app.dmg'}
    out = {}
    for kind in imgs:
        dst = os.path.join(d, names[kind])
        if not os.path.exists(dst):
            tmp = os.path.join(d, 'tmp-' + kind); shutil.rmtree(tmp, ignore_errors=True); os.makedirs(tmp)
            say(f"2nd iOS: extracting the {names[kind]} of {ws.profile['build']} (needs network for the AEA key) ...")
            os.rename(extract_plain_dmg(ipsw, kind, tmp, names[kind]), dst)
            shutil.rmtree(tmp, ignore_errors=True)
        out[kind] = dst
    return out

def attach_ro(dmg, mnt):
    """Attach read-only with ownership honoured (the copy must keep root/mobile owners, setuid bits ...)."""
    os.makedirs(mnt, exist_ok=True)
    run('hdiutil', 'detach', mnt, check=False, capture=True)
    run('hdiutil', 'attach', '-readonly', '-nobrowse', '-noverify', '-owners', 'on', '-mountpoint', mnt, dmg, capture=True)
    return mnt

def apparent_kb(path):
    r = run('du', '-skA', path, check=False, capture=True)
    return int((r.stdout.split() or ['0'])[0])

def stream_strict(ssh, src_dir, dest, excludes=()):
    """tar src_dir/. | ssh 'tar -x -C dest' with numeric owners, no macOS metadata; True only if both ends succeed."""
    ssh._iproxy()
    env = dict(os.environ, COPYFILE_DISABLE='1')
    ex = [x for e in excludes for x in ('--exclude', e)]
    tar = subprocess.Popen(['tar', '--numeric-owner', '--no-mac-metadata', '--no-xattrs', '--no-acls', '--no-fflags',
                            *ex, '-C', src_dir, '-cf', '-', '.'], stdout=subprocess.PIPE, env=env)
    rc = subprocess.run(ssh_argv(ssh) + ['-o', 'Compression=no',
                        f'mkdir -p {dest} && tar --numeric-owner --warning=no-unknown-keyword -C {dest} -xpf - && echo STREAM-OK'],
                        stdin=tar.stdout, capture_output=True, text=True)
    tar.stdout.close(); tar.wait()
    if rc.returncode or 'STREAM-OK' not in rc.stdout or tar.returncode:
        warn(f"copy to {dest} failed (tar {tar.returncode}, ssh {rc.returncode}): {rc.stderr.strip()[-400:]}")
        return False
    return True

def _os2_native_steps(imgs, build):
    """(what, source image, dest on phone, write_tar options) for the native OS2 staging."""
    return [
        ("rootfs -> OS2System (~14 GB)", imgs['fs'], '/var/jb/tmp/os2/sys',
         dict(excludes=['private/var', '.fseventsd', '.Trashes', '.Spotlight-V100'])),
        ("/private/var -> OS2Data (~1.2 GB)", imgs['fs'], '/var/jb/tmp/os2/data',
         dict(paths=['private/var'], strip='private/var')),
        ("OS cryptex -> Preboot (~7 GB)", imgs['sys'], f'/private/preboot/Cryptexes/ob/os2/{build}/OS',
         dict(excludes=['.fseventsd'])),
        ("App cryptex -> Preboot", imgs['app'], f'/private/preboot/Cryptexes/ob/os2/{build}/App',
         dict(excludes=['.fseventsd'])),
    ]

def stage_os2(ws, ssh, imgs):
    """On 2nd Data: create + mount OS2System/OS2Data, copy the build's rootfs, /private/var and cryptexes, fix the
    cryptex links, unmount. Returns (sysdev, datadev)."""
    import re
    B = ws.profile['build']
    st = ws.p('build/os2stage'); shutil.rmtree(st, ignore_errors=True); os.makedirs(st)
    shutil.copy2(os.path.join(PAYLOAD, 'device/os2vol'), st)
    shutil.copy2(os.path.join(ROOT, 'device/os2-stage.sh'), st)
    ssh.run(f'rm -rf {OS2_STAGE}', check=False)
    if not stream_tar(ssh, st, ['.'], OS2_STAGE):
        die("uploading os2vol / os2-stage.sh failed")
    ssh.run(f'chmod 755 {OS2_STAGE}/os2vol {OS2_STAGE}/os2-stage.sh', check=False)
    sh = f'/var/jb/usr/bin/zsh {OS2_STAGE}/os2-stage.sh'
    mnts = {}
    def bail(msg):
        ssh.run(f'{sh} unmount', check=False)
        for m in mnts.values():
            run('hdiutil', 'detach', m, check=False, capture=True)
        die(msg)
    say("2nd iOS: creating OS2System + OS2Data and mounting them on the phone ...")
    r = ssh.run(f'{sh} prepare {B}', check=False, timeout=600)
    print('\n'.join('    ' + l for l in (r.stdout + r.stderr).strip().splitlines()))
    m = re.search(r'MOUNTED sys=(disk\d+s\d+) data=(disk\d+s\d+)', r.stdout)
    if r.returncode or not m:
        bail("os2-stage.sh prepare failed (see above)")
    sysdev, datadev = m.groups()
    ws.state.update(sysdev=sysdev, datadev=datadev); ws.save()
    # macOS attaches the images with hdiutil (as before); elsewhere the APFS reader streams them directly. OSB_NATIVE=1
    # exercises the native path on a Mac too.
    native = not IS_MACOS or os.environ.get('OSB_NATIVE') == '1'
    if native:
        try:
            version = apfs_stage.read_file(imgs['fs'], '/System/Library/CoreServices/SystemVersion.plist')
            if version.count(f'<string>{B}</string>'.encode()) == 0:
                bail(f"{imgs['fs']} is not iOS build {B}")
            need = sum(apfs_stage.apparent_kb(imgs[k]) for k in ('fs', 'sys', 'app')) + 2 * 1024 * 1024
        except apfs.APFSError as e:
            bail(f"cannot read the iOS images: {e}")
        steps = _os2_native_steps(imgs, B)
    else:
        for kind, dmg in imgs.items():
            mnts[kind] = attach_ro(dmg, ws.p('build/os2img', 'mnt-' + kind))
        fs = mnts['fs']
        if os.stat(os.path.join(fs, 'usr/libexec')).st_uid != 0:
            bail("the filesystem DMG is attached without its owners (hdiutil -owners on was ignored) - copying it would "
                 "make every system file belong to your Mac user. Nothing was copied.")
        if not open(os.path.join(fs, 'System/Library/CoreServices/SystemVersion.plist'), 'rb').read().count(f'<string>{B}</string>'.encode()):
            bail(f"{imgs['fs']} is not iOS build {B}")
        need = sum(apparent_kb(mnts[k]) for k in ('fs', 'sys', 'app')) + 2 * 1024 * 1024
        steps = [("rootfs -> OS2System (~14 GB)", fs, '/var/jb/tmp/os2/sys', dict(excludes=['./private/var', './.fseventsd', './.Trashes', './.Spotlight-V100'])),
                 ("/private/var -> OS2Data (~1.2 GB)", os.path.join(fs, 'private/var'), '/var/jb/tmp/os2/data', dict()),
                 ("OS cryptex -> Preboot (~7 GB)", mnts['sys'], f'/private/preboot/Cryptexes/ob/os2/{B}/OS', dict(excludes=['./.fseventsd'])),
                 ("App cryptex -> Preboot", mnts['app'], f'/private/preboot/Cryptexes/ob/os2/{B}/App', dict(excludes=['./.fseventsd']))]
    free = int((re.search(r'FREE (\d+)', r.stdout) or [0, 0])[1])
    say(f"2nd iOS: needs ~{need // 1048576} GB on the phone, {free // 1048576} GB free")
    if free < need:
        bail("not enough free space on the phone for the 2nd iOS")
    for what, src, dest, opts in steps:
        say(f"2nd iOS: copying {what} over USB - several minutes ...")
        t0 = time.time()
        if native:
            ok = native_stream(ssh, src, dest, what=what, **opts)
        else:
            ok = stream_strict(ssh, src, dest, opts['excludes'])
        if not ok:
            bail(f"copying {what} failed - the volumes are left in place; run ./dualboot.py os2 install again, or "
                 "./dualboot.py os2 remove")
        say(f"   done in {int(time.time() - t0)} s")
    for mnt in mnts.values():
        run('hdiutil', 'detach', mnt, check=False, capture=True)
    mnts.clear()
    r = ssh.run(f'{sh} finish {B}', check=False, timeout=600)
    print('\n'.join('    ' + l for l in (r.stdout + r.stderr).strip().splitlines()))
    if r.returncode or f'STAGED {B}' not in r.stdout:
        bail("os2-stage.sh finish failed (see above)")
    return sysdev, datadev

def cmd_os2_install(a):
    warn("2nd iOS is a DEVELOPING FEATURE: not device-tested yet. Stock iOS and 2nd Data are not modified, but expect "
         "this one not to boot until it has been debugged.")
    bad = host_check()
    if bad:
        die(host_tools_message(bad))
    base = only_installed_ws(getattr(a, 'ecid', None))       # 2nd Data: APTicket, SEP image, SSH key, running system
    board = base.profile['board']
    build = a.build
    if not build and a.ipsw:
        import zipfile, plistlib
        build = plistlib.loads(zipfile.ZipFile(a.ipsw).read('BuildManifest.plist'))['ProductBuildVersion']
    if not build:
        ch = version_choices(board) or die("no versions available (network?) - use --build or --ipsw")
        for i, (_, _, label) in enumerate(ch):
            print(f"   {i + 1}. {label}")
        build = ch[choose_index("   which iOS for the 2nd iOS? ", len(ch))][0]
    ver = next((v for b, v, _ in version_choices(board) if b == build), '')
    if not ver:
        import precheck
        ver = (precheck.apple_build(BOARD_PRODUCTS.get(board, ''), build) or {}).get('version', '')
    if build == base.profile['build']:
        warn(f"{build} is also the phone's own iOS - allowed (separate, writable copy), but 2nd Data already runs it")
    if not a.skip_precheck and not run_precheck(board, build, a.ipsw):
        die("pre-check failed - nothing was done (use --skip-precheck to override)")
    prof = ensure_profile(board, build, ver, a.ipsw)
    ws = OS2Workspace(base.ecid, prof)
    ws.state.update(board=board, build=build, base=os.path.basename(base.root)); ws.save()
    if prof['build'] == base.profile['build'] and os.path.isdir(base.p('build/daemons')):
        # daemons are patched per iOS build: the same build's copies are valid for the 2nd iOS as well
        shutil.copytree(base.p('build/daemons'), ws.p('build/daemons'), dirs_exist_ok=True)
    say(f"2nd iOS: iOS {prof['version']} ({build}) for {board}, workspace {ws.root}")
    missing = [f for f in ('apticket.installed.der', 'rsep.img4') if not os.path.exists(base.p('out', f))]
    if missing:
        die(f"2nd Data is missing {', '.join(missing)} in {base.p('out')} - reinstall or rebuild 2nd Data first")
    for f in ('apticket.installed.der', 'rsep.img4'):
        shutil.copy2(base.p('out', f), ws.p('out', f))
    if not os.path.isdir(base.p('out/osb_ssh')):
        die(f"2nd Data has no SSH key in {base.p('out/osb_ssh')} - reinstall or rebuild 2nd Data first")
    shutil.copytree(base.p('out/osb_ssh'), ws.p('out/osb_ssh'), dirs_exist_ok=True)
    ipsw = find_ipsw(prof, a.ipsw); say(f"IPSW: {ipsw}")
    extract_ipsw(ws, ipsw, extra_keys=OS2_KEYS)
    imgs = prepare_os2_images(ws, ipsw)
    prepare_rootfs(ws, ipsw, dmg=imgs['fs'])
    complete_profile(ws)
    prepare_iboot(ws)
    ensure_daemons(ws)
    ws2, ssh = connect_osb(ws=base)
    other = os2_on_device(ssh)
    if other:
        die(f"the phone is running the 2nd iOS ({other}) - boot 2nd Data (pwned DFU -> ./boot.sh) and run this again")
    if not ask(f"Create OS2System + OS2Data on the phone and copy iOS {prof['version']} ({build}) onto them "
               "(~22 GB, stock iOS and DataB are not touched)?"):
        return
    sysdev, datadev = stage_os2(ws, ssh, imgs)
    ws.state.update(staged=time.strftime('%Y-%m-%d %H:%M:%S')); ws.save()
    say("2nd iOS: building its boot chain ...")
    build_osb(ws)
    ws.state['ready'] = True; ws.save()
    say(f"2nd iOS staged: OS2System={sysdev} OS2Data={datadev}. To boot it: pwned DFU -> ./dualboot.py os2 boot")
    say("A normal reboot still goes to stock iOS; ./boot.sh still boots 2nd Data.")

def cmd_os2_boot(a):
    check_boot_host()
    q, resume = current_device()
    ws = os2_ws(q['ECID'])
    if resume and chain_needs_pwn(ws, 'osbjb'):
        say("the last boot chain already sent firmware - that iBEC is not reusable; waiting for a fresh pwned DFU ...")
        q = wait_dfu(pwned=True); resume = False
    say(f"Boot the 2nd iOS {ws.profile['version']} ({ws.profile['build']}) from {ws.state.get('sysdev')} "
        "[developing feature]" + (" (iBEC already running)" if resume else ""))
    ser, logpath = open_uart(ws, 'os2-boot')
    r, chainlog = run_boot_chain(ws, ['--osbjb'] + (['--resume'] if resume else []), ser)
    if r:
        die(f"sending the boot chain failed - put the phone back into pwned DFU and retry\n"
            f"    boot chain output: {chainlog}")
    ws.state['last_boot'] = time.strftime('%Y-%m-%d %H:%M:%S'); ws.save()
    if a.no_wait:
        say("Chain sent."); return
    say("Waiting for the 2nd iOS (SSH) - the first boot unpacks the bootstrap (~2-3 minutes) ...")
    udid = wait_for_second_data(ws, q['ECID'], 900, ser, logpath, label='2nd iOS')
    if not udid:
        die(f"the 2nd iOS did not come up on SSH - read the UART log: {logpath}")
    if not ws.state.get('provisioned'):
        a.ecid = q['ECID']; a.apply = True
        cmd_provision(a, ws)
    say("2nd iOS is up. A normal reboot returns to stock iOS.")

def cmd_os2_provision(a):
    cmd_provision(a, os2_ws(getattr(a, 'ecid', None)))

def cmd_os2_remove(a):
    base = only_installed_ws(getattr(a, 'ecid', None))
    st = [(d, s) for d, s in os2_workspaces(base.ecid)]
    _, ssh = connect_osb(ws=base)
    other = os2_on_device(ssh)
    if other:
        die(f"the phone is running the 2nd iOS ({other}) - boot 2nd Data first (its volumes cannot be deleted while in use)")
    if not ask("REMOVE the 2nd iOS: delete OS2System + OS2Data and Preboot:/Cryptexes/ob/os2. Stock iOS and 2nd Data "
               "are untouched. Continue?"):
        return
    tmp = os.path.join(WORKROOT, '.os2stage'); shutil.rmtree(tmp, ignore_errors=True); os.makedirs(tmp)
    shutil.copy2(os.path.join(PAYLOAD, 'device/os2vol'), tmp); shutil.copy2(os.path.join(ROOT, 'device/os2-stage.sh'), tmp)
    ssh.run(f'rm -rf {OS2_STAGE}', check=False)
    if not stream_tar(ssh, tmp, ['.'], OS2_STAGE):
        die("uploading os2vol failed")
    shutil.rmtree(tmp, ignore_errors=True)
    r = ssh.run(f'chmod 755 {OS2_STAGE}/os2vol; /var/jb/usr/bin/zsh {OS2_STAGE}/os2-stage.sh remove', check=False, timeout=600)
    print('\n'.join('    ' + l for l in (r.stdout + r.stderr).strip().splitlines()))
    if r.returncode or 'REMOVED' not in r.stdout:
        die("removing the 2nd iOS failed (see above)")
    for d, s in st:
        s.update(staged=None, ready=False, provisioned=None, removed=time.strftime('%Y-%m-%d %H:%M:%S'))
        common.save_state(os.path.join(d, 'state.json'), s)
    say("2nd iOS removed.")

def cmd_os2_status(a):
    ws = os2_workspaces()
    if not ws:
        say(f"no 2nd iOS workspace (run: {menu_cmd()} -> 2nd iOS -> Install)")
    for d, s in ws:
        say(f"{os.path.basename(d)}: iOS {s.get('build', '?')} ready={bool(s.get('ready'))} "
            f"OS2System={s.get('sysdev', '-')} OS2Data={s.get('datadev', '-')} last_boot={s.get('last_boot', '-')}")

def os2_resign(base):
    """After a 2nd Data update the installed APTicket (and its Preboot folder) changed: sign the 2nd iOS boot chain with
    the new one."""
    for d, s in os2_workspaces(base.ecid):
        if not s.get('ready'):
            continue
        ws = OS2Workspace(base.ecid, profile_or_die(s['board'], s['build']))
        for f in ('apticket.installed.der', 'rsep.img4'):
            shutil.copy2(base.p('out', f), ws.p('out', f))
        say(f"2nd iOS {s['build']}: re-signing its boot chain with the new APTicket ...")
        build_osb(ws)

def cmd_os2(a):
    {'install': cmd_os2_install, 'boot': cmd_os2_boot, 'provision': cmd_os2_provision, 'remove': cmd_os2_remove,
     'status': cmd_os2_status, None: cmd_os2_status}[a.os2cmd](a)

def main():
    ap = argparse.ArgumentParser(prog='dualboot.py', description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--no-wait', action='store_true', help="don't wait for SSH after booting")
    sub = ap.add_subparsers(dest='cmd')
    sub.add_parser('boot', help='boot 2nd Data (pwned DFU)').add_argument(
        '--no-wait', action='store_true', default=argparse.SUPPRESS)
    s = sub.add_parser('install', help='first-time setup'); s.add_argument('--ipsw'); s.add_argument('--build')
    s.add_argument('--skip-precheck', action='store_true')
    s = sub.add_parser('remove', help='delete DataB + Preboot files'); s.add_argument('--ipsw')
    s = sub.add_parser('provision', help='(re)apply userland fixes over SSH'); s.add_argument('--ecid')
    s.add_argument('--apply', action='store_true', help='also run osb-boot.sh now (restarts daemons, respring)')
    sub.add_parser('status'); sub.add_parser('doctor')
    s = sub.add_parser('ssh', help='ssh into 2nd Data'); s.add_argument('--ecid'); s.add_argument('remote', nargs='*')
    sub.add_parser('rebuild', help='rebuild the 2nd Data boot artifacts').add_argument('--ecid')
    s = sub.add_parser('retry', aliases=['again'],
                       help='re-run the setup chain from wherever the phone is (no re-pwn unless needed)')
    s.add_argument('--mode', choices=('install', 'remove'), default='install')
    s.add_argument('--jump', action='store_true',
                   help='bootx only, reusing the kernel/ramdisk the running iBEC already holds')
    s.add_argument('--wait', action='store_true', help='from stock Recovery: wait for pwned DFU, then run')
    s.add_argument('--force', action='store_true', help='send even when the chain audit says bootx would reject it')
    s.add_argument('--now', action='store_true', help='send even when the DFU came from a reset (skips the panic prompt)')
    s = sub.add_parser('versions', help='iOS versions: local profiles + Apple builds'); s.add_argument('--board')
    s.add_argument('--plain', action='store_true', help=argparse.SUPPRESS)
    s = sub.add_parser('select', help='choose the iOS version installed on the phone')
    s.add_argument('--board', help=BOARD_HELP); s.add_argument('--build'); s.add_argument('--ipsw')
    s.add_argument('--auto', action='store_true', help='read it from the phone (booted into iOS, USB)')
    s.add_argument('--no-precheck', action='store_true', help="don't run the pre-check after selecting")
    s = sub.add_parser('precheck', help='check every patch for a build before touching the phone (ipsw --remote)')
    s.add_argument('--build'); s.add_argument('--board'); s.add_argument('--ipsw')
    s = sub.add_parser('profile', help='generate a version profile from an IPSW (every patch re-resolved)')
    s.add_argument('--ipsw', required=True); s.add_argument('--board', help=BOARD_HELP)
    s.add_argument('--rootfs'); s.add_argument('--force', action='store_true')
    s = sub.add_parser('parts', help="fetch one build's boot components into ipsw-parts (same-build chain arm)")
    s.add_argument('--build'); s.add_argument('--board', help=BOARD_HELP)
    s.add_argument('--ipsw', help='IPSW URL when the build is not on ipsw.me/AppleDB')
    s = sub.add_parser('audit', help='check the chain on disk against the ticket (no phone, no upload)')
    s.add_argument('--chain', action='append', help='chain directory name under build/ (repeatable; default: the active one)')
    s.add_argument('--all', action='store_true', help='audit chain and chain-stock, skipping the ones not built')
    s.add_argument('--strict-nonce', action='store_true', dest='strict_nonce',
                   help='treat a foreign boot nonce as fatal, the way a stock iBoot would')
    s.add_argument('--ecid')
    s = sub.add_parser('os2', help='2nd iOS on its own volumes (DEVELOPING FEATURE, not device-tested)')
    o = s.add_subparsers(dest='os2cmd')
    i = o.add_parser('install', help='stage another iOS 27.x (2nd Data must be running)')
    i.add_argument('--build'); i.add_argument('--ipsw'); i.add_argument('--ecid')
    i.add_argument('--skip-precheck', action='store_true')
    o.add_parser('boot', help='boot the 2nd iOS (pwned DFU)').add_argument(
        '--no-wait', action='store_true', default=argparse.SUPPRESS)
    i = o.add_parser('provision', help='(re)apply userland fixes while the 2nd iOS runs'); i.add_argument('--ecid')
    i.add_argument('--apply', action='store_true')
    o.add_parser('remove', help='delete OS2System/OS2Data (2nd Data must be running)').add_argument('--ecid')
    o.add_parser('status', help='show 2nd iOS workspaces')
    a = ap.parse_args()
    if getattr(a, 'ipsw', None):
        a.ipsw = clean_path(a.ipsw)
    {'boot': cmd_boot, 'install': cmd_install, 'remove': cmd_remove, 'provision': cmd_provision,
     'status': cmd_status, 'doctor': cmd_doctor, 'ssh': cmd_ssh, 'rebuild': cmd_rebuild,
     'versions': cmd_versions, 'select': cmd_select, 'profile': cmd_profile, 'precheck': cmd_precheck,
     'parts': cmd_parts, 'audit': cmd_audit,
     'retry': cmd_retry, 'again': cmd_retry,
     'os2': cmd_os2,
     None: cmd_auto}[a.cmd](a)

if __name__ == '__main__':
    main()
