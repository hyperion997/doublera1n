#!/usr/bin/env python3
"""Boot chain for the dual-boot setup ramdisk and OS B, sent to a device in pwned DFU.
usbliter8ctl boot iBSS.raw -> iBEC.img4 + go -> firmware... -> ramdisk -> devicetree -> rsepfirmware
-> kernel -> bootx.  Unlike `irecovery -c`, every command is sent with a control transfer whose STALL
(= iBoot rejected the command) is detected; the chain stops before bootx on any failure."""
import os, re, subprocess, sys, time
import hashlib
import usb.core

HERE = os.path.dirname(os.path.abspath(__file__))
JB = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import common, osbcfg
OSBJB = '--osbjb' in sys.argv   # OS B + jailbreak ramdisk (jbinit as PID 1, jb=md0)
OSB = '--osb' in sys.argv or OSBJB
RESUME = '--resume' in sys.argv   # OS B normal boot instead of the setup ramdisk
C = osbcfg.work(os.environ.get('OSB_CHAIN_DIR') or ('osbjb' if OSBJB else 'osb' if OSB else 'chain'))
CTL = os.environ.get('USBLITER8CTL') or os.path.join(JB, 'tools/usbliter8ctl')
# Once firmware has been sent, the iBEC holds state a second run must not reuse: a resume there re-uploads
# firmware over a device that already loaded it (the USB stack drops) and bootx cannot start the kernel.
# The marker is written before the first firmware upload and cleared only when bootx takes.
NEEDS_PWN = os.path.join(C, '.needs-pwn')
# Manifest order of the components flagged IsLoadedByiBoot (what the restore flow sends, in that order).
# SPTM before TXM matters: the secure page table monitor comes up first.
FIRMWARE = [('ANE.img4', 0), ('AOP.img4', 0), ('AVE.img4', 1), ('SPTM.img4', 3), ('TXM.img4', 0),
            ('GFX.img4', 0), ('ISP.img4', 1), ('PMP.img4', 0), ('RestoreTrustCache.img4', 0),
            ('SIO.img4', 0), ('WCH.img4', 0)]
OPTIONAL = {'WCH.img4',              # wireless-charging firmware: iPads have none
            'TXM.img4', 'SPTM.img4'} # Trusted Execution / Secure Page Table Monitor: some T8030/A13 builds
                                     # ship neither (mk_kernel.py / mk_osb.py then never create the file)
# OS B's System trust cache is built as RestoreTrustCache.img4 (fourcc rtsc) by mk_osb.py, so FIRMWARE above
# already has the right trusted-cache image in both modes.
# What MobileDevice/pymobiledevice3 set before bootx for a restore ramdisk. rd=md0 is the ramdisk root
# device; without it the kernel panics for lack of a root device, and -restore is needed by seputil.
# -v puts a kernel panic on the framebuffer: with no UART it is the only way to read one.
RESTORE_BOOT_ARGS = 'rd=md0 nand-enable-reformat=1 -progress -restore -v debug=0x2014e'

TARGET_ECID = None                  # set from the pwned-DFU identity in main(); guards the iBSS->iBEC handoff

def recovery(timeout=40, hint=''):
    """a Recovery device whose string descriptors answer (a half-torn-down one after `go` does not)"""
    end = time.time() + timeout
    while time.time() < end:
        d = usb.core.find(idVendor=0x05ac, idProduct=0x1281)
        if d:
            try:
                serial = d.serial_number or ''
                if 'CPID:8030' in serial:
                    m = re.search(r'\bECID:([0-9a-f]+)\b', serial, re.I)
                    if m and TARGET_ECID is not None and int(m.group(1), 16) != TARGET_ECID:
                        sys.exit(f"!! a different iPhone appeared in Recovery (ECID {m.group(1)}) - "
                                 "connect only the target device and retry")
                    return d
            except (ValueError, usb.core.USBError):
                pass
            usb.util.dispose_resources(d)
        time.sleep(0.5)
    sys.exit("!! no (healthy) Recovery device" + (f"\n   {hint}" if hint else ""))

def gone(timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if not usb.core.find(idVendor=0x05ac, idProduct=0x1281): return True
        time.sleep(0.3)
    return False

def getenv(name, timeout=5000):
    """An iBoot environment variable, or None when the command is rejected (iBSS knows fewer variables)."""
    d = recovery()
    try:
        d.ctrl_transfer(0x40, 0, 0, 0, f'getenv {name}'.encode() + b'\0', timeout)
        reply = d.ctrl_transfer(0xC0, 0, 0, 0, 4096, timeout)   # boot-breadcrumbs alone is >1 KB
        return bytes(reply).split(b'\0')[0]
    except usb.core.USBError:
        return None
    finally:
        usb.util.dispose_resources(d)

def ibec_up():
    """iBEC sets ramdisk-size; iBSS rejects the same getenv. Tells the two recovery stages apart."""
    return bool(getenv('ramdisk-size'))

def fingerprint(path):
    """sha256 prefix of the code inside an artifact. iBEC.img4 is re-signed with a fresh ticket each run, so
    hashing the container would change while the payload stayed the same; hash the IM4P payload instead."""
    data = open(path, 'rb').read()
    if path.endswith('.img4'):
        try:
            import img4compat  # noqa: F401  (pins pyimg4's decoder before it is imported)
            from pyimg4 import IMG4
            p = IMG4(data).im4p.payload
            try:
                p.decompress()
            except Exception:
                pass
            data = p.output().data
        except Exception:
            pass
    return hashlib.sha256(data).hexdigest()[:16]

CRUMB_MARK = b'osb-mark'

def report_ibec_state():
    """Prove which payload answers and whether a crumb predates this run's firmware upload."""
    ver = getenv('build-version')
    print(f"   iBEC build-version: {ver.decode('latin1') if ver is not None else '<rejected>'}", flush=True)
    crumbs = getenv('boot-breadcrumbs') or b''
    print(f"   breadcrumbs before firmware: {len(crumbs)} bytes"
          f"{' - 40040006 ALREADY PRESENT' if b'40040006' in crumbs else ''}", flush=True)

def mark_crumbs():
    """Overwrite boot-breadcrumbs with a marker so any crumb after bootx is provably from this run.
    iBoot may protect the name and stall the write; that is not fatal — the pre-bootx snapshot
    still dates the tail."""
    if not try_cmd('setenv boot-breadcrumbs osb-mark'):
        print("   breadcrumbs marked: REJECTED - the pre-bootx snapshot dates the tail instead", flush=True)
        return
    got = getenv('boot-breadcrumbs') or b''
    if CRUMB_MARK in got:
        print(f"   breadcrumbs marked: {len(got)} bytes (post-bootx crumbs are this run's)", flush=True)
    else:
        print("   breadcrumbs marked: setenv took but the value did not stick", flush=True)

def show_env(names):
    """print iBoot's own view of a failed bootx"""
    for name in names:
        v = getenv(name)
        if v is None:
            print(f"   {name} = <rejected>", flush=True)
            continue
        text = ''.join(chr(c) if 32 <= c < 127 else f'\\x{c:02x}' for c in v)
        print(f"   {name} = {text[:160]}", flush=True)

def show_prev_panic():
    """A panic survives in NVRAM (`panic` env) across a power cycle; iBoot is the only reader while
    the framebuffer console shows nothing but a cursor. Print it before this run overwrites it."""
    raw = getenv('panic')
    if raw is None:
        return
    text = bytes(raw).strip(b'\0').decode('ascii', 'replace').strip()
    if text:
        print(f"   NVRAM panic from the last run: {text[:600]}", flush=True)

def crumb_probe(label):
    """Length and marker state of the breadcrumb buffer, so a replayed tail cannot masquerade as fresh."""
    raw = getenv('boot-breadcrumbs') or b''
    print(f"   breadcrumbs {label}: {len(raw)} bytes, marker "
          f"{'present' if CRUMB_MARK in raw else 'gone'}", flush=True)
    return raw

def crumb_diff(raw, pre):
    """Token-level difference between the pre-bootx snapshot and the buffer read after bootx.
    Bytes move when iBoot trims or re-encodes the same trace, so the token stream decides replay.
    Returns (state, detail): state is 'same', 'appended', 'changed' or 'unknown'."""
    if pre is None:
        return 'unknown', 'no pre-bootx snapshot'
    if CRUMB_MARK in raw:
        return 'appended', 'tail is this run (marker present)'
    if raw == pre:
        return 'same', f'byte-identical, {len(pre)} bytes'
    a = common.decode_breadcrumbs(pre)
    b = common.decode_breadcrumbs(raw)
    if a == b:
        return 'same', (f'{len(a)} tokens identical, buffer {len(pre)} -> {len(raw)} bytes '
                        f'(re-encode only)')
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    if b[:n] == a:
        new = ' '.join(b[n:]) or '<nothing>'
        return 'appended', (f'{n}/{len(a)} tokens unchanged, {len(b) - n} appended: {new}')
    return 'changed', (f'diverges at token {n + 1}/{len(a)}: {a[n] if n < len(a) else "<end>"}'
                       f' -> {b[n] if n < len(b) else "<end>"}')

def crumb_verdict(raw, pre):
    """Date the post-bootx trace without trusting setenv: an iBoot that rejects the marker still
    either returns the pre-bootx buffer untouched (replay) or changes it during bootx (this run)."""
    state, detail = crumb_diff(raw, pre)
    if state == 'same':
        return f'REPLAY - tail predates this run ({detail})'
    if state == 'appended':
        return f'this run - tail extended during bootx ({detail})'
    if state == 'changed':
        return f'this run - trace rewritten during bootx ({detail})'
    return 'undated - tail may be replayed from NVRAM'

def show_crumbs(pre=None):
    """print boot-breadcrumbs decoded: after a refused bootx it is the only trace iBoot leaves over USB"""
    raw = getenv('boot-breadcrumbs')
    if raw is None:
        print("   boot-breadcrumbs = <rejected>", flush=True)
        return
    print("   breadcrumb marker survived: " + crumb_verdict(raw, pre), flush=True)
    for line in common.breadcrumbs_report(raw):
        print("   " + line, flush=True)

def present():
    """the target device in Recovery/Restore mode (serial answers), not a half-torn-down re-enumeration"""
    d = usb.core.find(idVendor=0x05ac, idProduct=0x1281)
    if d is None:
        return False
    try:
        serial = d.serial_number or ''
        m = re.search(r'\bECID:([0-9a-f]+)\b', serial, re.I)
        return ('CPID:8030' in serial and
                (TARGET_ECID is None or (m and int(m.group(1), 16) == TARGET_ECID)))
    except (ValueError, usb.core.USBError):
        return False
    finally:
        usb.util.dispose_resources(d)

def watch_usb(timeout=30.0, step=0.05, settle=1.0):
    """After bootx the device either stays (iBoot refused and never jumped) or leaves USB for a while
    (iBoot jumped). Returns (left, back) in seconds after bootx; left=None means it never left.
    Polling at 50 ms matters: a refused bootx and a panic-and-return both end at the Recovery prompt,
    but only the second one drops USB first. A return counts only after the device has been enumerated
    continuously for `settle`: iBoot re-enumerates for ~100-200 ms while it tears its USB stack down,
    and that blip must not be reported as "still at the prompt" (it turned the 14:03 jump into a false
    refusal and cost a full DFU cycle)."""
    t0 = time.time()
    left = back = None
    seen = 0
    need = max(1, int(round(settle / step)))
    while time.time() - t0 < timeout:
        try:
            here = present()
        except usb.core.USBError:
            here = False                   # mid-reset the device reads as absent, which is the answer
        if not here:
            seen = 0                       # only a run of hits counts: a gap restarts the count
            if left is None:
                left = time.time() - t0
                print(f"   +{left:5.2f}s  USB dropped - iBoot is jumping", flush=True)
        elif left is not None:
            seen += 1
            if seen >= need:               # sustained presence: a real arrival, not a blip
                back = time.time() - t0
                print(f"   +{back:5.2f}s  USB back and holding", flush=True)
                break
        time.sleep(step)
    return left, back

def wait_ibec(timeout=20):
    """iBEC answers getenv ramdisk-size; wait for it instead of trusting a fixed sleep after `go`."""
    end = time.time() + timeout
    while time.time() < end:
        if ibec_up():
            return True
        time.sleep(2)
    return False

def upload(name):
    path = os.path.join(C, name)
    for attempt in range(4):
        ok, err = common.irec_upload(path, desc=name)
        if ok: return
        print(f"   upload {name} attempt {attempt + 1} failed: {err.strip()[-120:]} - retrying", flush=True)
        time.sleep(2); usb.util.dispose_resources(recovery(30))
    sys.exit(f"!! upload {name} failed: {err.strip()[-200:]}")

def cmd(c, may_disconnect=False):
    dev = recovery()
    try:
        dev.ctrl_transfer(0x40, 0, 0, 0, c.encode() + b'\0', 30000)
        print(f"   {c:20s} ok", flush=True)
    except usb.core.USBError as e:
        if may_disconnect:
            print(f"   {c:20s} (USB gone: {e}) - expected", flush=True); return
        sys.exit(f"!! '{c}' rejected by iBoot ({e}) - stopping before bootx")
    finally:
        usb.util.dispose_resources(dev)

def try_cmd(c, timeout=30000):
    """A command whose refusal is information, not a failure. iBoot stalls protected/unknown
    setenv names; the control endpoint recovers, so the caller keeps going and reports it."""
    dev = recovery()
    try:
        dev.ctrl_transfer(0x40, 0, 0, 0, c.encode() + b'\0', timeout)
        return True
    except usb.core.USBError as e:
        print(f"   {c:20s} rejected ({e})", flush=True)
        time.sleep(1)                      # a stalled EP0 needs a beat before the next request
        return False
    finally:
        usb.util.dispose_resources(dev)

def send(name, c, pause=0):
    print(f" - {name}", flush=True)
    upload(name); cmd(c)
    if pause: time.sleep(pause)

def send_ibec():
    print("[2] iBEC + go", flush=True)
    upload('iBEC.img4')
    ok, err = common.irec_command('go', may_disconnect=True)
    if not ok:
        print(f"   go: {err}", flush=True)
    time.sleep(2)
    print(f"   iBSS left USB: {gone()}", flush=True)
    recovery(60)
    if not wait_ibec():
        sys.exit("!! iBEC did not answer getenv ramdisk-size - the go/firmware handoff failed\n"
                 "   put the phone back into pwned DFU and retry")
    print("   iBEC is up", flush=True)
    report_ibec_state()
    mark_crumbs()
    crumb_probe('after iBEC')
    # bring the display up in iBEC so the kernel gets a framebuffer and -v is visible
    d = recovery()
    try:
        d.ctrl_transfer(0x40, 0, 0, 0, b'bgcolor 0 0 0\0', 30000); print("   bgcolor 0 0 0      ok", flush=True)
    except usb.core.USBError as e:
        print(f"   bgcolor rejected ({e}) - continuing", flush=True)
    finally:
        usb.util.dispose_resources(d)

def main():
    global TARGET_ECID
    if '--probe' in sys.argv:
        return probe()
    if '--jump' in sys.argv:
        return jump_only()
    q = common.irec_query() or {}
    try:
        ecid = str(q.get('ECID', '')).strip().lower().replace('0x', '')
        TARGET_ECID = int(ecid, 16) if ecid else None
    except ValueError:
        TARGET_ECID = None
    if RESUME:                           # an earlier run died before bootx: continue from the recovery stage
        if 'NONC' not in q or 'PWND' in q: sys.exit("--resume needs the device sitting in iBSS/iBEC recovery")
        if os.path.exists(NEEDS_PWN):
            sys.exit("!! the previous chain already sent firmware - this iBEC is not reusable.\n"
                     "   Put the phone back into pwned DFU and run again.")
        if ibec_up():
            print("[resume] iBEC already up - skipping [1]/[2]", flush=True)
            report_ibec_state()
            mark_crumbs()
            crumb_probe('after iBEC')
        else:
            print("[resume] only iBSS is up - sending iBEC again", flush=True)
            send_ibec()
        return stages_from_firmware()
    if q.get('MODE') != 'DFU' or 'usbliter8' not in q.get('PWND', ''): sys.exit("device not in pwned DFU")
    print(f"   chain dir {C}", flush=True)
    for f in ('iBSS.raw', 'iBEC.img4'):
        p = os.path.join(C, f)
        try:
            print(f"   {f:10s} {fingerprint(p)}", flush=True)
        except FileNotFoundError:
            print(f"   {f:10s} missing", flush=True)
    try:
        os.remove(NEEDS_PWN)             # a fresh pwned-DFU boot starts a clean iBSS/iBEC
    except FileNotFoundError:
        pass
    print("[1] iBSS (raw)", flush=True)
    # this interpreter (.venv), not `python3` from PATH: setup.sh installs pyusb only into .venv, and a PATH
    # python3 without it dies on `import usb` before sending anything
    r = subprocess.run([sys.executable, CTL, 'boot', os.path.join(C, 'iBSS.raw')], capture_output=True, text=True)
    # its last request may fail while iBSS takes USB over: shown only if no Recovery device follows
    recovery(hint=f"usbliter8ctl exit {r.returncode}: {(r.stderr or r.stdout).strip()[-400:]}" if r.returncode else '')
    time.sleep(3)
    send_ibec()
    stages_from_firmware()

def bootx_and_watch(boot_args, tries=1):
    """Send bootx, then classify what USB did. A refused bootx leaves iBEC running, so it costs nothing to
    send it again with different args - that is the retry that never needs a pwn."""
    left = back = None
    for attempt in range(1, tries + 1):
        usb.util.dispose_resources(recovery(10))
        ok, err = common.irec_command('bootx', may_disconnect=True, boot_args=boot_args)
        if not ok:
            print(f"   bootx: {err}", flush=True)
            if err.startswith('boot-args'):
                sys.exit("!! not jumping - iBoot would boot the kernel without rd=md0/-v "
                         "(fix the setenv, then retry from the iBEC that is still up)")
            if err.startswith('zero-length DNLOAD'):
                # bootx itself was never sent, so there is no jump for watch_usb to see: watching
                # would only misreport this as an iBoot refusal after a full timeout
                sys.exit("!! not jumping - the empty DNLOAD that finalises the kernel upload failed, "
                         "so bootx was never sent (retry from the iBEC that is still up; "
                         "no re-pwn or re-upload needed)")
            # any other pre-send failure is the same shape: bootx never went out, so there is
            # no jump for watch_usb to observe. Watching would wait out the full window and
            # mislabel this as an iBoot refusal. Tries resend a bootx that was sent and refused;
            # a bootx that was not sent stops here with the reason.
            sys.exit(f"!! not jumping - bootx was not sent ({err}) - the iBEC that is still up "
                     "takes a retry --jump")
        left, back = watch_usb()
        if left is None:
            print("   verdict: USB never dropped - iBoot refused bootx before the jump", flush=True)
            if attempt < tries:
                print(f"   refused (attempt {attempt}/{tries}) - resending, no re-pwn needed", flush=True)
                time.sleep(2)
                continue
        elif back is None:
            print("   verdict: USB stayed down - iBoot jumped (read [rdsetup]/panic text on the screen)", flush=True)
        else:
            print(f"   verdict: jumped at +{left:.2f}s, USB back at +{back:.2f}s", flush=True)
        break
    return left, back

JUMP_WATCH = float(os.environ.get('DUALBOOT_JUMP_WATCH') or 20)

def jump_state(seconds=None):
    """What the device became after bootx, watched instead of sampled once.

    Restore   the kernel took over and its ramdisk brought USB up
    Recovery  iBoot refused bootx and never jumped (iBEC is still there)
    DFU       the kernel died before it took over and the SoC reset - an early panic, ~1 s in.
              DFU has no iBoot, so getenv cannot answer: the panic is readable only after a power
              cycle back to Recovery
    ''        came back once and left again: the SoC reset without re-enumerating (same meaning as DFU)
    """
    t0 = time.time()
    end = t0 + (JUMP_WATCH if seconds is None else seconds)
    seen, last = [], ''
    while time.time() < end:
        q = common.irec_query() or {}
        mode = (q.get('MODE') or '').upper()
        if mode and mode != last:
            seen.append((time.time() - t0, mode))
            last = mode
        if mode == 'RESTORE' or (mode == 'RECOVERY' and 'usbliter8' not in (q.get('PWND') or '')):
            break                       # settled: the ramdisk is up, or iBoot is at its prompt
        time.sleep(1)
    return last, seen

def _refused(pre_crumbs, q, why):
    print(f"   {why} - iBoot is at the Recovery prompt, environment after bootx:", flush=True)
    show_crumbs(pre_crumbs)
    show_env(('boot-args', 'tc-path', 'loadaddr', 'filesize', 'ramdisk-size',
              'build-version', 'panic'))
    sys.exit("!! bootx did not start the kernel "
             f"(NONC {str((q or {}).get('NONC', '?'))[:16]}...) - iBoot rejected the boot")

def _booted():
    try:
        os.remove(NEEDS_PWN)             # the kernel took over: the next chain starts from a fresh pwn
    except FileNotFoundError:
        pass
    print("[+] chain sent - " + ("2nd Data booting, watch UART" if OSB else
                                 "watch [rdsetup] lines on screen / UART"), flush=True)

def finish_bootx(left, back, pre_crumbs):
    """Shared tail: a refusal dumps iBoot's environment; a jump is named by what the device becomes
    afterwards, not by the instant USB returns. The 14:03 run died ~150 ms after the jump and reset
    into DFU, which the old one-shot query reported as a refusal and hid as 'nothing to see'."""
    if left is None:
        _refused(pre_crumbs, common.irec_query() or {}, 'USB never dropped')
    if back is None:
        print("   verdict: USB stayed down - iBoot jumped, the kernel has the CPU", flush=True)
        _booted()
        return
    mode, seen = jump_state()
    trail = ' -> '.join(f'+{t:.2f}s {m}' for t, m in seen) or 'nothing answered'
    print(f"   after bootx: {trail}", flush=True)
    if mode == 'RESTORE':
        print("   verdict: jumped - the kernel took over and its ramdisk is up (MODE Restore)", flush=True)
        _booted()
        return
    if mode == 'RECOVERY':
        _refused(pre_crumbs, common.irec_query() or {}, 'USB came back at the Recovery prompt')
    if mode == 'DFU':
        print("   verdict: the kernel died before it took over - the SoC reset into DFU\n"
              "            that is an early panic (~1 s in). DFU has no iBoot, so getenv cannot answer:\n"
              "            power-cycle to Recovery (not DFU) and run `dualboot.py retry` to read the\n"
              "            NVRAM panic it left behind", flush=True)
        sys.exit(1)
    print("   verdict: USB came back once and left again - the kernel reset the SoC (early panic)\n"
          "            power-cycle to Recovery and run `dualboot.py retry` to read the NVRAM panic", flush=True)
    sys.exit(1)

def probe():
    """Nothing is uploaded: read what the device will tell us, and audit the chain on disk.
    This is the loop that never touches the device - no pwn, no reboot, works in Recovery too."""
    q = common.irec_query() or {}
    if not q:
        sys.exit("probe: no device on USB (Recovery, Restore and pwned DFU all answer; DFU does not)")
    print(f"   MODE {q.get('MODE')}  ECID {q.get('ECID')}  PWND {q.get('PWND', '-')}  "
          f"NONC {str(q.get('NONC', '?'))[:16]}...", flush=True)
    show_env(('build-version', 'boot-args', 'ramdisk-size'))
    show_prev_panic()
    print(f"   chain {C}", flush=True)
    try:
        import chaincheck
        rows, problems = chaincheck.analyse(C)
    except Exception as e:
        print(f"   chain audit unavailable ({type(e).__name__}: {e})", flush=True)
        return
    for name, fourcc, state, detail in rows:
        print(f"     {state:8s} {name:22s} {fourcc or '-':5s} {detail}", flush=True)
    print(f"   {'chain is sendable' if not problems else 'CHAIN WOULD BE REJECTED'}: "
          f"{len(problems)} problem(s)", flush=True)

def jump_only():
    """bootx with the kernel/ramdisk this iBEC already holds. Payload changes still need [3]-[5]; this is
    for boot-args and verdict experiments, and it is the only retry that needs neither a pwn nor an upload."""
    q = common.irec_query() or {}
    if 'NONC' not in q or 'PWND' in q:
        sys.exit("--jump needs the device sitting in our iBEC (a previous attempt's [2]); otherwise run the "
                 "full chain, or `dualboot.py retry --wait` from a fresh pwned DFU")
    print(f"   chain dir {C}", flush=True)
    show_env(('build-version', 'ramdisk-size'))
    show_prev_panic()
    pre_crumbs = crumb_probe('before bootx')
    boot_args = None if OSB else RESTORE_BOOT_ARGS
    if boot_args:
        print(f"   boot-args {boot_args}", flush=True)
    tries = max(1, int(os.environ.get('DUALBOOT_RETRY_JUMPS') or 1))
    print(f"[6] bootx (jump only, {tries} attempt(s))", flush=True)
    left, back = bootx_and_watch(boot_args, tries)
    finish_bootx(left, back, pre_crumbs)

def stages_from_firmware():
    open(NEEDS_PWN, 'w').write('firmware sent\n')   # this iBEC is no longer reusable by --resume
    print("[3] firmware", flush=True)
    for name, pause in FIRMWARE:
        if name in OPTIONAL and not os.path.exists(os.path.join(C, name)):
            print(f" - {name} (not on this board)", flush=True); continue
        send(name, 'firmware', pause)
    if OSB and not OSBJB:
        time.sleep(2)
    else:
        print("[4] ramdisk", flush=True)
        time.sleep(2)
        send('RestoreRamdisk.img4', 'ramdisk', 2)
    print("[5] devicetree, SEP, kernel", flush=True)
    send('DeviceTree.img4', 'devicetree')
    send('SEP.img4', 'rsepfirmware')
    print(" - Kernelcache.img4", flush=True); upload('Kernelcache.img4')
    pre_crumbs = crumb_probe('before bootx')
    show_prev_panic()
    print("[6] bootx", flush=True)
    # Restore ramdisks need the same boot-args MobileDevice uses. The OS B chain bakes its args into
    # iBoot.osb.raw instead, so it must not have restore args forced on it here.
    boot_args = None if OSB else RESTORE_BOOT_ARGS
    if boot_args:
        print(f"   boot-args {boot_args}", flush=True)
    left, back = bootx_and_watch(boot_args, max(1, int(os.environ.get('DUALBOOT_RETRY_JUMPS') or 1)))
    finish_bootx(left, back, pre_crumbs)

if __name__ == '__main__':
    main()
