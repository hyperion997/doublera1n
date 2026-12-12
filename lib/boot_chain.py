#!/usr/bin/env python3
"""Boot chain for the dual-boot setup ramdisk and OS B, sent to a device in pwned DFU.
usbliter8ctl boot iBSS.raw -> iBEC.img4 + go -> firmware... -> ramdisk -> devicetree -> rsepfirmware
-> kernel -> bootx.  Unlike `irecovery -c`, every command is sent with a control transfer whose STALL
(= iBoot rejected the command) is detected; the chain stops before bootx on any failure."""
import os, re, subprocess, sys, time
import usb.core

HERE = os.path.dirname(os.path.abspath(__file__))
JB = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import common, osbcfg
OSBJB = '--osbjb' in sys.argv   # OS B + jailbreak ramdisk (jbinit as PID 1, jb=md0)
OSB = '--osb' in sys.argv or OSBJB
RESUME = '--resume' in sys.argv   # OS B normal boot instead of the setup ramdisk
C = osbcfg.work('osbjb' if OSBJB else 'osb' if OSB else 'chain')
CTL = os.environ.get('USBLITER8CTL') or os.path.join(JB, 'tools/usbliter8ctl')
FIRMWARE = [('ANE.img4', 0), ('WCH.img4', 0), ('PMP.img4', 0), ('AOP.img4', 0), ('AVE.img4', 1),
            ('GFX.img4', 0), ('ISP.img4', 1), ('SIO.img4', 0),
            ('RestoreTrustCache.img4', 0), ('TXM.img4', 0), ('SPTM.img4', 3)]
OPTIONAL = {'WCH.img4',              # wireless-charging firmware: iPads have none
            'TXM.img4', 'SPTM.img4'} # Trusted Execution / Secure Page Table Monitor: some T8030/A13 builds
                                     # ship neither (mk_kernel.py / mk_osb.py then never create the file)
if OSB: FIRMWARE = [f for f in FIRMWARE if f[0] != 'StaticTrustCache.img4']   # System TC sent as rtsc (mk_osb.py)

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

def send(name, c, pause=0):
    print(f" - {name}", flush=True)
    upload(name); cmd(c)
    if pause: time.sleep(pause)

def main():
    global TARGET_ECID
    q = common.irec_query() or {}
    try:
        ecid = str(q.get('ECID', '')).strip().lower().replace('0x', '')
        TARGET_ECID = int(ecid, 16) if ecid else None
    except ValueError:
        TARGET_ECID = None
    if RESUME:                           # iBEC already up (an earlier run died after [2]): continue from firmware
        if 'NONC' not in q or 'PWND' in q: sys.exit("--resume needs the device sitting in iBEC")
        print("[resume] iBEC already up - skipping [1]/[2]", flush=True)
        return stages_from_firmware()
    if q.get('MODE') != 'DFU' or 'usbliter8' not in q.get('PWND', ''): sys.exit("device not in pwned DFU")
    print("[1] iBSS (raw)", flush=True)
    # this interpreter (.venv), not `python3` from PATH: setup.sh installs pyusb only into .venv, and a PATH
    # python3 without it dies on `import usb` before sending anything
    r = subprocess.run([sys.executable, CTL, 'boot', os.path.join(C, 'iBSS.raw')], capture_output=True, text=True)
    # its last request may fail while iBSS takes USB over: shown only if no Recovery device follows
    recovery(hint=f"usbliter8ctl exit {r.returncode}: {(r.stderr or r.stdout).strip()[-400:]}" if r.returncode else '')
    time.sleep(3)
    print("[2] iBEC + go", flush=True)
    upload('iBEC.img4')

    ok, err = common.irec_command('go', may_disconnect=True)
    if not ok:
        print(f"   go: {err}", flush=True)
    time.sleep(2)
    print(f"   iBSS left USB: {gone()}", flush=True)
    recovery(60); time.sleep(2)
    print("   iBEC is up", flush=True)
    # bring the display up in iBEC so the kernel gets a framebuffer and -v is visible
    d = recovery()
    try:
        d.ctrl_transfer(0x40, 0, 0, 0, b'bgcolor 0 0 0\0', 30000); print("   bgcolor 0 0 0      ok", flush=True)
    except usb.core.USBError as e:
        print(f"   bgcolor rejected ({e}) - continuing", flush=True)
    finally:
        usb.util.dispose_resources(d)
    stages_from_firmware()

def stages_from_firmware():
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
    print("[6] bootx", flush=True)
    usb.util.dispose_resources(recovery(10))
    ok, err = common.irec_command('bootx', may_disconnect=True)
    if not ok:
        print(f"   bootx: {err}", flush=True)
    time.sleep(10)
    d = usb.core.find(idVendor=0x05ac, idProduct=0x1281)
    if d:
        try:
            back = 'CPID:8030' in (d.serial_number or '')
        except (ValueError, usb.core.USBError):
            back = False
        usb.util.dispose_resources(d)
        if back: sys.exit("!! bootx returned to the Recovery prompt - iBoot rejected the boot (see UART hash lines)")
    print("[+] chain sent - " + ("2nd Data booting, watch UART" if OSB else "watch [rdsetup] lines on screen / UART"), flush=True)

if __name__ == '__main__':
    main()
