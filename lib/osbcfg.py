"""Central configuration for the dual-boot build scripts.

Every path and firmware file name the build scripts use comes from here. dualboot.py (lib/common.py) sets the
variables below to a per-device work directory and a version profile; the defaults only apply when a script is
run by hand.

  OSB_WORK     build root            (default: lib/build)
  OSB_OUT      tickets, iBoot raws, ssh key, rsep (default: out/)
  OSB_IPSW     extracted IPSW dir     (default: $OSB_WORK/ipsw)
  OSB_SYSTEM_IPSW  the phone's own build (default: $OSB_WORK/ipsw); its kernel, DeviceTree, static trust cache
               and cryptex caches are used even when OSB_IPSW is a different (still-signed) build the boot
               chain is borrowed from
  OSB_PROFILE  version profile dir    (default: resolver records in lib/osb, our own patches in patches/)
  OSB_BOARD    device class           (default: d421ap)
  OSB_TICKET   installed APTicket     (default: $OSB_OUT/apticket.installed.der)
  OSB_ROOTFS   stock binaries/launchd.plist source for mkdaemon (default: <workspace>/rootfs)
"""
import os, plistlib

HERE = os.path.dirname(os.path.abspath(__file__))
JB = os.path.dirname(HERE)

WORK = os.environ.get('OSB_WORK') or os.path.join(HERE, 'build')
OUT = os.environ.get('OSB_OUT') or os.path.join(JB, 'out')
IPSW = os.environ.get('OSB_IPSW') or os.path.join(WORK, 'ipsw')
# The build the phone runs, i.e. the stock System volume OS B boots. When that build is no longer signed, OSB_IPSW
# points at the signed build the boot chain is borrowed from; its kernel/iBoot/DT/firmware are used, but OS B still
# runs the phone's own System (same static trust cache, same cryptexes), so those caches must come from here.
SYSTEM_IPSW = os.environ.get('OSB_SYSTEM_IPSW') or os.path.join(WORK, 'ipsw')
PROFILE = os.environ.get('OSB_PROFILE') or ''
BOARD = os.environ.get('OSB_BOARD') or 'd421ap'
TICKET = os.environ.get('OSB_TICKET') or os.path.join(OUT, 'apticket.installed.der')
ROOTFS = os.environ.get('OSB_ROOTFS') or os.path.join(os.path.dirname(WORK), 'rootfs')
# 2nd iOS (developing feature): build the OS B artifacts for its own System volume (OS2System) and Data volume
# (OS2Data) instead of the stock System + DataB. OS2_SYSDEV is OS2System's BSD name as os2vol reported it.
OS2 = os.environ.get('OSB_OS2') == '1'
OS2_SYSDEV = os.environ.get('OSB_OS2_SYSDEV', '')

def arm64e_arch(path):
    """['--arch', 'arm64e'] for a fat binary with an arm64e slice (what the phone's arm64e processes load), else [].
    Plain `codesign -d` reports the slice of the Mac's own CPU: arm64e on Apple Silicon, but the first slice (arm64)
    on an Intel Mac - a trust cache built there would carry the wrong CDHash (payload/boot/obhook.dylib is fat)."""
    import struct
    h = open(path, 'rb').read(8 + 20 * 16)
    if len(h) < 8 or struct.unpack_from('>I', h)[0] != 0xcafebabe:
        return []
    n = min(struct.unpack_from('>I', h, 4)[0], 16)
    slices = [struct.unpack_from('>II', h, 8 + 20 * i) for i in range(n)]
    return ['--arch', 'arm64e'] if any(ct == 0x0100000c and st & 0xffffff == 2 for ct, st in slices) else []

# record files: a profile keeps everything in one directory; without one, resolver plans are read from lib/osb and
# our own patches from patches/
REC = PROFILE or os.path.join(HERE, 'osb')
PATCHES = PROFILE or os.path.join(JB, 'patches')
rec = lambda n: os.path.join(REC, n)
patch = lambda n: os.path.join(PATCHES, n)
work = lambda *p: os.path.join(WORK, *p)
out = lambda *p: os.path.join(OUT, *p)

_LEGACY = {  # 24B119 / d421ap names, used when the IPSW dir has no BuildManifest.plist (hand-extracted tree)
    'ANE': 'Firmware/ane/h12_ane_fw_metis.im4p',
    'AOP': 'Firmware/AOP/aopfw-iphone12aop.RELEASE.im4p',
    'AVE': 'Firmware/ave/AppleAVE2FW_H12.im4p',
    'Ap,SecurePageTableMonitor': 'Firmware/sptm.t8030.release.im4p',
    'Ap,TrustedExecutionMonitor': 'Firmware/txm.iphoneos.release.im4p',
    'GFX': 'Firmware/agx/armfw_g12p.im4p',
    'ISP': 'Firmware/isp_bni/adc-zelus-d4x.im4p',
    'PMP': 'Firmware/pmp/t8030pmp.im4p',
    'StaticTrustCache': 'Firmware/141-09290-215.dmg.aea.trustcache',
    'SIO': 'Firmware/SmartIOFirmware_ASCv2.im4p',
    'WCHFirmwareUpdater': 'Firmware/WirelessPower/WirelessPower.iphone12.im4p',
    'KernelCache': 'kernelcache.release.iphone12',
    'DeviceTree': 'Firmware/all_flash/DeviceTree.d421ap.im4p',
    'iBEC': 'Firmware/dfu/iBEC.d421.RELEASE.im4p',
    'iBSS': 'Firmware/dfu/iBSS.d421.RELEASE.im4p',
    'RestoreRamDisk': '141-10399-240.dmg',
    'RestoreTrustCache': 'Firmware/141-10399-240.dmg.trustcache',
    'RestoreSEP': 'Firmware/all_flash/sep-firmware.d421.RELEASE.im4p',
}

_LEGACY_BOARD = 'd421ap'   # the board those hand-extracted names belong to

def _identity(root):
    bm = os.path.join(root, 'BuildManifest.plist')
    if not os.path.exists(bm):
        return None
    m = plistlib.load(open(bm, 'rb'))
    ids = [b for b in m['BuildIdentities'] if b['Info'].get('DeviceClass', '').lower() == BOARD.lower()]
    erase = [b for b in ids if b['Info'].get('RestoreBehavior') == 'Erase']
    if not (erase or ids):
        raise SystemExit(f"!! BuildManifest has no identity for {BOARD}")
    return (erase or ids)[0]

_ID = _identity(IPSW)
_SYSTEM_ID = _ID if SYSTEM_IPSW == IPSW else _identity(SYSTEM_IPSW)

def _comp(ident, key):
    if ident is None:
        # the fallback names are one board's files; handing them to another board would read the wrong
        # component (or nothing) and fail much later, inside a patch or a signature check
        if BOARD.lower() != _LEGACY_BOARD:
            raise SystemExit(f"!! {BOARD}: this build tree has no BuildManifest.plist and lib/osbcfg.py's "
                             f"hand-extracted file names are for {_LEGACY_BOARD} only - point OSB_IPSW at a "
                             "complete IPSW directory")
        return _LEGACY[key]
    p = ident['Manifest'].get(key, {}).get('Info', {}).get('Path')
    if not p:
        raise SystemExit(f"!! BuildManifest identity for {BOARD} has no {key}")
    return p

def comp(key):
    """IPSW-relative path of a BuildManifest component for this board."""
    return _comp(_ID, key)

def _has(ident, key):
    if ident is None:
        return key in _LEGACY
    return bool(ident['Manifest'].get(key, {}).get('Info', {}).get('Path'))

def has_comp(key):
    """Whether this build's manifest carries `key` at all - e.g. some T8030/A13 builds ship no
    'Ap,TrustedExecutionMonitor', unlike the 27.x builds this tool was first written against. Legacy
    (hand-extracted, no BuildManifest.plist) trees are assumed to have every _LEGACY key."""
    return _has(_ID, key)

def ipsw(key):
    return os.path.join(IPSW, comp(key))

def system_has(key):
    """Like has(), for the phone's own build (SYSTEM_IPSW) instead of the boot chain's."""
    return _has(_SYSTEM_ID, key)

def system_comp(key):
    """IPSW-relative path of a component of the phone's own build (the System OS B boots). Kernel and
    DeviceTree patches are resolved against this build, even when the boot chain is borrowed from another
    still-signed build."""
    return _comp(_SYSTEM_ID, key)

def system(key):
    """Absolute path of a component of the phone's own build: its kernel/DeviceTree and System trust cache
    are what OS B runs and validates, even when the boot chain itself comes from a different, still-signed
    build."""
    return os.path.join(SYSTEM_IPSW, system_comp(key))

# firmware the bootx chains pass through (restore order; RestoreLogo skipped): (manifest key, img4 name, fourcc)
FIRMWARE_KEYS = [
    ('ANE', 'ANE.img4', 'anef'),
    ('AOP', 'AOP.img4', 'aopf'),
    ('AVE', 'AVE.img4', 'avef'),
    ('Ap,SecurePageTableMonitor', 'SPTM.img4', 'sptm'),
    ('Ap,TrustedExecutionMonitor', 'TXM.img4', None),
    ('GFX', 'GFX.img4', 'gfxf'),
    ('ISP', 'ISP.img4', 'ispf'),
    ('PMP', 'PMP.img4', 'pmpf'),
    ('StaticTrustCache', 'StaticTrustCache.img4', 'trst'),
    ('SIO', 'SIO.img4', 'siof'),
    ('WCHFirmwareUpdater', 'WCH.img4', 'wchf'),
    ('KernelCache', 'Kernelcache.img4', 'rkrn'),
]

def has(key):
    """The board's BuildManifest identity lists this component (iPads have no WCHFirmwareUpdater; some
    T8030/A13 builds have no Trusted Execution / Secure Page Table Monitor either)."""
    return has_comp(key)

def firmware():
    """[(ipsw-relative path, img4 name, fourcc)], the layout mk_chain.FIRMWARE uses (components the board lacks are
    left out)."""
    return [(comp(k), o, f) for k, o, f in FIRMWARE_KEYS if has(k)]
