#!/usr/bin/env python3
"""Setup ramdisk for the dualboot tool: Apple's restore ramdisk (RestoreRamDisk of the IPSW, unmodified except for
the setup files) whose restored_external is rdsetup (or its USB relay), plus a trust cache with their cdhashes.

  mk_setuprd.py install|remove  ->  $OSB_WORK/setuprd-<mode>.img4 (rdsk), $OSB_WORK/setuptc-<mode>.img4 (rtsc)

  /usr/local/bin/restored_external    = rdsetup (payload/setup/rdsetup, built from src/rdsetup.c) or the USB relay
  /usr/local/bin/rdsetup              = rdsetup, when restored_external is the relay
  /usr/local/share/dualboot/mode      = "install" | "remove"
  /usr/local/share/dualboot/usb-serial = the relay's USB serial string (relay builds only)
Everything is signed with $OSB_OUT/apticket.im4m (our iBoot does not check AP image signatures anyway).
Nothing here touches the phone.

On macOS the image is edited by attaching it with hdiutil, exactly as before.  Elsewhere the APFS tree is read
directly and rebuilt with the pure-Python APFS writer; file contents are streamed from the source volume, not
extracted to a temporary directory.  OSB_NATIVE=1 forces the native path on macOS too (for testing)."""
import os, shutil, struct, subprocess, sys, tempfile, time
import img4compat  # noqa: F401  (pins pyimg4's decoder before it is imported)
from pyimg4 import IM4P, IM4M, IMG4

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import osbcfg
from apfs import reader, writer
import macho

ROOT = os.path.dirname(HERE)
RDSETUP = os.environ.get('OSB_RDSETUP') or os.path.join(ROOT, 'payload/setup/rdsetup')
USBRELAY = os.environ.get('OSB_USBRELAY') or os.path.join(ROOT, 'payload/setup/rdsetup_usbrelay')
RELAY = os.environ.get('OSB_NO_USB_RELAY') != '1' and os.path.isfile(USBRELAY)
NATIVE = os.environ.get('OSB_NATIVE') == '1'
USE_HDIUTIL = not NATIVE and sys.platform == 'darwin' and shutil.which('hdiutil') is not None


def relay_serial(ecid, mode):
    return f'doublera1n-{mode}-{int(str(ecid), 16):016x}'

def sh(*a):
    r = subprocess.run(a, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"!! {' '.join(a)}\n{r.stdout}{r.stderr}")
    return r.stdout + r.stderr

def cdhash(path):
    if not NATIVE and shutil.which('codesign'):
        for l in sh('codesign', '-dvvv', *osbcfg.arm64e_arch(path), path).splitlines():
            if l.startswith('CDHash='):
                return bytes.fromhex(l.split('=', 1)[1])
        sys.exit(f"no CDHash for {path}")
    try:
        return macho.cdhash(path)
    except (OSError, macho.MachOError) as e:
        sys.exit(f"no CDHash for {path}: {e}")

def _find(entry, name):
    for child in entry.children:
        if child.name == name:
            return child
    return None

def _walk(entry, path):
    for part in path.split('/'):
        entry = _find(entry, part)
        if entry is None:
            return None
    return entry

def _replace_file(entry, data, mode):
    """Swap a regular file's data, dropping any decmpfs metadata that no longer applies."""
    kind = entry.mode & 0o170000 or writer.S_IFREG
    entry.mode = kind | (mode & 0o7777)
    entry.data = data
    entry.has_stream = True          # plain bytes now need a real data fork
    for name in (writer.DECMPFS_XATTR, writer.RSRC_FORK_XATTR):
        entry.xattrs.pop(name, None)
    entry.bsd_flags &= ~writer.BSD_COMPRESSED
    entry.internal_flags &= writer.INODE_PRESERVED_FLAGS
    entry.uncompressed_size = None

def _put_file(directory, name, data, mode):
    now = time.time_ns()
    entry = _find(directory, name)
    if entry is None:
        entry = writer.Entry(name=name, mode=writer.S_IFREG | mode,
                             uid=directory.uid, gid=directory.gid,
                             times=(now,) * 4, data=data)
        directory.children.append(entry)
        directory.children.sort(key=lambda e: e.name)
    else:
        _replace_file(entry, data, mode)

def _stage_tree(root, mode, relay, ecid):
    """Replace restored_external and add rdsetup/the relay's config files to the APFS tree."""
    target = _walk(root, 'usr/local/bin/restored_external')
    if target is None:
        sys.exit("!! restore ramdisk has no usr/local/bin/restored_external")
    if target.is_dir or target.is_symlink:
        sys.exit("!! restore ramdisk's usr/local/bin/restored_external is not a regular file")
    with open(relay or RDSETUP, 'rb') as f:
        _replace_file(target, f.read(), 0o755)
    if relay:
        bindir = _walk(root, 'usr/local/bin')
        with open(RDSETUP, 'rb') as f:
            _put_file(bindir, 'rdsetup', f.read(), 0o755)
    share = _walk(root, 'usr/local/share')
    if share is None:
        sys.exit("!! restore ramdisk has no usr/local/share")
    now = time.time_ns()
    dualboot = _find(share, 'dualboot')
    if dualboot is None:
        dualboot = writer.Entry(name='dualboot', mode=writer.S_IFDIR | 0o755,
                                uid=share.uid, gid=share.gid,
                                times=share.times or (now,) * 4)
        share.children.append(dualboot)
        share.children.sort(key=lambda e: e.name)
    _put_file(dualboot, 'mode', (mode + '\n').encode('ascii'), 0o644)
    if relay and ecid:
        _put_file(dualboot, 'usb-serial', (relay_serial(ecid, mode) + '\n').encode('ascii'), 0o644)

def rewrite_ramdisk(raw, mode, relay=USBRELAY, ecid=None):
    """Replace restored_external and add the mode/usb-serial files, rebuilding the APFS container in place."""
    out = raw + '.new'
    if os.path.exists(out):
        os.remove(out)
    try:
        with reader.open_image(raw) as container:
            volumes = container.volumes()
            if len(volumes) != 1:
                sys.exit(f"!! restore ramdisk has {len(volumes)} APFS volumes; expected one")
            volume = volumes[0]
            root = writer.entry_from_volume(volume, writer.ROOT_DIR_INO, '')
            _stage_tree(root, mode, relay, ecid)
            spec = writer.VolumeSpec(
                name=volume.name, uuid=volume.sb.uuid, role=volume.role,
                case_sensitive=not (volume.sb.incompatible_features & writer.APFS_INCOMPAT_CASE_INSENSITIVE),
                root=root)
            writer.create_container(
                out, size_bytes=container.nx.block_count * container.nx.block_size,
                volume=spec, uuid=container.nx.uuid,
                timestamp=volume.sb.last_mod_time or time.time_ns())
    except BaseException:
        if os.path.exists(out):
            os.remove(out)
        raise
    os.replace(out, raw)

def stage_mount(mnt, mode, relay, ecid):
    """hdiutil equivalent of _stage_tree()."""
    dst = os.path.join(mnt, 'usr/local/bin/restored_external')
    if not os.path.exists(dst):
        sys.exit("!! restore ramdisk has no usr/local/bin/restored_external")
    shutil.copyfile(relay or RDSETUP, dst)
    os.chmod(dst, 0o755)
    if relay:
        shutil.copyfile(RDSETUP, os.path.join(mnt, 'usr/local/bin/rdsetup'))
        os.chmod(os.path.join(mnt, 'usr/local/bin/rdsetup'), 0o755)
    config = os.path.join(mnt, 'usr/local/share/dualboot')
    os.makedirs(config, exist_ok=True)
    with open(os.path.join(config, 'mode'), 'w') as f:
        f.write(mode + '\n')
    if relay and ecid:
        with open(os.path.join(config, 'usb-serial'), 'w') as f:
            f.write(relay_serial(ecid, mode) + '\n')


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'install'
    if mode not in ('install', 'remove'):
        sys.exit(f"!! mk_setuprd: unknown mode {mode!r} (expected install or remove)")
    relay = USBRELAY if RELAY else None
    ecid = os.environ.get('OSB_SETUP_ECID', '').strip()
    if ecid:
        try:
            ecid = f'{int(ecid, 16):016x}'
        except ValueError:
            sys.exit(f"!! OSB_SETUP_ECID is not hexadecimal: {ecid}")
    if relay and not ecid:
        sys.exit("!! OSB_SETUP_ECID is required to stage the USB relay (or set OSB_NO_USB_RELAY=1)")
    ticket = IM4M(open(osbcfg.out('apticket.im4m'), 'rb').read())
    os.makedirs(osbcfg.WORK, exist_ok=True)
    # ramdisk payload (raw APFS image)
    rd = IM4P(open(osbcfg.ipsw('RestoreRamDisk'), 'rb').read())
    try:
        rd.payload.decompress()
    except Exception:
        pass                                  # restore ramdisks are usually stored uncompressed
    raw = osbcfg.work(f'setuprd-{mode}.raw')
    open(raw, 'wb').write(rd.payload.output().data)
    if USE_HDIUTIL:
        mnt = tempfile.mkdtemp(prefix='dualboot-rd-')
        sh('hdiutil', 'attach', '-nobrowse', '-owners', 'off', '-noverify', '-imagekey',
           'diskimage-class=CRawDiskImage', '-mountpoint', mnt, raw)
        try:
            stage_mount(mnt, mode, relay, ecid)
            subprocess.run(['sync'])
        finally:
            sh('hdiutil', 'detach', mnt)
            os.rmdir(mnt)
    else:
        try:
            rewrite_ramdisk(raw, mode, relay, ecid)
        except (reader.APFSError, writer.APFSWriteError) as e:
            sys.exit(f"!! setup ramdisk rewrite failed: {e}")
    data = open(raw, 'rb').read()
    # trust cache v1: version, uuid[16], count, entries of cdhash[20] + hash_type + flags
    tc = IM4P(open(osbcfg.ipsw('RestoreTrustCache'), 'rb').read()).payload.output().data
    ver, = struct.unpack_from('<I', tc, 0); n, = struct.unpack_from('<I', tc, 20)
    if ver != 1 or len(tc) != 24 + 22 * n:
        sys.exit(f"!! RestoreTrustCache: unexpected trust cache v{ver} len {len(tc)} (want v1)")
    ents = [tc[24 + 22 * i:24 + 22 * (i + 1)] for i in range(n)]
    for path in ([relay] if relay else []) + [RDSETUP]:
        e = cdhash(path) + b'\x02\x00'
        if e not in ents:
            ents.append(e)
    ents.sort()
    newtc = tc[:20] + struct.pack('<I', len(ents)) + b''.join(ents)
    open(osbcfg.work(f'setuptc-{mode}.img4'), 'wb').write(
        IMG4(im4p=IM4P(fourcc='rtsc', payload=newtc), im4m=ticket).output())
    open(osbcfg.work(f'setuprd-{mode}.img4'), 'wb').write(
        IMG4(im4p=IM4P(fourcc='rdsk', payload=data), im4m=ticket).output())
    with open(osbcfg.work(f'setuprd-{mode}.relay'), 'w') as f:
        f.write(('usb' if relay else 'uart') + (f' {ecid}' if ecid else '') + '\n')
    os.remove(raw)
    print(f"  setup ramdisk ({mode}): rdsk {len(data)} bytes, rtsc {n} -> {len(ents)} entries"
          f"{', USB relay' if relay else ', direct rdsetup'}")

if __name__ == '__main__':
    main()
