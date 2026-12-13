#!/usr/bin/env python3
"""Diagnostic chain: patched iBoot/iBEC over stock kernel and DeviceTree.

The setup chain replaces the kernel (patched), the DeviceTree (content-protect dropped), the restore ramdisk
(rdsetup staged) and the restore trust cache (cdhashes added).  Every replaced payload then differs from the
ticket digest, so bootx only works if the patched iBoot's image4 bypass covers the bootx validation path.

  mk_stockchain.py install      stock kernel + DeviceTree + setup ramdisk/trust cache (safe bisect arm:
                                rdsetup only prints, so a successful boot is the real install path)
  mk_stockchain.py remove       same, with the remove-mode setup ramdisk/trust cache
  mk_stockchain.py install --all-stock
                                also Apple's stock restore ramdisk/trust cache, i.e. every payload matches the
                                ticket - proves the pipeline works without the bypass, but the stock
                                restored_external expects a host-driven restore, so use only after the arm above

  ->  $OSB_WORK/chain-stock   (boot_chain.py: OSB_CHAIN_DIR=chain-stock, or DUALBOOT_STOCK_CHAIN=1 install)

Built self-contained from the current inputs (patched iBoot, signed SEP, mode-specific setup ramdisk/trust
cache, chain IPSW stock payloads): it never reuses build/chain, so a stale or wrong-mode chain cannot leak in.
Every component is retagged to the restore fourcc (the kernel is `krnl` on disk but `rkrn` in the boot
manifest); an untagged image is rejected at bootx with 0x40040006 before the bypasses are even consulted.

OSB_KERNEL_IPSW=<dir> takes the kernel and DeviceTree from that tree instead of OSB_IPSW - the same-build
arm (`dualboot.py parts --build <device build>`): the device's own kernel under the borrowed ticket, with
every firmware payload still from the signed chain.  Pointing the whole build at the device's tree instead
would also pull its AOP/StaticTrustCache in, and those digests do not match the borrowed ticket, so
chaincheck rightly refuses to send the result.
"""
import os, shutil, sys
import img4compat  # noqa: F401  (pins pyimg4's decoder before it is imported)
from pyimg4 import IM4P, IM4M, IMG4, IM4PData, Compression

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import osbcfg

OUT = osbcfg.work('chain-stock')
MIN_IBOOT = osbcfg.out('iBoot.min.raw')
MODES = ('install', 'remove')

def mode_of(argv):
    args = [a for a in argv if not a.startswith('--')]
    mode = args[0] if args else 'install'
    if mode not in MODES:
        sys.exit(f"stock chain: unknown mode {mode!r} (expected install or remove)")
    return mode

def need(path, what):
    if not os.path.exists(path):
        sys.exit(f"stock chain: {what} is missing: {path}")

def retag(im4p, fourcc):
    """Set the IM4P tag bootx looks the image up by.

    Apple ships the kernel as `krnl`, but the restore upload is announced as `rkrn`, and iBoot matches the
    im4p's own tag against the manifest list: leaving `krnl` in place rejects bootx with 0x40040006
    (image type not in the manifest list).  The DeviceTree has the same split (`dtre` on disk, `rdtr` in
    restore mode), so every component is retagged, never just copied with its file tag.
    """
    if fourcc:
        im4p.fourcc = fourcc

def src_dir(fourcc):
    """The tree a component's bytes come from.  OSB_KERNEL_IPSW (the device's own build) supplies only the
    kernel/DeviceTree - the one-variable same-build arm; all firmware stays on the signed chain's tree, whose
    payloads are the ones the borrowed ticket actually digests."""
    override = os.environ.get('OSB_KERNEL_IPSW')
    if override and fourcc in ('rkrn', 'rdtr'):
        return override
    return osbcfg.IPSW

def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    mode = mode_of(argv)
    all_stock = '--all-stock' in argv
    ticket = osbcfg.out('apticket.im4m')
    need(MIN_IBOOT, 'patched iBoot (run prepare_iboot first)')
    need(osbcfg.out('rsep.img4'), 'signed RestoreSEP (run prepare_tickets first)')
    need(ticket, 'APTicket (run prepare_tickets first)')
    rd, tc = osbcfg.work(f'setuprd-{mode}.img4'), osbcfg.work(f'setuptc-{mode}.img4')
    if not all_stock:
        need(rd, f'{mode} setup ramdisk (run mk_setuprd first)')
        need(tc, f'{mode} setup trust cache (run mk_setuprd first)')
    im4m = IM4M(open(ticket, 'rb').read())

    def sign(im4p, out):
        open(os.path.join(OUT, out), 'wb').write(IMG4(im4p=im4p, im4m=im4m).output())
        print(f"  {out:24s} fourcc={im4p.fourcc} payload={len(im4p.payload.output().data)}")

    # start clean: a TXM/SPTM/WCH left from an earlier chain build would otherwise be sent again
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    if os.environ.get('OSB_KERNEL_IPSW'):
        print(f"  kernel/DeviceTree from {os.environ['OSB_KERNEL_IPSW']} (device build), "
              f"firmware from {osbcfg.IPSW}")
    for src, out, fourcc in osbcfg.firmware():
        p = IM4P(open(os.path.join(src_dir(fourcc), src), 'rb').read())
        if fourcc == 'rkrn':
            # keep Apple's kernel bytes: the ticket digest covers Apple's own rkrn im4p, and the stock arm
            # exists to test the bypass on the ramdisk/trust cache/iBEC, not on a repacked kernel
            retag(p, fourcc)
            sign(p, out)
            continue
        retag(p, fourcc)
        sign(p, out)
    # iBSS/iBEC: the minimal patched iBoot (validate + digest bypass + boot-args), wrapped with this ticket
    ibec = IM4P(open(osbcfg.ipsw('iBEC'), 'rb').read())
    ibec.payload = IM4PData(open(MIN_IBOOT, 'rb').read())
    ibec.payload.compress(Compression.LZFSE)
    sign(ibec, 'iBEC.img4')
    shutil.copy2(MIN_IBOOT, os.path.join(OUT, 'iBSS.raw'))
    shutil.copy2(osbcfg.out('rsep.img4'), os.path.join(OUT, 'SEP.img4'))
    # stock DeviceTree content, restore fourcc (the `devicetree` upload uses rdtr, not Apple's file tag dtre)
    dt = IM4P(open(os.path.join(src_dir('rdtr'), osbcfg.comp('DeviceTree')), 'rb').read()); dt.fourcc = 'rdtr'
    sign(dt, 'DeviceTree.img4')
    if all_stock:
        sign(IM4P(open(osbcfg.ipsw('RestoreRamDisk'), 'rb').read()), 'RestoreRamdisk.img4')
        sign(IM4P(open(osbcfg.ipsw('RestoreTrustCache'), 'rb').read()), 'RestoreTrustCache.img4')
    else:
        shutil.copy2(rd, os.path.join(OUT, 'RestoreRamdisk.img4'))
        shutil.copy2(tc, os.path.join(OUT, 'RestoreTrustCache.img4'))
        print(f"  {'RestoreRamdisk.img4':24s} copied ({mode} setup ramdisk)")
        print(f"  {'RestoreTrustCache.img4':24s} copied ({mode} setup trust cache)")
    print("stock chain ready" + (" (all stock)" if all_stock else ""))

if __name__ == '__main__':
    main()
