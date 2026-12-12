#!/usr/bin/env python3
"""Diagnostic chain: patched iBoot/iBEC over stock 24B156 kernel and DeviceTree.

The setup chain replaces the kernel (patched), the DeviceTree (content-protect dropped), the restore ramdisk
(rdsetup staged) and the restore trust cache (cdhashes added).  Every replaced payload then differs from the
ticket digest, so bootx only works if the patched iBoot's image4 bypass covers the bootx validation path.

  mk_stockchain.py              stock kernel + DeviceTree + our setup ramdisk/trust cache (safe bisect arm:
                                rdsetup only prints, so a successful boot is the real install path)
  mk_stockchain.py --all-stock  also Apple's stock restore ramdisk/trust cache, i.e. every payload matches the
                                ticket - proves the pipeline works without the bypass, but the stock
                                restored_external expects a host-driven restore, so use only after the arm above

  ->  $OSB_WORK/chain-stock   (boot_chain.py: OSB_CHAIN_DIR=chain-stock, or DUALBOOT_STOCK_CHAIN=1 install)
"""
import os, shutil, sys
from pyimg4 import IM4P, IM4M, IMG4

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import osbcfg

SRC = osbcfg.work('chain')
OUT = osbcfg.work('chain-stock')
TICKET = IM4M(open(osbcfg.out('apticket.im4m'), 'rb').read())
ALL_STOCK = '--all-stock' in sys.argv

def sign(im4p: IM4P, out: str):
    open(os.path.join(OUT, out), 'wb').write(IMG4(im4p=im4p, im4m=TICKET).output())
    print(f"  {out:24s} fourcc={im4p.fourcc} payload={len(im4p.payload.output().data)}")

def main():
    os.makedirs(OUT, exist_ok=True)
    # firmware: rebuild the stock set from the chain IPSW (build/chain's kernel/TXM are patched)
    for src, out, fourcc in osbcfg.firmware():
        p = IM4P(open(os.path.join(osbcfg.IPSW, src), 'rb').read())
        if fourcc == 'rkrn':
            # keep Apple's krnl tag and bytes: the ticket digest covers the whole im4p, so this kernel
            # validates cleanly - the arm then tests the bypass only on the ramdisk/trust cache/iBEC
            sign(p, out)
            continue
        if fourcc: p.fourcc = fourcc
        sign(p, out)
    # iBSS/iBEC/SEP: ours (patched iBoot), already wrapped with this ticket
    for name in ('iBSS.raw', 'iBEC.img4', 'SEP.img4'):
        shutil.copy2(os.path.join(SRC, name), os.path.join(OUT, name))
        print(f"  {name:24s} copied")
    # stock DeviceTree content, restore fourcc (the `devicetree` upload uses rdtr, not Apple's file tag dtre)
    dt = IM4P(open(osbcfg.ipsw('DeviceTree'), 'rb').read()); dt.fourcc = 'rdtr'
    sign(dt, 'DeviceTree.img4')
    if ALL_STOCK:
        rd = IM4P(open(osbcfg.ipsw('RestoreRamDisk'), 'rb').read())
        sign(rd, 'RestoreRamdisk.img4')
        tc = IM4P(open(osbcfg.ipsw('RestoreTrustCache'), 'rb').read())
        sign(tc, 'RestoreTrustCache.img4')
    else:
        for name in ('RestoreRamdisk.img4', 'RestoreTrustCache.img4'):
            shutil.copy2(os.path.join(SRC, name), os.path.join(OUT, name))
            print(f"  {name:24s} copied (setup ramdisk / trust cache)")
    print("stock chain ready" + (" (all stock)" if ALL_STOCK else ""))

if __name__ == '__main__':
    main()
