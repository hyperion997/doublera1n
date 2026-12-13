#!/usr/bin/env python3
"""Host-side check of a boot chain before it costs a pwned-DFU cycle.

Every wrong-chain attempt so far was visible here first:

  - a payload whose IM4P tag is not in the boot manifest (`krnl` instead of `rkrn`) -> bootx aborts
    with 0x40040006 before any bypass is consulted;
  - a chain wrapped with a ticket from the wrong identity (Update vs Erase) or from an older build ->
    the stock payload digests do not match what iBoot will compare;
  - an iBEC/iBSS rebuilt from a different patched iBoot than the one the chain was signed around.

Reads only files. Prints one line per payload; exits 1 when something would fail at bootx.

  python lib/chaincheck.py [chain_dir] [--ticket PATH]

Run by `dualboot.py retry` before it touches the device, and by hand when a chain was rebuilt.
"""
import glob
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import osbcfg

# fourccs that are ours by construction: their IM4P digest cannot match Apple's ticket, so a mismatch is
# information ("patched"), not a failure.  Everything else must hash to the ticket or bootx will refuse it.
REBUILT = {'ibec', 'rdsk', 'rtsc', 'rkrn', 'rdtr', 'ibss', 'trxm'}

def ticket_path(explicit=None):
    for p in (explicit, osbcfg.out('apticket.im4m'), osbcfg.TICKET):
        if p and os.path.exists(p):
            return p
    return None

def nonce_of(im4m):
    n = getattr(im4m, 'apnonce', None)
    return bytes(n).hex() if n else ''

def ibec_is_ours(chain_dir):
    """True when the chain's iBEC carries patch_iboot.py's stamp (its embedded build string ends in X).

    That matters to the digest rows: patch_digest_verify() and patch_manifest_props() make iBoot's DGST and
    BNCH compares return success, so a stock payload hashed from another build is accepted - it is only a
    stock iBoot that would refuse it. A chain whose iBEC is *not* ours is judged the strict way."""
    p = os.path.join(chain_dir, 'iBEC.img4')
    if not os.path.exists(p):
        return False
    try:
        import img4compat  # noqa: F401
        from pyimg4 import IMG4
        payload = IMG4(_read(p)).im4p.payload
        if payload.compression.name != 'NONE':
            payload.decompress()
        data = bytes(payload.data)
    except Exception:
        return False
    m = re.search(rb'mBoot-[0-9A-Za-z.]+', data)
    return bool(m) and m.group(0).upper().endswith(b'X')


def _read(path):
    with open(path, 'rb') as f:
        return f.read()

def analyse(chain_dir, ticket=None, strict_nonce=False):
    """[(name, fourcc, state, detail)] and [problem]. state is one of ok/patched/note/FAIL.

    `strict_nonce` treats a payload wrapped with another boot nonce as fatal. It is not fatal by default:
    the patched iBoot bypasses the image4 digest and nonce checks, and the chain is deliberately wrapped
    with whichever ticket TSS signed (the device's boot nonce differs from the ticket nonce after a pwn),
    so a mismatch is information, not a rejection. A stock iBoot would reject it - that is what --strict-nonce
    is for."""
    import img4compat  # noqa: F401  (pins pyimg4's decoder before it is imported)
    from pyimg4 import IM4M, IMG4
    rows, problems = [], []
    tpath = ticket_path(ticket)
    if tpath is None:
        return [('ticket', '-', 'FAIL', 'no APTicket (run prepare_tickets)')], ['no APTicket']
    try:
        im4m = IM4M(_read(tpath))
    except Exception as e:
        row = ('ticket', '-', 'FAIL', f'cannot parse: {type(e).__name__}: {e}')
        return [row], [f'{os.path.basename(tpath)} does not parse - rebuild the tickets']
    tags = {im.fourcc for im in im4m.images}
    ticket_nonce = nonce_of(im4m)
    ours = ibec_is_ours(chain_dir)
    rows.append(('ticket', '-', 'ok', f'{os.path.basename(tpath)} nonce {ticket_nonce[:16]}..., '
                                     f'{len(tags)} types'))
    files = sorted(glob.glob(os.path.join(chain_dir, '*.img4')))
    if not files:
        problems.append(f'no .img4 payloads in {chain_dir}')
    if not os.path.exists(os.path.join(chain_dir, 'iBSS.raw')):
        problems.append('iBSS.raw is missing (step [1] cannot start)')
    for p in files:
        name = os.path.basename(p)
        try:
            g = IMG4(_read(p))
            fourcc = g.im4p.fourcc
            digest = hashlib.sha384(g.im4p.output()).digest()
        except Exception as e:
            rows.append((name, '-', 'FAIL', f'cannot parse: {type(e).__name__}: {e}'))
            problems.append(f'{name} does not parse')
            continue
        if fourcc not in tags:
            rows.append((name, fourcc, 'FAIL', 'tag not in the boot manifest - bootx aborts (0x40040006)'))
            problems.append(f'{name}: {fourcc!r} is not in the ticket')
            continue
        entry = next(i for i in im4m.images if i.fourcc == fourcc)
        matches = getattr(entry, 'digest', b'') == digest
        wrapped = g.im4m is not None and nonce_of(g.im4m) != ticket_nonce
        if wrapped and strict_nonce:
            rows.append((name, fourcc, 'FAIL', 'wrapped with a different APNonce than the ticket'))
            problems.append(f'{name}: its IM4M does not match {os.path.basename(tpath)}')
        elif matches:
            rows.append((name, fourcc, 'ok', 'stock payload, digest matches the ticket'))
        elif fourcc in REBUILT:
            rows.append((name, fourcc, 'patched', 'rebuilt by us - digest differs on purpose'))
        elif ours:
            # a stock payload from another build (the same-build arms move AOP/StaticTrustCache/SEP as well as
            # the kernel). Our iBEC has the DGST compare patched out, so this is accepted at bootx, not refused.
            rows.append((name, fourcc, 'foreign',
                         'stock payload from another build - accepted by our iBEC, refused by a stock one'))
        else:
            rows.append((name, fourcc, 'FAIL', 'digest does not match the ticket (wrong build/identity?)'))
            problems.append(f'{name}: digest is not the ticket digest')
        if wrapped and not strict_nonce:
            # not a problem: the patched iBoot skips the image4 digest and nonce checks, and the chain is
            # wrapped with whatever ticket TSS signed. Worth saying out loud, since a stock iBoot would reject it.
            rows.append((name + ' [im4m]', fourcc,
                         'note', f'wrapped with boot nonce {nonce_of(g.im4m)[:16]}..., ticket has '
                                 f'{ticket_nonce[:16]}... - fine for the patched iBoot, fatal for a stock one'))
    return rows, problems

def report(chain_dir, ticket=None, strict_nonce=False):
    rows, problems = analyse(chain_dir, ticket, strict_nonce)
    print(f"chain {chain_dir}")
    for name, fourcc, state, detail in rows:
        if name.endswith(' [im4m]') and state == 'note':
            continue                    # one summary line below instead of 16 notes
        print(f"  {state:8s} {name:24s} {fourcc or '-':5s} {detail}")
    notes = [r for r in rows if r[2] == 'note']
    if notes:
        print(f"  note     {len(notes)} payloads are wrapped with a different boot nonce than the ticket"
              " - the patched iBoot ignores the image4 nonce/digest for those")
    for p in problems:
        print(f"  ! {p}")
    payloads = len([r for r in rows if not r[0].endswith(' [im4m]')]) - 1
    print(f"  {'OK' if not problems else 'NOT SENDABLE'}: {payloads} payloads, {len(problems)} problem(s)")
    return problems

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ticket = None
    if '--ticket' in argv:
        i = argv.index('--ticket')
        ticket = argv[i + 1]
        del argv[i:i + 2]
    strict_nonce = '--strict-nonce' in argv
    argv = [a for a in argv if a != '--strict-nonce']
    chain = argv[0] if argv else osbcfg.work(os.environ.get('OSB_CHAIN_DIR', 'chain-stock'))
    if not os.path.isdir(chain):
        sys.exit(f"chaincheck: no chain directory at {chain}")
    sys.exit(1 if report(chain, ticket, strict_nonce) else 0)

if __name__ == '__main__':
    main()
