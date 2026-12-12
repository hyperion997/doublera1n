#!/usr/bin/env python3
"""
iBoot (mBoot unified image) patcher for T8030 / iOS 27.x, booted from pwned DFU.
--kpf takes JSON patch records (component, id, offset, originalBytes, replacementBytes).

Patches (all discovered by pattern, no hard-coded offsets):
  1. image4 validation callback -> success          (anchor "Unknown ASN1 type %llu\\n")
  2. boot-args snprintf("%s") -> our literal          (ADRP X2/ADD X2/ADD X0,SP/MOV W1,#0x400/BL)
  3. console command "memboot" -> fsboot handler      (so `irecovery -c memboot` boots from NAND
                                                       with the device's real APTicket / SEP)
Optional: --local/--clear-remote (behave like a NAND boot), --no-autoboot, --rd-rename (rd=md0 -> jb=md0),
          --kpf (in-RAM patching of kernel/TXM/SPTM before the jump to the kernel, see kpf.py)
Usage: patch_iboot.py in.raw out.raw [--boot-args "..."] [--no-fsboot]
"""
import argparse, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kpf as _layout   # set_layout / handler_size / TEXT_END

BASE = 0x19C050000   # replaced from the image header in main() (kpf.set_layout)

def u32(d, o): return struct.unpack_from('<I', d, o)[0]
def u64(d, o): return struct.unpack_from('<Q', d, o)[0]
def p32(d, o, v): struct.pack_into('<I', d, o, v)
def p64(d, o, v): struct.pack_into('<Q', d, o, v)

NOP = 0xD503201F
MOV_X0_0 = 0xD2800000

def adrp_target(insn, pc):
    immlo = (insn >> 29) & 3
    immhi = (insn >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20): imm -= 1 << 21
    return (pc & ~0xFFF) + (imm << 12)

def add_imm(insn):
    imm = (insn >> 10) & 0xFFF
    if (insn >> 22) & 1: imm <<= 12
    return imm

def enc_adrp(rd, pc, target):
    delta = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    if not -(1 << 20) <= delta < (1 << 20): raise ValueError("adrp range")
    delta &= (1 << 21) - 1
    return 0x90000000 | ((delta & 3) << 29) | ((delta >> 2) << 5) | rd

def enc_add_imm(rd, rn, imm):
    if not 0 <= imm < 0x1000: raise ValueError(f"enc_add_imm: immediate {imm:#x} does not fit")
    return 0x91000000 | (imm << 10) | (rn << 5) | rd

def find_all(d, needle):
    out, i = [], 0
    while True:
        i = d.find(needle, i)
        if i < 0: return out
        out.append(i); i += 1

def adrp_add_refs(d, target_off):
    """file offsets of ADRP Xn ; ADD Xn,Xn,#imm pairs (within 4 insns) that materialise target"""
    refs = []
    for off in range(0, len(d) - 8, 4):
        insn = u32(d, off)
        if insn & 0x9F000000 != 0x90000000: continue
        rd = insn & 0x1F
        page = adrp_target(insn, off)
        if page != target_off & ~0xFFF: continue
        for k in range(1, 5):
            a = u32(d, off + 4 * k)
            if a & 0xFFC00000 == 0x91000000 and (a & 0x1F) == rd and ((a >> 5) & 0x1F) == rd:
                if page + add_imm(a) == target_off:
                    refs.append((off, off + 4 * k))
                break
    return refs

def bcond_target(insn, pc):
    if insn & 0xFF000010 != 0x54000000: return None
    imm = (insn >> 5) & 0x7FFFF
    if imm & (1 << 18): imm -= 1 << 19
    return pc + (imm << 2)

# ---------------------------------------------------------------- 1. image4 validate
def patch_validate(d, log):
    anchors = find_all(d, b"Unknown ASN1 type %llu\n\0")
    if len(anchors) != 1: raise SystemExit(f"validate: anchor count {len(anchors)}")
    refs = adrp_add_refs(d, anchors[0])
    cands = set()
    for adrp, _ in refs:
        for off in range(max(0, adrp - 0x800) & ~3, adrp, 4):
            prev, br, mov = u32(d, off - 4), u32(d, off), u32(d, off + 4)
            if prev >> 26 != 0b100101: continue             # BL
            if br & 0xFF00001F != 0x54000001: continue       # B.NE
            if bcond_target(br, off) + 8 != adrp: continue   # failure path materialises anchor
            if mov != 0xAA1403E0: continue                    # MOV X0, X20
            cands.add(off)
    if len(cands) != 1: raise SystemExit(f"validate: candidates {sorted(map(hex, cands))}")
    off = cands.pop()
    p32(d, off, NOP); p32(d, off + 4, MOV_X0_0)
    log.append(f"validate      @0x{off:x}: b.ne -> nop ; mov x0,x20 -> mov x0,#0")

# ---------------------------------------------------------------- 1b. digest compare
def patch_digest_verify(d, log):
    """Make the shared 48-byte digest comparison accept every image.

    iBoot verifies a payload by hashing it and comparing the result with the digest in the IM4M
    (and does the same for the boot-manifest hash).  Both call sites go through one small wrapper
    (the one that takes `cmp x19,#0x30` / `add x1,x0,#0x148` in its body), so stubbing its entry
    drops every digest check at once without touching parsing or the payload pointers the callers
    already extracted.  A modified kernel/ramdisk/trust cache then verifies against the real ticket
    even though its bytes differ.
    """
    # cmp x19,#0x30 ; b.hi ; ldrb w10,[x0,#1] ; cmp w10,#1 ; b.ne ; add x1,x0,#0x148
    body = bytes.fromhex("7fc200f1680400540a0440395f0500712101005401200591")
    hits = find_all(d, body)
    if len(hits) != 1:
        raise SystemExit(f"digest: wrapper anchor count {len(hits)}")
    anchor = hits[0]
    entry = None
    for off in range(anchor, max(0, anchor - 0x100), -4):
        if u32(d, off) != 0xD503237F: continue
        # no return between a candidate entry and the anchor: this is one function, not two
        if any(u32(d, p) in (0xD65F03C0, 0xD65F0BFF) for p in range(off, anchor, 4)):
            continue
        # a real prologue allocates a frame: `sub sp, sp, #imm` or `stp ..., [sp, #-imm]!`
        frame = [u32(d, off + 4 * i) for i in range(1, 9)]
        if not any(w & 0xFFC003FF == 0xD10003FF or w & 0xFFC00000 == 0xA9800000 for w in frame):
            continue
        entry = off
        break
    if entry is None:
        raise SystemExit(f"digest: no function entry before 0x{anchor:x}")
    p32(d, entry, 0x52800000)          # mov w0, #0
    p32(d, entry + 4, 0xD65F03C0)      # ret
    log.append(f"digest        @0x{entry:x}: compare wrapper -> mov w0,#0 ; ret (accept any digest)")

# ---------------------------------------------------------------- 1c. CPRO/CSEC expectations
def patch_security_props(d, log):
    """Make the boot-manifest walk expect the production mode the APTicket was issued for.

    Before the manifest walk iBoot records what the ticket should say about the boot: CPRO and CSEC
    are each kept as a halfword {check?, expected} straight from an identity getter — the pair is
    stored back to back as `strh w0,[x?, #0x68]` and `strh w0,[x?, #0x6a]`.  In a chain booted from
    pwned DFU those reads come back as "not production / not secure" (that is the 0x40040006 abort)
    even though the ticket Apple signed for this retail iPad says CPRO=CSEC=True.  Force both
    expectations to 1 so the walk judges the ticket against the device it belongs to.
    """
    def is_bl(w): return w >> 26 == 0x25
    def is_strh(w, imm): return (w & 0xFFFFFC00) == (0x79000000 | ((imm >> 1) << 10))
    sites = [o for o in range(0, len(d) - 12, 4)
             if is_bl(u32(d, o)) and is_strh(u32(d, o + 4), 0x68)
             and is_bl(u32(d, o + 8)) and is_strh(u32(d, o + 12), 0x6a)]
    if len(sites) != 1:
        raise SystemExit(f"security props: sites {list(map(hex, sites))}")
    # still keep the stored expectation at production: a different consumer may use it on NAND boot
    for o in (sites[0], sites[0] + 8):
        p32(d, o, 0x52802020)          # mov w0, #0x0101 -> check applies, expected 1
    log.append(f"CPRO/CSEC     @0x{sites[0]:x}: boot-state getters -> expect production (1, 1)")

    # the walk compares against its own record, not that getter pair: make the two bool compares accept
    # `mov w0,'CPRO'/'CSEC' ; ldr x1,[sp,#0x28] ; bl compare ; mov x20,x0 ; cbz w0, success`
    def movz(rd, imm): return 0x52800000 | ((imm & 0xFFFF) << 5) | rd
    def movk(rd, imm, hw): return 0x72800000 | (hw << 21) | ((imm & 0xFFFF) << 5) | rd
    bools = []
    for o in range(0, len(d) - 24, 4):
        if u32(d, o) & 0xFFE0001F != movz(0, 0) or u32(d, o + 4) & 0xFFE0001F != movk(0, 0, 1):
            continue
        if u32(d, o + 8) != 0xF94017E1 or u32(d, o + 16) != 0xAA0003F4 or u32(d, o + 12) >> 26 != 0x25:
            continue
        w = u32(d, o + 20)
        if w & 0xFF00001F != 0x34000000:
            continue
        name = ((u32(d, o) >> 5) & 0xFFFF) | (((u32(d, o + 4) >> 5) & 0xFFFF) << 16)
        if name not in (0x4350524F, 0x43534543):     # CPRO, CSEC
            continue
        target = o + 20 + ((((w >> 5) & 0x7FFFF) ^ 0x40000) - 0x40000) * 4
        bools.append((o + 20, target))
    if len(bools) != 2:
        raise SystemExit(f"security props: bool branches {[(hex(a), hex(b)) for a, b in bools]}")
    for site, target in bools:
        p32(d, site, 0x14000000 | (((target - site) >> 2) & 0x3FFFFFF))   # cbz w0,success -> b success
        # second guard: the mismatch branch builds the crumb id then calls the non-returning logger.
        # If anything ever falls through the rewritten branch, jump to success at the id site too.
        w = u32(d, site + 4)
        if w not in (0x11001660, 0x11001A60):    # add w0,w19,#5 / #6
            raise SystemExit(f"security props: no crumb id after bool branch 0x{site:x} (0x{w:08x})")
        p32(d, site + 4, 0x14000000 | (((target - (site + 4)) >> 2) & 0x3FFFFFF))
    log.append("CPRO/CSEC     @%s: compare branches -> accepted (ticket bools win)" %
               ','.join(f"0x{s:x}" for s, _ in bools))

def tag_build_version(d, log):
    """Stamp the patched image: the last character of its embedded build string becomes 'X'.

    `getenv build-version` is iBoot's own banner, so the iBEC's answer after `go` proves which payload is
    executing.  A stock iBoot (stale upload, wrong chain dir) still reports Apple's version; this one
    reports e.g. `mBoot-20457.42.X`.  Same length, so the header layout does not move.
    """
    n = 0
    for m in re.finditer(rb'mBoot-[0-9A-Za-z.]+', bytes(d)):
        o = m.end() - 1
        if d[o] != ord('X'):
            d[o] = ord('X')
            n += 1
    if not n:
        raise SystemExit("build tag: no mBoot- version string")
    log.append(f"build tag     : {n} version string(s) -> ...X")

# ---------------------------------------------------------------- 1d. manifest property compare
def patch_manifest_props(d, log):
    """Accept the boot-manifest properties whose value is a payload digest.

    After CSEC/CPRO are fixed the walk still compares DGST against a hash of the payload it is about
    to boot (and BNCH against the manifest hash).  A patched kernel/DeviceTree/ramdisk hashes to
    something the ticket never signed, so the real chain would abort at 0x4004000b right after the
    security check.  Both compares are BLs into one helper that takes the fourcc in W1 (DGST and
    BNCH are the only two callers); stub its entry so the walk records "property matches" for both.
    BNCH already matched, and DGST is the check the patch bypass exists to cover.
    """
    def movz(rd, imm): return 0x52800000 | ((imm & 0xFFFF) << 5) | rd
    def movk(rd, imm, hw): return 0x72800000 | (hw << 21) | ((imm & 0xFFFF) << 5) | rd

    def targets_for(pair):
        out = set()
        for o in range(0, len(d) - 16, 4):
            if u32(d, o) != pair[0] or u32(d, o + 4) != pair[1]:
                continue
            for k in range(2, 5):
                w = u32(d, o + 4 * k)
                if w >> 26 == 0x25:
                    out.add(o + 4 * k + (((w & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) * 4)
                    break
        return out

    dgst = targets_for((movz(1, 0x5354), movk(1, 0x4447, 1)))
    bnch = targets_for((movz(1, 0x4348), movk(1, 0x424e, 1)))
    common = sorted(dgst & bnch)
    if len(common) != 1 or u32(d, common[0]) not in (0xD503233F, 0xD503237F):
        raise SystemExit(f"manifest props: DGST sites {sorted(map(hex, dgst))}, "
                         f"BNCH sites {sorted(map(hex, bnch))}")
    entry = common[0]
    p32(d, entry, 0x52800000)          # mov w0, #0
    p32(d, entry + 4, 0xD65F03C0)      # ret
    log.append(f"manifest props @0x{entry:x}: digest/manifest compare -> mov w0,#0 ; ret")

# ---------------------------------------------------------------- 1e. crumb writer diagnostics
def _crumb_writer_offset(d, what):
    """File offset of the breadcrumb writer's `mov x19, x0` (where the event id lands in w19)."""
    body = bytes.fromhex('7f2303d5ff4301d1f44f03a9fd7b04a9fd030191f30300aa')
    hits = []
    for off in find_all(d, body):
        bl = u32(d, off + len(body))
        ne = u32(d, off + len(body) + 4)
        # the breadcrumb writer is the only copy that calls a helper and then branches on a flag (b.ne);
        # the other six prologues are unrelated printf-style wrappers with a different second instruction
        if bl >> 26 == 0x25 and ne & 0xFF00001F == 0x54000001:
            hits.append(off)
    if len(hits) != 1:
        raise SystemExit(f"{what}: writer anchor count {len(hits)}")
    return hits[0] + len(body) - 4

def patch_crumb_salt(d, log):
    """Add 0x103 to every boot-breadcrumb id the image writes.

    The boot-breadcrumbs buffer lives in NVRAM and survives reboots, so a refused bootx can leave a tail
    byte-for-byte identical to the previous run's - and a genuine repeat failure is indistinguishable from
    a replay.  The writer's prologue loads the event id into w19 (`mov x19, x0`); replacing that with
    `add w19, w0, #0x103` makes every id this build writes differ from stock (0x40040006 -> 0x40040109),
    so a shifted id in the tail proves bootx regenerated it during this run.  Diagnostics only:
    flip the salt off for production chains or every recorded id stops matching CRUMB_EVENTS.
    """
    o = _crumb_writer_offset(d, 'crumb salt')
    p32(d, o, 0x11040C13)              # add w19, w0, #0x103
    log.append(f"crumb salt    @0x{o:x}: event ids +0x103 (0x40040006 -> 0x40040109)")

def patch_crumb_lr(d, log):
    """Record the writer's caller instead of the event id, so a mystery crumb names its own emitter.

    Every one of the 84 writer calls passes the id in w0; a failure whose id does not match any known
    emitter (0x40040006 was not materialised anywhere in the image, not even in a literal pool) is
    attributed by swapping the id for x30: the recorded value is then the return address of the BL, and
    0x...4 is the call site.  Diagnostics only - the ids stop matching CRUMB_EVENTS for this build.
    """
    o = _crumb_writer_offset(d, 'crumb lr')
    p32(d, o, 0x110003D3)              # add w19, w30, #0 (low 32 bits of the return address)
    log.append(f"crumb lr      @0x{o:x}: event ids = writer caller's return address")

# ---------------------------------------------------------------- 2. boot-args
def bootargs_slot(d, size):
    """A place for the boot-args literal in the mBoot header's alignment gap.

    The image header records where the read-only content ends and where the writable data starts; the bytes
    between those two page-aligned addresses are padding the loader never uses.  Keeping the literal there is
    safer than reusing a zero run at the end of a code page (the old search): that padding is inside a mapped,
    executable text page and can be overwritten by iBoot's own scratch use, while the header gap is outside
    every loaded string/constant.  24B119 puts these fields at 0x380/0x390/0x398 and 23F84 0x80 earlier at
    0x300/0x310/0x318; kpf.set_layout() has already picked the right pair."""
    if size < 1:
        raise SystemExit("bootargs: empty literal")
    base, content_end, data_start = _layout.BASE, _layout.CONTENT_END, _layout.DATA_START
    if content_end is None:
        raise SystemExit("bootargs: this iBoot header has no content-end/data pair")
    lo, hi = content_end - base, data_start - base
    if not (0 < lo < hi <= len(d)):
        raise SystemExit("bootargs: invalid read-only/data boundaries in the iBoot header")
    if any(d[lo:hi]):
        raise SystemExit("bootargs: read-only/data alignment gap is not empty")
    slot = (hi - size - 16) & ~0xF
    if slot < lo + 16:
        raise SystemExit("bootargs: no room in the read-only/data alignment gap")
    return slot

def bootargs_padding_slot(d, size):
    """Old fallback: a zero run at the tail of a 4K code page before the data segment."""
    need = size + 16
    text_end = _layout.TEXT_END
    for page_end in range(0x1000, text_end + 1, 0x1000):
        start = page_end - need
        if start < 0x1000:
            continue
        if d[start:page_end] == b"\0" * need:
            slot = (start + 0xF) & ~0xF
            if slot + size <= page_end:
                return slot
    return None

def patch_bootargs(d, args, log):
    # the original format is "%s" whose argument is iBoot's own dynamic part ("rd=md0[ -progress][ -restore]"
    # when a ramdisk is loaded, else empty) -> keep it in front so ramdisk boots still get rd=md0.
    # (a single leading "%s" is allowed; any other % is rejected)
    if '%' in args.replace('%s', '', 1) or ('%s' in args and not args.startswith('%s')):
        raise SystemExit("boot-args may only contain a leading %s")
    lit = args.encode() + b"\0"
    sites = []
    for off in range(0, len(d) - 20, 4):
        adrp, add, dst, cap, call = (u32(d, off + 4 * i) for i in range(5))
        if adrp & 0x9F00001F != 0x90000002: continue
        if add & 0xFFC003FF != 0x91000042: continue
        if not (dst & 0xFFC003FF == 0x910003E0 or dst & 0xFFC003FF == 0xD10003A0): continue
        if cap != 0x52808001: continue
        if call >> 26 != 0b100101: continue
        fmt = adrp_target(adrp, off) + add_imm(add)
        if d[fmt:fmt + 3] == b"%s\0" and d[fmt - 1] == 0:
            sites.append(off)
    if len(sites) != 1: raise SystemExit(f"bootargs: sites {list(map(hex, sites))}")
    site = sites[0]
    try:
        slot = bootargs_slot(d, len(lit))
        where = "header alignment padding"
    except SystemExit as e:
        # keep older/unknown headers bootable: fall back to the page-tail padding search
        slot = bootargs_padding_slot(d, len(lit))
        if slot is None:
            raise SystemExit(str(e))
        where = "code-page padding (header gap unavailable)"
    p32(d, site, enc_adrp(2, site, slot))
    p32(d, site + 4, enc_add_imm(2, 2, slot & 0xFFF))
    d[slot:slot + len(lit)] = lit
    log.append(f"boot-args     @0x{site:x}: format -> 0x{slot:x} ({where}) \"{args}\"")
    return slot

# ---------------------------------------------------------------- 3. memboot -> fsboot
def find_cmd_entry(d, name, table_lo, table_hi):
    """entry layout: [name*, name*, next_name*, ?, handler(chained), ...] ; returns file off of entry"""
    hits = []
    for s in find_all(d, name.encode() + b"\0"):
        if s > 0 and d[s - 1] != 0: continue
        va = BASE + s
        for off in range(table_lo, table_hi, 8):
            if u64(d, off) == va and u64(d, off + 8) == va:
                hits.append(off)
    return hits

def patch_fsboot_cmd(d, log):
    # boot-command table (data region) holds the fsboot entry; console table holds memboot
    fs = [e for e in find_cmd_entry(d, "fsboot", 0x100000, len(d) - 0x40)]
    mb = [e for e in find_cmd_entry(d, "memboot", 0x100000, len(d) - 0x40)]
    # handlers are at +0x20 ; console table entries have a "next" name ptr at +0x10
    def handler(e): return u64(d, e + 0x20)
    fs = [e for e in fs if handler(e) >> 63 == 1 and (handler(e) & 0xFFFFFFFF) < len(d)]
    mb = [e for e in mb if handler(e) >> 63 == 1 and (handler(e) & 0xFFFFFFFF) < len(d)]
    if len(fs) != 1 or len(mb) != 1:
        raise SystemExit(f"fsboot cmd: fs={list(map(hex, fs))} mb={list(map(hex, mb))}")
    fs_h, mb_h = handler(fs[0]), handler(mb[0])
    # chained auth ptr: keep auth/key/addrDiv/diversity/next bits of the memboot slot, swap target
    if (fs_h >> 32) & 0x1FFFF or (mb_h >> 32) & 0x1FFFF:
        raise SystemExit("fsboot cmd: pointer uses diversity/addrDiv, refusing")
    new = (mb_h & ~0xFFFFFFFF) | (fs_h & 0xFFFFFFFF)
    p64(d, mb[0] + 0x20, new)
    global MEMBOOT_FN
    MEMBOOT_FN = mb_h & 0xFFFFFFFF
    log.append(f"memboot->fsboot @0x{mb[0]+0x20:x}: 0x{mb_h:x} -> 0x{new:x} (fsboot fn 0x{BASE + (fs_h & 0xFFFFFFFF):x})")

# ---------------------------------------------------------------- 4. pretend local (NAND) boot
def patch_local_boot(d, log, clear_hw=False, cave=None):
    """platform_is_remote_boot(): MOV X8,#0x23B0B8000 ; LDR W8,[X8] ; UBFX W0,W8,#5,#1 ; RET
    -> force 0 so iBoot loads NVRAM / nonce generator and behaves like a NAND boot."""
    pat = bytes.fromhex("080090d26861a7f24800c0f2080140b900150553c0035fd6")
    hits = find_all(d, pat)
    if len(hits) != 1: raise SystemExit(f"local-boot: hits {list(map(hex, hits))}")
    off = hits[0] + 16
    if not clear_hw:
        p32(d, off, 0x52800000)  # mov w0, #0
        log.append(f"remote-boot -> local @0x{off:x}")
        return
    # rewrite: x8=0x23B0B8000 (kept), w9=[x8]; w9&=~0x20; [x8]=w9; mov w0,#0; ret  -> needs 2 extra words,
    # so branch to a cave that holds the full body.
    body = [0xD2900008, 0xF2A76168, 0xF2C00048,   # mov x8,#0x23B0B8000
            0xB9400109,                            # ldr w9,[x8]
            0x121A7929,                            # and w9,w9,#~0x20
            0xB9000109,                            # str w9,[x8]
            0xD5033F9F,                            # dsb sy
            0x52800000,                            # mov w0,#0
            0xD65F03C0]                            # ret
    for i, w in enumerate(body): p32(d, cave + 4 * i, w)
    rel = (cave - hits[0]) >> 2
    p32(d, hits[0], 0x14000000 | (rel & 0x3FFFFFF))
    log.append(f"remote-boot -> local + clear HW bit5 @0x{hits[0]:x} -> cave 0x{cave:x}")

# ---------------------------------------------------------------- 5. never auto-boot (stay at console)
def patch_no_autoboot(d, log):
    """autoboot(): x27 = env_get_bool("auto-boot", ...) -> x27 = 0, so iBoot drops to the recovery
    console even in local-boot mode, letting the host upload ramdisk/payloads before `memboot`."""
    strs = [s for s in find_all(d, b"auto-boot\0") if d[s - 1] == 0]
    cands = []
    for s in strs:
        for adrp, add in adrp_add_refs(d, s):
            for k in range(1, 10):
                o = add + 4 * k
                if u32(d, o) >> 26 == 0b100101 and u32(d, o + 4) == 0xAA0003FB:  # BL ; MOV X27,X0
                    cands.append(o + 4); break
    cands = sorted(set(cands))
    if len(cands) != 1: raise SystemExit(f"no-autoboot: {list(map(hex, cands))}")
    p32(d, cands[0], 0xD280001B)  # mov x27, #0
    log.append(f"auto-boot -> false @0x{cands[0]:x}")

def patch_no_sep(d, log):
    """SEP-less: fsboot skips loading sep-firmware (as if already loaded). Finds the unique
    `BL sep_loaded(); TBNZ W0,#0,skip` where sep_loaded = ldr global; cmp; ldr [+0x20]; ccmp; cset; ret."""
    pred = [o for o in range(0, len(d) - 32, 4) if u32(d, o) & 0x9F00001F == 0x90000008
            and u32(d, o + 8) == 0xF9400109 and u32(d, o + 12) == 0xF100013F and u32(d, o + 16) == 0xF9401108
            and u32(d, o + 20) == 0xFA401904 and u32(d, o + 24) == 0x1A9F07E0 and u32(d, o + 28) == 0xD65F03C0]
    if len(pred) != 1: raise SystemExit(f"no-sep: predicate {list(map(hex, pred))}")
    hits = []
    for o in range(0, len(d) - 8, 4):
        w = u32(d, o)
        if w >> 26 == 0x25 and o + (((w & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) * 4 == pred[0]:
            t = u32(d, o + 4)
            if t & 0xFFF8001F == 0x37000000: hits.append((o + 4, t))
    if len(hits) != 1: raise SystemExit(f"no-sep: sites {hits}")
    site, t = hits[0]
    imm14 = (t >> 5) & 0x3FFF
    d[site:site + 4] = struct.pack("<I", 0x14000000 | imm14)   # same displacement, unconditional
    log.append(f"no-sep        @0x{site:x}: tbnz w0,#0 -> b (+0x{imm14 * 4:x}), sep-firmware not loaded")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inp"); ap.add_argument("out")
    ap.add_argument("--boot-args", default="-v serial=3 debug=0x2014e wdt=-1")
    ap.add_argument("--no-fsboot", action="store_true")
    ap.add_argument("--local", action="store_true", help="force local-boot behaviour (NVRAM, auto-boot)")
    ap.add_argument("--clear-remote", action="store_true", help="also clear the remote-boot bit in hardware")
    ap.add_argument("--no-autoboot", action="store_true", help="never auto-boot; stay at recovery console")
    ap.add_argument("--rd-rename", action="store_true", help='make iBoot pass "jb=md0" instead of "rd=md0"')
    ap.add_argument("--svc-copy", action="store_true", help="install EL1 SVC #9 physical copy stub")
    ap.add_argument("--exc-hook", action="store_true", help="print ESR/FAR/ELR on iBoot exceptions")
    ap.add_argument("--entry-src", default="kpf_entry.S", help="assembly for the boot_kernel entry hook")
    ap.add_argument("--entry-hook", action="store_true", help="patch at boot_kernel entry (before layout/lock)")
    ap.add_argument("--sepless", action="store_true", help="keep kernel.aks.*/kernel.sep.* records (SEP-less userland; SEP firmware still loaded)")
    ap.add_argument("--crumb-salt", action="store_true", help="shift breadcrumb event ids so a trace is provably this run's (diagnostic)")
    ap.add_argument("--crumb-lr", action="store_true", help="record each crumb writer's caller instead of the event id (diagnostic)")
    ap.add_argument("--no-sep-load", action="store_true", help="skip loading sep-firmware (PANICS later in iBoot TZ setup 0x11cafc:530 - do not use)")
    ap.add_argument("--keep-cmds", action="store_true", help="never use the go / rsepfirmware bodies as caves (the iBSS->iBEC->bootx chain needs them)")
    ap.add_argument("--range", action="append", default=[], metavar="LO:HI", help="search range per --kpf (0:0 = kernel buffer)")
    ap.add_argument("--hook-src", default="kpf_hook.S", help="assembly for the prepare_and_jump hook")
    ap.add_argument("--kpf", action="append", default=[], metavar="RAW:JSON[,JSON...]",
                    help="patch a Mach-O image in RAM before prepare_and_jump (repeatable)")
    a = ap.parse_args()
    if a.crumb_salt and a.crumb_lr:
        ap.error("--crumb-salt and --crumb-lr patch the same instruction; pick one")
    d = bytearray(open(a.inp, "rb").read())
    # The banner's offset has moved before (0x280 on at least one T8030/A13 23F84 build, vs the 0x300 every
    # other build recorded here used): scan a wider window rather than hardcode either offset.
    if b"mBoot-" not in d[0x200:0x380] and b"iBoot-" not in d[0x200:0x380]:
        raise SystemExit("not a raw iBoot")
    global BASE
    BASE, _ = _layout.set_layout(d)
    log = []
    patch_validate(d, log)
    patch_digest_verify(d, log)
    patch_security_props(d, log)
    patch_manifest_props(d, log)
    if a.crumb_salt: patch_crumb_salt(d, log)
    if a.crumb_lr: patch_crumb_lr(d, log)
    tag_build_version(d, log)
    slot = patch_bootargs(d, a.boot_args, log)
    if not a.no_fsboot: patch_fsboot_cmd(d, log)
    if a.local and not a.clear_remote: patch_local_boot(d, log)
    if a.no_autoboot: patch_no_autoboot(d, log)
    if a.no_sep_load: patch_no_sep(d, log)
    if a.rd_rename:
        hits = [s for s in find_all(d, b"rd=md0\0") if d[s - 1] == 0]
        if len(hits) != 1: raise SystemExit(f"rd=md0: {hits}")
        if len(adrp_add_refs(d, hits[0])) != 1: raise SystemExit("rd=md0: expected exactly one reference")
        d[hits[0]:hits[0] + 2] = b"jb"
        log.append(f"ramdisk arg   @0x{hits[0]:x}: \"rd=md0\" -> \"jb=md0\"")
    if a.kpf or a.hook_src != "kpf_hook.S" or a.entry_hook:
        import kpf
        if a.no_fsboot: raise SystemExit("--kpf needs the memboot->fsboot swap (table lives in memboot)")
        images = []
        for spec in a.kpf:
            raw, js = spec.split(":", 1)
            img = open(raw, "rb").read()
            recs = kpf.load_records(js.split(","), exclude_prefixes=("kernel.identity",) if a.sepless else ("kernel.identity", "kernel.aks."))
            words = kpf.records_to_words(img, recs)
            anchor = kpf.segment_fileoff(img, "__TEXT_EXEC")
            if any(o < anchor for o, _, _ in words):
                anchor = 0          # patches before __TEXT_EXEC (e.g. __cstring): anchor on the Mach-O header
            images.append((img, words, anchor))
        start = slot
        while d[start - 4:start] == b"\0\0\0\0": start -= 4
        code_off = (start + 0x10) & ~0xF
        go = find_cmd_entry(d, "go", 0x100000, len(d) - 0x40)
        go = [e for e in go if u64(d, e + 0x20) >> 63 == 1]
        extra = []
        if len(go) == 1 and not a.keep_cmds:
            go_fn = u64(d, go[0] + 0x20) & 0xFFFFFFFF
            if u32(d, go_fn) == 0xD503237F:
                extra.append((go_fn, _layout.handler_size(d, go_fn)))
        rs = [e for e in find_cmd_entry(d, "rsepfirmware", 0x100000, len(d) - 0x40) if u64(d, e + 0x20) >> 63 == 1]
        if len(rs) == 1 and a.entry_hook and not a.keep_cmds:
            rs_fn = u64(d, rs[0] + 0x20) & 0xFFFFFFFF
            if u32(d, rs_fn) == 0xD503237F:
                extra.append((rs_fn, _layout.handler_size(d, rs_fn)))   # rsepfirmware body: unused in the jailbreak flow
                # the table entries stay: with their bodies used as caves, never send go/rsepfirmware (--keep-cmds)
        if a.sepless and a.entry_hook:
            sp = [e for e in find_cmd_entry(d, "setpicture", 0x100000, len(d) - 0x40) if u64(d, e + 0x20) >> 63 == 1]
            if len(sp) == 1:
                sp_fn = u64(d, sp[0] + 0x20) & 0xFFFFFFFF
                dt = [e for e in find_cmd_entry(d, "devicetree", 0x100000, len(d) - 0x40) if u64(d, e + 0x20) >> 63 == 1]
                end = (u64(d, dt[0] + 0x20) & 0xFFFFFFFF) if len(dt) == 1 else 0
                if u32(d, sp_fn) == 0xD503237F and sp_fn < end <= sp_fn + 0x400:
                    extra.append((sp_fn, end - sp_fn))   # setpicture body: unused in the jailbreak flow
                    log.append(f"cave: setpicture body 0x{sp_fn:x}+0x{end - sp_fn:x}")
        if a.entry_hook:
            regions = [[MEMBOOT_FN, MEMBOOT_FN + _layout.handler_size(d, MEMBOOT_FN)], [code_off, slot]] + [[o, o + n] for o, n in extra]
            imgs, slots = [], []
            for i, (img, words, anchor) in enumerate(images):
                rng = a.range[i] if i < len(a.range) else "0:0"
                if rng.startswith("slot"):           # e.g. slot0 = TXM, slot2 = SPTM
                    slots.append((img, words, anchor, int(rng[4:])))
                else:
                    lo, hi = (int(x, 16) for x in rng.split(":"))
                    imgs.append((img, words, anchor, lo, hi))
            # TXM/SPTM records use offsets from the image start (no anchor-relative rebasing)
            kpf.install_entry(d, log, imgs, find_all, adrp_add_refs, regions, a.entry_src)
            for img, words, anchor, idx in slots:
                kpf.install_slot(d, log, img, words, anchor, idx, find_all, adrp_add_refs, regions)
            if a.exc_hook:
                kpf.install_exc(d, log, find_all, adrp_add_refs, regions)
            if a.svc_copy:
                kpf.install_svc_handler(d, log)
            if a.clear_remote:
                for r in regions:
                    s = (r[0] + 15) & ~15
                    if s + 36 <= r[1]:
                        r[0] = s + 36; patch_local_boot(d, log, True, s); break
                else:
                    raise SystemExit("no space for clear-remote cave")
        else:
            used = kpf.install(d, log, images, find_all, adrp_add_refs, MEMBOOT_FN, code_off, slot, a.hook_src, extra)
            if a.clear_remote:
                patch_local_boot(d, log, True, (code_off + used + 0xF) & ~0xF)
    open(a.out, "wb").write(d)
    print("\n".join(log))

if __name__ == "__main__":
    main()
