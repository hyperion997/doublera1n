# Session checkpoint — native Windows APFS support

> Local handoff note only. Do not commit this file.

## Objective
Add native Windows APFS support so `install`, `rebuild`, `remove` and `os2 install` no longer require macOS.
Current focus: the native rootfs/cryptex staging, Windows command flows, the pure-Python daemon signer and the real
`jbrd`/OS B build are finished; only device validation remains.

## Requirements and decisions
- Pure Python, MIT-licensed, Python 3.9+; keep the macOS `hdiutil`/`codesign` paths unchanged.
- Only two host-side APFS write targets: the setup ramdisk (`mk_setuprd.py`) and `jbrd` (`mk_osbjb.py`). No general
  read-write driver and no UDIF writer. Rootfs/cryptex DMGs stay read-only; `DataB`/`OS2System`/`OS2Data` are made
  on-device by `rdsetup`/`os2vol`.
- Rebuild ramdisks from the APFS tree (no B-tree edits in place) and stream metadata from the `Volume` instead of a
  Windows temp directory.
- Preserve modes, times and xattrs when creating `jbrd`; on Windows the executable bits come from an explicit path
  policy because git does not keep them.
- `mkdaemon.py` signs natively on every host through `lib/codesign.py` (chosen over bundling/requiring `ldid`).
  `OSB_DAEMONS` remains an override to reuse a prebuilt daemon set.
- Writer emits a single static checkpoint (xid 1), case-sensitive/unhashed drec keys (`incompatible_features=0`),
  4096-byte blocks, no snapshots and no hardlink dedup in the image (tar streaming still dedups hardlinks).

## Work state
### Completed
- `lib/apfs/reader.py`: checkpoints, container/volume object maps, snapshots, catalog, decmpfs, `open_inode`,
  `_ExtentReader`, `extract`, and `write_tar` (`paths`/`excludes`/`strip`, PAX, lazy extents, FIFO/CHR/BLK,
  hardlink dedup). `strip` now drops ancestors too, i.e. `tar -C <dir>` semantics.
- `lib/apfs/writer.py`: pure-Python writer plus `entry_from_volume`/`entry_from_directory`; round-trips through the
  reader and structurally matches the Go `empty96.apfs`/`pop128.apfs` fixtures (only the intentional volume
  incompat flag and `last_mod_time` differ).
- `lib/apfs/stage.py`: `open_volume`, `stream_image`, `extract_tree`, manifest read/write/restage
  (`stream_directory`), `apparent_kb`, `list_directory`, `read_file`, `read_files`.
- `lib/macho.py`: native Mach-O CDHash extraction (arm64e, then arm64, then first slice).
- `lib/mk_setuprd.py`: native whole-container rebuild, exact block count and volume name/UUID/role preserved;
  trust cache v1; strips decmpfs from the replaced `restored_external` only.
- `lib/mk_osbjb.py`: native 96 MiB `jbrd` container, trust cache v2, `OSB_OS2` cryptex trust caches.
- `dualboot.py`: `IS_MACOS` import, `apfs`/`apfs_stage` imports, `apfs_source`, `native_stream` (SSH tar), `_image_rel`;
  `prepare_rootfs` split into macOS and `_prepare_rootfs_native` (keeps the DMG, extracts xpc + stock daemons, records
  `rootfs_dmg`, never moves a caller-supplied image).
- `install_system_apps`/`refresh_system_apps` stream from the image through `native_stream`; `_os2_native_steps` and a
  native `stage_os2` branch (excludes/paths/strip, build check, `apparent_kb`).
- Daemons: `DAEMON_FILES`, `_import_daemons` (`OSB_DAEMONS`), `check_daemons` preflight, `ensure_daemons`.
  `cmd_install` preflights on Windows before any boot; `cmd_os2_install` preflights before decrypting the images and
  reuses the base workspace's daemons for the same build.
- Windows command audit: `require_macos` removed (dead), `cmd_ssh` workspace lookup uses `os.path.basename` (the
  `d.split('/')` broke on Windows paths), `cmd_provision` says "checking" instead of "building" daemons on Windows.
- README Windows section and `dualboot.cmd` menu text; daemon-per-build guidance added.
- Tests: 83 passing, 1 skipped (`codesign`-dependent). Coverage includes APFS/DMG decoders, writer, reader, staging,
  Mach-O/CDHash, mk_setuprd rewrite, and dualboot helpers (`_staged_apps`, `_image_rel`, `_os2_native_steps`,
  daemon import/preflight, `RootfsNative`, `NativeStream`).
- macOS validation (macOS 27.2.1, Apple fsck 2332.120.31.100.1):
  - the rebuilt `setuprd-install.img4` ramdisk (`native.raw`, 59904 blocks) passes `fsck_apfs -n`, attaches
    read-only, and mounts to the same 2028 entries as the `hdiutil` reference with 0 files differing;
  - the real `mk_osbjb` output was built entirely on Windows from the Mac's 24B119 workspace (`mk_osb.py` +
    `mk_osbjb.py`): the 96 MiB `jbrd` (`jbrd2.dmg`) passes `fsck_apfs -n`, attaches read-only, and mounts with all
    25 staged files byte-identical to `build/jbrd/root2`; the `rtsc` v2 cache (3538 entries) contains the six patched
    daemons'/dyld's CDHashes, and all 15 `.img4` outputs parse with their APTicket.
  - Remaining diffs are intentional: `incompat` 0 vs 8, mtimes on the 4 paths we create/replace, and
    `com.apple.provenance` on the 3 `hdiutil`-created paths.
- Fixed a real fsck failure: the volume superblock was stamped with its physical block address as `o_oid` instead of
  the virtual volume oid published by the container object map. The reader ignored `o_oid`, so only Apple's fsck
  caught it; `tests/test_apfs.py::Writer.test_volume_superblock_uses_virtual_oid` now covers it.
- `lib/codesign.py`: pure-Python thin/fat ad-hoc Mach-O signer that writes what Procursus `ldid -S` writes
  (CodeDirectory v0x20400, SHA-256, 4 KiB pages, designated requirement, XML slot 5 + DER slot 7, special hashes in
  reverse-slot order, updated `LC_CODE_SIGNATURE`/`__LINKEDIT` in place). Supports ldid's `-Cadhoc` CodeDirectory
  flag (0x2). It reuses the old signature's `dataoff` (and `LC_SYMTAB` end) as `codeLimit`, so `insert_dylib.py`
  output keeps its layout.
- `lib/mkdaemon.py`: signs with `codesign.py`, reads the CDHash with `macho.cdhash()`, and decodes DER-only stock
  entitlements with `codesign.decode_der_entitlements()`. `codesign` is only a last-resort reader; `ldid` is gone.
  `sig_blobs()` now uses `macho.select_slice()`, so fat daemons use the arm64e slice.
- `dualboot.py`: `check_daemons`/`ensure_daemons` build the patched daemons whenever the stock rootfs is present on
  any host; the Windows preflight no longer demands a Mac workspace, and the Mac-only messages were updated.
- End-to-end on Windows: `mkdaemon.py` built all six daemons (`ctkd`, `coreauthd`, `commcenter`, `securityd`,
  `lockdownd`, `mobileactivationd`) from the Mac's `j181ap-24B119` rootfs. Patchfinder resolved 2/1/3/0/0/5 records
  on Windows, lockdownd got its extra entitlement, and the two weak-dylib insertions worked. macOS 27.2.1
  `codesign -dvvv` parsed every result, reporting the same identifier and CDHash that `macho.cdhash()` computed
  (`ctkd 27d224e4...`, `coreauthd ec53ffb6...`, `commcenter 4e549962...`, `securityd f98700fb...`,
  `lockdownd 5ada1d7a...`, `mobileactivationd 0bc3772d...`) and 23-222 entitlement keys each.
- A `payload/setup/rdsetup` copy with an inserted weak dylib and one patched byte also signed correctly (CDHash
  `0f51c513...`, new `LC_LOAD_WEAK_DYLIB` present).
- Tests: `tests/test_codesign.py` covers synthetic thin/fat images (layout, page hashes, reverse-special slots,
  `__info_plist` slot, empty entitlements, adhoc flag, file signing, bad input, DER round-trip/sorting) and
  byte-for-byte reproduction of real `ldid` signatures: `payload/setup/rdsetup` (flags 0), the fat
  `payload/device/obfdr.dylib` (`-Cadhoc`, flags 2) and `payload/boot/obhook.dylib`; it also decodes the real DER
  entitlements in `rdsetup` and compares them with its XML slot. 98 tests, 2 skipped (both need macOS `codesign`).
- Real App cryptex reader fixes (16 MiB `app.dmg`, macOS 24B119):
  - sealed trees (`BTNODE_HASHED`) store child pointers relative to the root oid; `btree.Tree` now adds
    `root_oid` before the object-map lookup, and `BTNODE_NOHEADER` nodes are handled. `tests/test_apfs.py::SealedTree`
    covers both sealed and plain child-pointer resolution.
  - `j_file_extent_val` is 16 bytes on unencrypted volumes (no `crypto_id`); `structs.parse_file_extent_val` now
    accepts both sizes. This previously disabled the whole extent tree on unencrypted cryptexes.
  - `lib/apfs/lzbitmap.py`: pure-Python LZBITMAP decoder (MIT port of Corellium's libzbitmap) for decmpfs types
    13/14. 869 of the App cryptex's 1155 files are type 14; all now decode.
  - macOS cross-check: the reader walks the same 1308 entries and all 1155 files are SHA-256 identical;
    `stage.read_file`/`list_directory`/`apparent_kb` work on the image. 107 tests, 2 skipped (macOS `codesign`).
- Hardening after an independent LZBITMAP review (`60c3356`): repetition counts are capped at the format's
  uint16 limit, each chunk is rejected before expanding past the expected output, and decmpfs resource-fork
  tables are validated before allocating the declared size. 110 tests, 2 skipped.
- T8030/A13 23F84 support (`9565013`), ported from the guarded release:
  - `lib/patchfinder/kernel_cm_signatures.py` + `core.py`: the `ios2652-23F84-j181ap` credential-manager family
    and resolver profile (118 `kernel-boot-jit` records; Valeria is a documented omission).
  - `lib/kpatchfind.py`: the mount-union predecessor check is now only a tie-breaker. 23F84 has two candidates
    and picks the guarded one; 24B119's real site has no predecessor but is the only candidate.
  - `lib/kpf.py`/`patch_iboot.py`: 23F84's iBoot header is at `0x300/0x318` and its banner at `0x280`; both
    offsets are accepted alongside the 27.x ones.
  - TXM/SPTM are optional when a manifest has neither: empty TXM record files, skipped patch/sign/upload steps,
    and precheck record checks skipped with a notice.
  - Validation: a fresh 23F84 profile matches the guarded reference exactly (parsed JSON/plist, all 118
    boot-jit records); 24B119 regenerates byte-identically to the checked-in profile; precheck passes 10/10 on
    both (23F84 borrows the 24B119 APTicket for the setup chain).
- UART boot diagnostics (`4dc1860`): panic/AMFI markers abort a stalled wait, the failing block and last lines
  are printed, the full log path is reported, and `boot_chain.py` runs while the port is drained. Serial is
  closed between the setup and first boot so the port can be reopened. 120 tests, 2 skipped (macOS `codesign`).

### Blocked / known limitations
- The setup ramdisk and the real `mk_osbjb` `jbrd` both pass Apple `fsck_apfs -n`/attach, but no native image has
  been booted on a device yet (the OS B images/trust cache have not been through iBoot/AMFI).
- Daemons are patched per iOS build, so a new stock build needs its rootfs extracted (or an `OSB_DAEMONS` set).
- Real daemons are signed and parsable on the host; a signed daemon has not been loaded through a device trust
  cache/AMFI yet (device boot still untested).
- Native OS2 staging assumes each cryptex DMG holds exactly one APFS volume.
- The App cryptex (16 MiB) reads natively; the System cryptex AEA (2.4 GB) still needs its network key, so the
  full `os2 install` path has not been re-run against both real cryptexes.
- `os2-stage.sh`/`os2vol` behaviour on the phone is unchanged (macOS and Windows send the same scripts).
- The latest iPad attempts fail before boot in usbliter8 (`cannot re-discover the device after the exploit`);
  an earlier v2.0 run succeeded. Until pwn works again, no new panic text can be captured.

## Next steps
1. Retry the iPad install with the new panic logging; capture the actual panic/UART text and failing stage
   (setup ramdisk vs first OS B boot).
2. Boot the rebuilt setup ramdisk / `jbrd` on a device and confirm `amfi` accepts the signed daemons' trust-cache
   entries (everything host-side is now validated).
3. Test `install`/`rebuild`/`remove`/`os2 install` end to end on a real Windows host.
4. Re-check `os2 install` against the real System cryptex once the AEA key is available.

## Relevant files
- `dualboot.py`: native staging, daemon preflight, OS2 native branch, command flows, UART panic watch.
- `lib/apfs/`: `reader.py`, `writer.py`, `stage.py`, `dmg.py`, `decmpfs.py`, `lzvn.py`, `lzfse.py`, `lzbitmap.py`,
  `util.py`.
- `lib/macho.py`, `lib/codesign.py` (ad-hoc signer), `lib/mkdaemon.py`, `lib/mk_setuprd.py`, `lib/mk_osbjb.py`,
  `lib/common.py` (`IS_WINDOWS`/`IS_MACOS`, serial, panic markers), `lib/kpatchfind.py`, `lib/kpf.py`,
  `lib/patchfinder/`.
- `tests/test_apfs.py`, `tests/test_dualboot.py`, `tests/test_macho.py`, `tests/test_mk_setuprd.py`,
  `tests/test_codesign.py`, `tests/test_kpatchfind.py`, `tests/test_boot_diag.py`.
- `README.md`: Windows support and remaining blockers.

## Environment / caution
- Work is committed on `main` as `382941a` (native APFS/signing), `3cbfac3` (hardening/cleanup), `60c3356`
  (LZBITMAP/decmpfs bounds), `9565013` (23F84 T8030/A13 support) and `4dc1860` (UART boot diagnostics); this
  note is the only untracked file and must stay out of git. Tests: 120 passing, 2 skipped (macOS `codesign`).
- Test command: `python -m unittest discover -s tests` (pytest is not installed).
- `pyimg4 0.8.9` is installed in `C:\Python315\python.exe`; Windows has bsdtar 3.8.9 and OpenSSH 9.5p2.
- Go writer blueprint: `C:\Users\Andrew\go\pkg\mod\github.com\deploymenttheory\go-apfs-v2@v0.18.0\pkg\apfswrite`
  (MIT; `mkapfs` is GPL and only a reference).
- This note is intentionally local and should not be committed.
