# doublera1n: jailbreak your iPhone 11/SE2 (and iPad 9) by using a new data volume

> [!CAUTION]
> CURRENTLY SUPPORTS iOS: 27.0-27.2 ON MAIN OS

doublera1n runs the phone's own stock System volume (sealed, untouched) with a separated data volume, as `/private/var`. It is booted from pwned DFU (usbliter8) with a patched kernel/iBoot and comes with a rootless jailbreak.

Stock iOS still here. A normal reboot on jailbreak data volume send you to stock iOS, to boot into the jailbreak state again, put the phone into pwned DFU and run `boot.sh`.

This resolve 2 problems I faced while using CFW: storage (which dualboot eats a lot) and cfw (which reboot turns your device into recovery mode).

But this is not a great solution, since SEP is disable for 2nd data partition, you can't login into iCloud on this, but luckily, FairPlay still works, which means application works well.

<p align="center">
  <img src="demo.jpg" width="360" alt="iPhone 11 Pro on iOS 27.2 booted into 2nd Data: App Store signed in, Sileo and Filza on the home screen, windowed apps">
</p>

## Quick start
```
git clone https://github.com/34306/doublera1n.git
cd doublera1n
./boot.sh
```
That's it. Plug the iPhone in booted into iOS (its version is read automatically), then put it into pwned DFU when it asks. The first time `boot.sh` installs 2nd Data (it asks for pwned DFU once more for the first boot), every time after it just boots 2nd Data.

On Windows, `boot.cmd` boots an existing workspace and `install`/`remove`/`os2 install` run natively: the APFS images,
the patched daemons and their ad-hoc signatures are all produced in Python (see [Windows](#windows-experimental-native-apfs-and-daemon-signing)).

Updated stock iOS? Plug the iPhone in booted into the new iOS and run `./boot.sh`: 2nd Data is rebuilt for the new build and DataB (apps, data, jailbreak) is kept. *(developing feature, not device-tested yet)*

On first use it runs `./setup.sh` by itself, which installs the Homebrew tools (libimobiledevice, libirecovery, ldid, libusb, ipsw) and creates `.venv` from `requirements.txt`. `.venv/` is machine-local, run `./setup.sh` again any time to repair it (if needed).

Prefer a menu? `./dualboot.sh` (↑/↓ select, Enter run):

| Menu | What it does |
|---|---|
| Start | same as `./boot.sh`: installs 2nd Data the first time, boots it after |
| SSH into 2nd Data | `ssh root@` through iproxy (pinned to the phone's UDID) |
| Re-apply fixes | pushes every userland fix again over SSH (2nd Data running) |
| Remove 2nd Data | deletes DataB and our files in Preboot, back to a single stock OS |
| Dualboot: 2nd iOS | **developing feature**: another iOS 27.x on its own volumes, see below |
| More | pick the iOS version by hand, status / check the Mac, run `setup.sh` again |

> [!WARNING]
> When setting up 2nd Data, if the iPhone asks **iPhone Partially Set Up**, choose **Continue with Partial Setup**. Do NOT choose **Erase and Start Over**.

I also fixed a lot of problems such as Wifi did not auto connect when reboot, deep sleep panic the device, SEP-less panic stuff, etc. You can check patches i did in the repo as well.

## Dualboot: a 2nd iOS (developing feature)
> [!NOTE]
> **Developing feature.** The code is in, but it has not been booted on a device yet. Expect bugs.

Besides 2nd Data (stock System + DataB), you can add a second iOS 27.x build on its own volumes:
- `OS2System`: the system files of that build, `OS2Data`: its `/private/var`
- its cryptex content (dyld shared cache) in `Preboot:/Cryptexes/ob/os2/<build>`

Stock iOS and DataB are not touched, and a normal reboot still goes to stock iOS. 2nd Data has to be installed and running (the files are copied over SSH). You need about 22 GB free on the phone and about 30 GB on the Mac (IPSW + decrypted images).

```
./dualboot.py os2 install --build <build>   # 2nd Data running
./dualboot.py os2 boot                      # pwned DFU
./dualboot.py os2 remove                    # 2nd Data running
```
"Remove 2nd Data" refuses while a 2nd iOS is installed (both use the same folder in Preboot): remove the 2nd iOS first.

## Requirements
- A Mac (support both Apple silicon and Intel) with Homebrew. `setup.sh` installs libimobiledevice, libirecovery, ldid, libusb, [ipsw](https://github.com/blacktop/ipsw) and creates `.venv`. Windows runs the same build natively (APFS images, daemon patching and ad-hoc signing); see [Windows](#windows-experimental-native-apfs-and-daemon-signing).
- A usbliter8 board (RP2350) for pwned DFU. I'd recommend using the board i put the image below.
- A13: iPhone SE 2 (iPhone12,8, d79ap), iPad 9 Wi-Fi / Cellular (iPad12,1 j181ap / iPad12,2 j182ap). iPad 9 support is added but untested.
- Any iOS 27.x build of that device. 2nd Data always runs the build installed on the phone.
- `lzfse` on macOS, which `requirements.txt` pulls in: pyimg4 picks Apple's `apple_compress` there and it mangles
  decompression on Apple silicon, so `lib/img4compat.py` pins pyimg4's own LZFSE decoder before pyimg4 is imported.

## Windows (experimental: native APFS and daemon signing)

Booting, SSH, provisioning over SSH, `status`, `doctor`, `versions`, `select`, `profile`, `precheck`, `install`,
`rebuild`, `remove` and `os2 install` work on Windows 10/11. The APFS images the host creates - the setup ramdisk,
the `jbrd` boot ramdisk, and the rootfs/cryptex staging - are written or streamed by the pure-Python APFS layer
(`lib/apfs/`). Trust-cache CDHashes are read without `codesign` (`lib/macho.py`), and the patched daemons are
re-signed with `lib/codesign.py`, a pure-Python writer for the same ad-hoc signature `ldid -S` produces
(SHA-256 CodeDirectory, designated requirement, XML + DER entitlements). Nothing in the build needs macOS.

> [!WARNING]
> Windows support is implemented but has not been tested on a real iPhone yet. Treat it as experimental and keep
> macOS around. The rebuilt setup ramdisk and the real `mk_osbjb` output (OS B `.img4` set + 96 MiB `jbrd`) pass
> `fsck_apfs -n` and mount cleanly, but they still need to be booted on a device.

### Windows setup

1. Install 64-bit **Python 3.9 or newer** and tick "Add python.exe to PATH" ([python.org](https://www.python.org/downloads/windows/)).
2. Install [iTunes for Windows](https://www.apple.com/itunes/download/win64) (or the Apple Devices app) so **Apple Mobile Device Service** runs and the iPhone can pair. Unlock the iPhone and tap **Trust** when asked.
3. Install [ipsw](https://github.com/blacktop/ipsw):
   ```
   scoop bucket add blacktop https://github.com/blacktop/scoop-bucket.git
   scoop install blacktop/ipsw
   ```
   No Scoop? Download the Windows binary from the [releases page](https://github.com/blacktop/ipsw/releases) and put it on `PATH`.
4. Enable the **OpenSSH Client**: Settings > Apps > Optional features > Add a feature > OpenSSH Client. `ssh`, `scp` and `tar` must be on `PATH`.
5. Put the phone's **DFU** and **Recovery** USB interfaces on a plain WinUSB driver; libusb, `pymobiledevice3`
   (IRecv) and usbliter8 cannot use Apple's filtered drivers. Leave normal iOS mode on Apple's driver.
   - **DFU** (`05ac:1227`): use [Zadig](https://zadig.akeo.ie) (Options > List All Devices) and replace the
     driver with **WinUSB**.
   - **Recovery** (`05ac:1281`): Zadig does not list the composite parent. When the phone is in recovery
     (*Apple Mobile Device (Recovery Mode)*), run [fili](https://github.com/PyLuke73/fili) as Administrator
     and bind the parent (the entry with `-` in the IFACE column, no `&MI_`) to WinUSB:
     ```
     fili list
     fili install --vid 05AC --pid 1281 --instance "USB\VID_05AC&PID_1281\..." --driver winusb --yes
     ```
     `fili list` must then show `05AC:1281  -  ...  WinUSB` (not `usbccgp`); `fili restore` undoes it.
     If `install` stops with `!! no (healthy) Recovery device`, the phone is sitting in recovery: run this
     command and start `install` again - it resumes from the running iBEC without another pwn. (If the failed
     run had already uploaded firmware, iBoot has consumed it and the iBEC is not reusable: the next run
     waits for a fresh pwned DFU.)
6. Run `setup.cmd` (or `powershell -ExecutionPolicy Bypass -File .\setup.ps1`). It creates `.venv`, installs `pyimg4`, `pyusb`, `pymobiledevice3` and `pyserial`, and checks the prerequisites.

### Windows usage

```
boot.cmd                 boot 2nd Data (phone in pwned DFU)
dualboot.cmd             numbered menu: boot, SSH, provision, status, doctor, select, precheck, versions, 2nd iOS, install/update, remove, rebuild
dualboot.cmd status      run any CLI command directly
```
`boot.cmd` and `dualboot.cmd` create the virtualenv on first use, like `boot.sh` does on macOS.

The workspace lives in `%USERPROFILE%\dualboot-work`. The patched daemons are built from the stock rootfs that the
installer extracts from the filesystem DMG, then signed here. To reuse a set from another workspace (or supply one
without the rootfs) point `OSB_DAEMONS` at its `build/daemons` directory:
```
set OSB_DAEMONS=C:\Users\you\dualboot-work\<ecid>-<build>\build\daemons
```
The daemons are patched **per iOS build**: if stock iOS updates, the new build's rootfs is extracted and the daemons
rebuilt (`install` keeps DataB). `os2 install` reuses the 2nd Data workspace's daemons only when it stages the same
build; for a different 2nd iOS build let it extract that build's rootfs or point `OSB_DAEMONS` at daemons built for
that build.
Store the workspace elsewhere with:
```
set DUALBOOT_HOME=D:\dualboot-work
```

SSH is tunnelled with `pymobiledevice3 usbmux forward`; `iproxy` is not needed. `install`/`remove` read the rdsetup
result from the RP2350 UART when the board exposes the iPad's serial console (B4-style boards), or over the setup
ramdisk's own USB relay otherwise. The relay (`src/rdsetup_usbrelay.c`) is built into `payload/setup` and staged by
`mk_setuprd.py`; it turns the phone into a USB mux so the host can read rdsetup's output even on a Waveshare
RP2350-USB-A board, which only exposes the usbliter8 exploit console. The relay starts with the setup ramdisk, so a
failure before that (iBoot/kernel panic) still needs a UART-capable board to read. If Windows picks the wrong UART
port (or the board has no UART), the relay is used automatically:
```
set OSB_SERIAL=COM5
```
Set `DUALBOOT_NO_UART=1` on a board with no usable iPad UART: the host then never opens a COM port and relies on
the USB relay for the setup transcript (the device must still be in pwned DFU for the chain itself). Set
`OSB_NO_USB_RELAY=1` to force the old direct-rdsetup/UART-only ramdisk.

If `ssh` refuses the workspace key as "too open" (Windows ACLs from copying the folder), restrict it to your account: `icacls <workspace>\out\osb_ssh\id_ed25519 /inheritance:r /grant:r "%USERNAME%:R"`.

### Retrying a chain without a re-pwn

Every attempt used to cost a power cycle, a trip to DFU and a fresh usbliter8 pwn. It doesn't have to. `retry`
reads the phone's state first and sends only what that state is missing:

```
dualboot.py retry                  # probe, then run whatever the current state needs
dualboot.py retry --wait           # from stock Recovery: wait for pwned DFU, then run the chain
dualboot.py retry --jump           # bootx only, with the kernel/ramdisk the running iBEC already holds
dualboot.py retry --mode remove    # same, for the remove-mode setup ramdisk
```

| device state | what `retry` does | needs a pwn |
|---|---|---|
| pwned DFU | full chain, `[1]`-`[6]` | already pwned |
| our iBEC up, firmware already sent | `bootx` only - no upload | no |
| our iBEC up, firmware not sent | firmware stage `[3]`-`[6]` | no |
| stock Recovery | reads NVRAM `panic`/breadcrumbs, prints the DFU steps | no (to read) |
| Restore mode | the ramdisk is already running; points at the relay log | no |

`retry` always starts with that inspection; to audit the chain without a phone attached run it directly:

```
lib\chaincheck.py                  # or: python lib\chaincheck.py build\chain-stock
set DUALBOOT_STOCK_CHAIN=1         # cmd.exe; PowerShell: $env:DUALBOOT_STOCK_CHAIN="1"
```

macOS uses the same commands through its own launcher, which forwards CLI arguments exactly like `dualboot.cmd`:

```
./dualboot.sh audit --all          # no phone: both chains checked against the ticket
export DUALBOOT_STOCK_CHAIN=1      # PowerShell on Windows: $env:DUALBOOT_STOCK_CHAIN="1"
./dualboot.sh retry
```

A refused `bootx` leaves iBEC running, so it can be sent again immediately. Set
`DUALBOOT_RETRY_JUMPS=3` to re-send it automatically instead of stopping at the first refusal.

After `bootx` the chain now waits for the device to settle (`DUALBOOT_JUMP_WATCH`, 20 s) instead of sampling
USB once. The four outcomes mean different things:

| what the device becomes | meaning |
|---|---|
| nothing, USB stays down | jumped; the kernel has the CPU |
| `MODE Restore` | jumped and the restore ramdisk brought USB up |
| `MODE Recovery` | iBoot refused `bootx` and never jumped |
| `MODE DFU` | **the kernel died before it took over** (~1 s) and the SoC reset |

That last row used to look like a refusal. It is an early panic, and DFU has no iBoot, so `getenv` cannot answer
from there. The panic string is in NVRAM: power-cycle to Recovery (not DFU) and run `retry`, which prints it as
`NVRAM panic from the last run:`. `retry` also refuses to overwrite that evidence by default when it finds a
chain that jumped and left the device in DFU - `--now` sends anyway.

```powershell
$env:DUALBOOT_JUMP_WATCH = '60'     # longer settle window after bootx
```

`lib/chaincheck.py` audits the chain on disk **before** anything is sent: every IM4P tag must exist in the boot
manifest, every stock payload's SHA-384 must equal the ticket's DGST, `iBSS.raw` must be present. The fourccs we
rebuild on purpose (`ibec`, `ibss`, `rdsk`, `rtsc`, `rkrn`, `rdtr`, `trxm`) are reported as `patched` rather than
as mismatches. `retry` refuses to send a chain that would fail at `bootx` unless you pass `--force`.

A payload wrapped with a different boot nonce than the ticket is reported as a note, not a failure: the patched
iBoot skips the image4 nonce and digest checks, and the chain is wrapped with whichever ticket TSS signed. Use
`--strict-nonce` to see what a stock iBoot would do with the same chain.

`dualboot.cmd audit` / `./dualboot.sh audit` runs that check on **every** workspace that has a chain, with **no
device attached**, so a chain can be vetted on the MacBook before the iPad is even plugged in. `--all` covers both
`build/chain` and `build/chain-stock`; `--chain <name>` picks one; `--ecid` narrows to a single iPad when the work
directory holds more than one.

```
dualboot.cmd audit --all                 # or: python lib\chaincheck.py build\chain --strict-nonce
./dualboot.sh audit --all                # macOS
```

**The same-build arm.** A kernel that dies in the first second is often build skew, not a bad patch: the setup
chain deliberately borrows a still-signed build (`state.json: chain_build`) and that build's kernel, DeviceTree
and SEP boot a device running a different one. To rule out kernel/DeviceTree skew, build the chain with the
device's own kernel and DeviceTree, while every firmware payload stays on the signed chain's tree (only those
two payloads change hands; swapping the whole tree also swaps AOP/StaticTrustCache, whose digests no longer match
the borrowed ticket):

```powershell
dualboot.cmd parts --build 24B119                    # fetches iBSS/iBEC/kernel/DT/SEP/ramdisk/TXM/... of that build
$env:OSB_KERNEL_IPSW = "$env:USERPROFILE\dualboot-work\ipsw-parts\<the directory `parts` printed>"
python lib\mk_stockchain.py install                  # wraps them with the existing ticket
python lib\chaincheck.py build\chain-stock           # every payload still tagged + digest-checked
dualboot.cmd retry
```

The MacBook runs the identical four steps:

```bash
./dualboot.sh parts --build 24B119
export OSB_KERNEL_IPSW="$HOME/dualboot-work/ipsw-parts/<the directory it printed>"
./dualboot.sh audit
./dualboot.sh retry
```

`parts` prints the exact directory and the three follow-up commands, so nothing has to be guessed. It uses the
same `ipsw-parts/` cache `prepare_tickets` does, so the second byte fetched is the first byte reused. A build that
is not on ipsw.me or AppleDB takes `--ipsw <URL>`.

**Naming an arm.** `mk_stockchain.py` leaves each experiment beside the last one (`chain-stock-whole24B119`,
`chain-stock-aop24B119`, ...). `DUALBOOT_CHAIN` boots one by name or path without rebuilding:

```powershell
$env:DUALBOOT_CHAIN = 'chain-stock-whole24B119'
dualboot.cmd retry
```

```bash
DUALBOOT_CHAIN=chain-stock-whole24B119 ./dualboot.sh retry
```

`retry`'s audit prints such a payload as `foreign` - a stock payload hashed from another build. Our iBEC has the
DGST/BNCH compares patched out, so it boots; the row exists so a chain that only a stock iBoot would refuse is
never mistaken for a stock chain. When the chain's iBEC is *not* ours, the same mismatch is a FAIL.

Change one variable per run. `retry` prints `chain build` next to `device build` so a run can never be mistaken
for the other arm.

After a failed jump, the kernel's last panic is still in NVRAM and `retry` prints it as `NVRAM panic from the last
run:` - it survives a power cycle and is readable in stock Recovery, so a panic does not need a second pwn to
diagnose.

### Still untested on Windows

There is no macOS-only step left, but the native path has not booted a real iPhone yet. On Windows the rebuilt setup
ramdisk, the whole OS B set (`mk_osb.py` + `mk_osbjb.py`: 15 `.img4` files) and the real 96 MiB `jbrd` were generated
natively; on macOS the rampdisks pass `fsck_apfs -n`, attach read-only and match their staging trees byte for byte
(`jbrd` trust cache: 3538 entries incl. the six patched daemons), and the daemon signer reproduces `ldid`'s signatures
byte for byte (`payload/setup/rdsetup`, the `payload/device` dylibs). The real 16 MiB App cryptex also reads natively:
all 1308 entries and all 1155 files match the macOS mount, including the 869 LZBITMAP-compressed files. A device boot
and the System cryptex (2.4 GB AEA) are still to be tested.

## Untested iOS version

Every patch site is found again in the IPSW of the build you pick. If Apple changes a patched function too much, wait for me until I update and support it. Only iPhone 11 Pro on 27.2 (24B119) has booted so far, Issues, PR are welcome if it broken for you.

**Pre-check** (`lib/precheck.py`) runs before anything touches the phone: it pulls only BuildManifest, kernelcache, TXM, iBSS, iBEC and DeviceTree (~70 MB) with `ipsw extract --remote`, builds the profile, applies every patch and checks TSS. Release builds come from ipsw.me, betas and RCs from AppleDB. If your build is on neither, give the IPSW yourself (file or URL).

```
./dualboot.py versions                                   # local profiles + Apple's builds
./dualboot.py select --auto                              # read the build from the iPhone (USB)
./dualboot.py select --build 24B5110a                    # any build, betas included
./dualboot.py precheck --build <build> --ipsw <file|URL> # an IPSW you fetched yourself
```

TSS: if Apple doesn't sign the build anymore (old builds, betas), the newest signed build's ticket is used for the setup chain, the patched iBoot doesn't check AP images. Once installed, 2nd Data uses the ticket installed on the phone (read over the setup UART or its USB relay), so either a UART-capable board or the relay works:

![B4 PICO DFU board (RP2350, Lightning plug + USB-C): pwned DFU and UART over the Lightning port](pico_uart.jpg)

## How to PWN iPad 9th?

Open the patch.c file in the usbliter source code of t8030_shellcode and add the patches, then recompile

   ```
    SET32(ROM_NEW_PA + 0x763C, NOP);
    SET32(ROM_NEW_PA + 0x7644, 0x52800008); // mov w8, #0
    SET32(ROM_NEW_PA + 0x766C, NOP);
    SET32(ROM_NEW_PA + 0x795C, NOP);
   ```



## Credits
- [usbliter8-fun by wh1te4ever](https://github.com/wh1te4ever/usbliter8-fun)
- [usbliter8]() (got deleted)
- [Liter8 by Xplo8E](https://github.com/Xplo8E/Liter8)
- [lycorine by hrtowii](https://github.com/hrtowii/lycorine-public)

## License
doublera1n is MIT, see [LICENSE](LICENSE). Some parts keep their own license.
