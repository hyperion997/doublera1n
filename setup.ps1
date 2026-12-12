$ErrorActionPreference = 'Stop'
# PowerShell 7.3+ turns native-command stderr into terminating errors under 'Stop'; pip/scoop/python all
# write progress or warnings there. Keep native exit codes authoritative.
$PSNativeCommandUseErrorActionPreference = $false
Set-Location $PSScriptRoot

$script:ANSI = $false
try {
    if (-not [Console]::IsOutputRedirected) {
        Add-Type -Namespace Win32 -Name NativeConsole -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int nStdHandle);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
'@
        $h = [Win32.NativeConsole]::GetStdHandle(-11)
        $m = 0
        if ([Win32.NativeConsole]::GetConsoleMode($h, [ref]$m)) {
            if ([Win32.NativeConsole]::SetConsoleMode($h, $m -bor 0x0004)) { $script:ANSI = $true }
        }
    }
} catch { }
if ($script:ANSI) {
    $E = [char]27
    $G = "$E[1;32m"; $Y = "$E[1;33m"; $R = "$E[1;31m"; $C = "$E[1;36m"; $N = "$E[0m"
} else {
    $G = ''; $Y = ''; $R = ''; $C = ''; $N = ''
}
function Step([string]$m) { Write-Host "$C==>$N $m" }
function Fail([string]$m) { Write-Host "$R x $m$N"; exit 1 }

if ($env:OS -ne 'Windows_NT') { Fail 'Windows only' }

Step 'Python (3.9 or newer)'
$py = $null
$found = @()
foreach ($c in @('python', 'python3', 'py')) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if (-not $cmd) { continue }
    try {
        & $cmd.Source -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) { $py = $cmd.Source; break }
        $v = & $cmd.Source -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($v) { $found += "$($cmd.Source) ($v)" }
    } catch { }
}
if (-not $py) {
    $detail = if ($found.Count) { " - found: $($found -join ', ')" } else { '' }
    Fail "Python 3.9+ is required$detail. Install it from https://www.python.org/downloads/windows/ (tick 'Add python.exe to PATH')"
}
Write-Host "   $(& $py --version)"

$vpy = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (Test-Path $vpy) {
    & $vpy -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" 2>$null
    if ($LASTEXITCODE) {
        Step 'Existing .venv uses Python older than 3.9 - recreating it'
        Remove-Item -Recurse -Force '.venv'
    }
}
if (-not (Test-Path $vpy)) {
    Step 'Creating .venv'
    & $py -m venv .venv
    if ($LASTEXITCODE) { Fail 'could not create .venv' }
}
& $vpy -m pip install -q --upgrade pip
& $vpy -m pip install -q -r requirements.txt
if ($LASTEXITCODE) { Fail 'pip install -r requirements.txt failed' }
Write-Host "   $G OK $N $(& $vpy --version) + $((Get-Content requirements.txt) -join ' ')"

$missing = @()
Step 'ipsw (blacktop)'
if (-not (Get-Command ipsw -ErrorAction SilentlyContinue)) {
    if (Get-Command scoop -ErrorAction SilentlyContinue) {
        if (-not (scoop bucket list 2>$null | Select-String -SimpleMatch 'blacktop' -Quiet)) {
            Step 'Adding the blacktop Scoop bucket'
            scoop bucket add blacktop https://github.com/blacktop/scoop-bucket.git
        }
        Step 'Installing ipsw with Scoop'
        scoop install blacktop/ipsw
        if ($LASTEXITCODE -or -not (Get-Command ipsw -ErrorAction SilentlyContinue)) {
            $missing += 'ipsw  (scoop bucket add blacktop https://github.com/blacktop/scoop-bucket.git; scoop install blacktop/ipsw, or https://github.com/blacktop/ipsw/releases)'
        }
    } else {
        $missing += 'ipsw  (install Scoop, then: scoop bucket add blacktop https://github.com/blacktop/scoop-bucket.git; scoop install blacktop/ipsw - or use https://github.com/blacktop/ipsw/releases)'
    }
}

Step 'OpenSSH client + tar'
foreach ($t in @('ssh', 'scp', 'ssh-keygen', 'tar')) {
    if (-not (Get-Command $t -ErrorAction SilentlyContinue)) {
        $missing += "$t  (Settings > Apps > Optional features > OpenSSH Client; tar ships with Windows 10/11)"
    }
}

Step 'Apple Mobile Device Service (iTunes)'
if (-not (Get-Service 'Apple Mobile Device Service' -ErrorAction SilentlyContinue)) {
    $missing += 'iTunes for Windows (https://www.apple.com/itunes/download/win64) - provides Apple Mobile Device Service'
}

Step 'libusb / WinUSB (DFU + Recovery)'
& $vpy -c "import usb.core; usb.core.find()" >$null 2>&1
if ($LASTEXITCODE) {
    $missing += 'libusb/WinUSB: install libusb and bind the iPhone DFU/Recovery devices to WinUSB with Zadig (see README)'
}
if (-not (Test-Path (Join-Path $PSScriptRoot 'tools\usbliter8ctl'))) {
    $missing += 'tools\usbliter8ctl is missing from this checkout (needed for pwned DFU)'
}

if ($missing.Count) {
    Write-Host ''
    Write-Host "${Y}Still missing:${N}"
    foreach ($m in $missing) { Write-Host "     - $m" }
    Write-Host 'Install them, reconnect the iPhone, then run setup.cmd again.'
    exit 1
}

Step 'Check'
& $vpy dualboot.py doctor
if ($LASTEXITCODE) { Fail 'doctor found problems (see above)' }
Write-Host "${G}Done. Run .\dualboot.cmd for the menu, or .\boot.cmd to boot 2nd Data.${N}"
