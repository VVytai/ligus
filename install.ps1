# Ligus CLI installer for Windows (x64).
#
#   powershell -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/langstroth-ai/ligus/main/install.ps1 | iex"
#
# Downloads ligus-x86_64-pc-windows-msvc.zip from the latest GitHub Release,
# checks it against the release's SHA-256 file (the .zip.sha256 next to it),
# unpacks ligus.exe and adds the install directory to your user PATH.
# Override with environment variables:
#   LIGUS_VERSION      release tag to install, v0.6.0 or 0.6.0 (default: latest)
#   LIGUS_INSTALL_DIR  install directory (default: %LOCALAPPDATA%\Programs\ligus\bin)
#   LIGUS_NO_PATH      set to 1 to leave your PATH alone
#
# Agent turns that run local programs do not run on Windows (there is no
# agent sandbox there); run `ligus worker` or `ligus serve` on a macOS or
# Linux box. Setup, admin, gateways, secrets and devices commands work.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Repo = 'langstroth-ai/ligus'
$Target = 'x86_64-pc-windows-msvc'
$Asset = "ligus-$Target.zip"

# throw, not exit: under `irm | iex` an exit would close the person's shell.
function Fail($msg) { throw "ligus: $msg" }

$arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
if ($arch -ne 'AMD64' -and $arch -ne 'ARM64') {
    Fail "unsupported architecture $arch; build from source: cargo install --path crates/ligus-cli"
}
# ARM64 Windows runs the x64 build under emulation.

$version = if ($env:LIGUS_VERSION) { $env:LIGUS_VERSION } else { 'latest' }
if ($version -ne 'latest') {
    if ($version -match '^[0-9]') { $version = "v$version" }
    if ($version -notmatch '^v[0-9][0-9A-Za-z.-]*$') {
        Fail "LIGUS_VERSION must be latest or a release like v0.6.0, not '$($env:LIGUS_VERSION)'"
    }
    $base = "https://github.com/$Repo/releases/download/$version"
} else {
    $base = "https://github.com/$Repo/releases/latest/download"
}

$dir = if ($env:LIGUS_INSTALL_DIR) { $env:LIGUS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\ligus\bin' }
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ligus-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $zip = Join-Path $tmp $Asset
    $sum = Join-Path $tmp "$Asset.sha256"
    Write-Host "ligus: downloading $Asset ($version)..."
    try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$Asset" -OutFile $zip }
    catch { Fail "download failed from $base/$Asset" }
    try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$Asset.sha256" -OutFile $sum }
    catch { Fail "no checksum file at $base/$Asset.sha256; not installing" }

    $want = ((Get-Content -Raw $sum).Trim() -split '\s+')[0].ToLowerInvariant()
    $got = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
    if (-not $want -or $want -ne $got) {
        Fail "checksum mismatch for $Asset (expected $want, got $got); not installing"
    }

    $unpacked = Join-Path $tmp 'unpacked'
    Expand-Archive -Path $zip -DestinationPath $unpacked -Force
    $exe = Join-Path $unpacked 'ligus.exe'
    if (-not (Test-Path $exe)) { Fail "$Asset holds no ligus.exe; not installing" }
    Copy-Item -Force $exe (Join-Path $dir 'ligus.exe')
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

Write-Host "ligus: installed to $(Join-Path $dir 'ligus.exe')"
if ($env:LIGUS_NO_PATH -ne '1') {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($userPath -split ';' | Where-Object { $_ })
    if ($parts -notcontains $dir) {
        [Environment]::SetEnvironmentVariable('Path', (($parts + $dir) -join ';'), 'User')
        Write-Host "ligus: added $dir to your user PATH; open a new terminal to use it"
    }
    if (($env:Path -split ';') -notcontains $dir) { $env:Path = "$env:Path;$dir" }
}
Write-Host "ligus: run 'ligus --help' to get started."
