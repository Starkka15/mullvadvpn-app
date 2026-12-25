<#
  Builds Mullvad VPN for Windows 10 Mobile (ARM) and packs it as MullvadVpn_ARM.appx next to
  the solution:

    1. the WireGuard core, native\mullvad_tun, for Rust's thumbv7a-uwp-windows-msvc target
       (tier 3: needs the nightly toolchain with rust-src, and builds the standard library);
    2. the app and its VPN plug-in with MSBuild and .NET Native, which also packs them;
    3. the signature, with a self-signed certificate (CN=Starkka15, the package's
       Publisher) that is made on first use and kept out of the repository.

    .\tools\build.ps1              # everything
    .\tools\build.ps1 -SkipNative  # reuse the DLL from the last build
#>
param(
    [switch]$SkipNative,
    [string]$SdkVersion = '10.0.22621.0'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$kits = "${env:ProgramFiles(x86)}\Windows Kits\10"
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -property installationPath
if (-not $vs) { throw 'Visual Studio was not found.' }

if (-not $SkipNative) {
    # The linker needs the ARM "store" libraries of MSVC and of a Windows SDK that still has
    # 32-bit ARM ones (22621 is the last).
    $msvc = Get-ChildItem "$vs\VC\Tools\MSVC" | Where-Object { Test-Path "$($_.FullName)\lib\arm\store" } |
        Sort-Object Name | Select-Object -Last 1
    if (-not $msvc) { throw 'The MSVC ARM (UWP) build tools are not installed.' }
    $arm = "$($msvc.FullName)\lib\arm"
    $sdk = "$kits\Lib\$SdkVersion"
    if (-not (Test-Path "$sdk\um\arm")) { throw "Windows SDK $SdkVersion has no ARM libraries." }
    $env:LIB = "$arm\store;$arm;$sdk\um\arm;$sdk\ucrt\arm"
    Push-Location "$root\native\mullvad_tun"
    try {
        & cargo +nightly build --release -Z build-std=std,panic_abort --target thumbv7a-uwp-windows-msvc
        if ($LASTEXITCODE -ne 0) { throw 'The native build failed.' }
    } finally {
        Pop-Location
        Remove-Item Env:LIB
    }
}

$msbuild = "$vs\MSBuild\Current\Bin\MSBuild.exe"
& $msbuild "$root\MullvadVpn.sln" /restore /nologo /v:minimal /nr:false /p:Configuration=Release /p:Platform=ARM `
    /p:AppxBundle=Never /p:AppxPackageSigningEnabled=false
if ($LASTEXITCODE -ne 0) { throw 'The build failed.' }

# MSBuild's package is unsigned; sign a copy next to the solution, with the framework
# packages the phone needs beside it (Dependencies\arm is where the deploy script looks).
$built = Get-ChildItem "$root\src\MullvadVpn\AppPackages" -Recurse -Filter 'MullvadVpn_*_ARM.appx' |
    Sort-Object LastWriteTime | Select-Object -Last 1
if (-not $built) { throw 'MSBuild produced no package.' }

$tools = Get-ChildItem "$kits\bin" -Directory | Where-Object { Test-Path "$($_.FullName)\x64\signtool.exe" } |
    Sort-Object Name | Select-Object -Last 1
$signtool = "$($tools.FullName)\x64\signtool.exe"

$pfx = "$root\src\MullvadVpn\MullvadVpn_TemporaryKey.pfx"
$pfxPassword = if ($env:MULLVADVPN_PFX_PASSWORD) { $env:MULLVADVPN_PFX_PASSWORD } else { 'DevOnly' }
if (-not (Test-Path $pfx)) {
    Write-Host 'Creating a self-signed certificate (CN=Starkka15)...'
    $cert = New-SelfSignedCertificate -Type Custom -Subject 'CN=Starkka15' -KeyUsage DigitalSignature `
        -FriendlyName 'Mullvad VPN W10M Dev' -CertStoreLocation 'Cert:\CurrentUser\My' `
        -NotAfter (Get-Date).AddYears(10) `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
    Export-PfxCertificate -Cert $cert -FilePath $pfx `
        -Password (ConvertTo-SecureString -String $pfxPassword -Force -AsPlainText) | Out-Null
}

$appx = "$root\MullvadVpn_ARM.appx"
Copy-Item $built.FullName $appx -Force
$dependencies = "$root\Dependencies\arm"
New-Item $dependencies -ItemType Directory -Force | Out-Null
Copy-Item "$($built.DirectoryName)\Dependencies\ARM\*.appx" $dependencies -Force

& $signtool sign /fd SHA256 /f $pfx /p $pfxPassword $appx | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'SignTool failed.' }
Write-Host "Package: $appx"
