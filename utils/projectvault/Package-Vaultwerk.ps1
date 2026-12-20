# SPDX-License-Identifier: GPL-3.0-only
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$QtRoot,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    # Folder with the MSVC runtime DLLs (VC\Redist\MSVC\<version>\x64\Microsoft.VC*.CRT), shipped app-local.
    [string]$CrtDirectory,
    # Inno Setup compiler; when given, a setup executable is built next to the ZIP.
    [string]$InnoCompiler,
    # Release notes (plain text). When given, the setup is signed for the updater: you type the passphrase.
    [string]$NotesFile,
    [string]$SigningKey = (Join-Path $env:USERPROFILE 'Vaultwerk-keys\vaultwerk-update.vwkey'),
    # A setup whose updater is switched off (no public key compiled in) is otherwise refused.
    [switch]$AllowNoUpdater
)

$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$source = (Resolve-Path -LiteralPath $BuildDirectory).Path
$qt = (Resolve-Path -LiteralPath $QtRoot).Path
if (!$Version) {
    if ($InnoCompiler) { throw 'A setup executable needs -Version.' }
    $Version = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + (Get-Random -Minimum 1000 -Maximum 9999)
}
if ($NotesFile -and !$InnoCompiler) { throw 'Signing needs -InnoCompiler.' }
if ($InnoCompiler) {
    # The version and public key the build carries, so that a release can never disagree with its manifest.
    $info = & (Join-Path $PSScriptRoot 'Invoke-ReleaseTool.ps1') -BuildDirectory $source -QtRoot $qt -ToolArguments 'info'
    if ("version $Version" -notin $info) { throw "The build is not version $Version. Set VAULTWERK_VERSION and rebuild." }
    if (!($info -match '^publickey [0-9a-f]{64}$') -and !$AllowNoUpdater) {
        throw 'No update key is compiled in. Run New-VaultwerkUpdateKey.ps1 and rebuild, or pass -AllowNoUpdater.'
    }
}
$root = New-Item -ItemType Directory -Path $OutputDirectory -Force
$release = New-Item -ItemType Directory -Path (Join-Path $root.FullName "Vaultwerk-$version")
$app = New-Item -ItemType Directory -Path (Join-Path $release.FullName 'app')
$program = Join-Path $source 'src/projectvault'
$runtime = Join-Path $qt 'bin'
$exe = Join-Path $app.FullName 'vaultwerk.exe'
Copy-Item -LiteralPath (Join-Path $program 'vaultwerk.exe') -Destination $exe

$previousPath = $env:Path
$env:Path = "$runtime;$previousPath"
try {
    & (Join-Path $runtime 'windeployqt.exe') --release --no-translations --no-opengl-sw --dir $app.FullName $exe
    if ($LASTEXITCODE -ne 0) {
        throw 'The Qt deployment tool failed.'
    }
} finally {
    $env:Path = $previousPath
}

foreach ($library in @('botan-3.dll', 'z.dll', 'qrencode.dll')) {
    $srcLib = Join-Path $program $library
    if (!(Test-Path -LiteralPath $srcLib -PathType Leaf)) {
        $srcLib = Join-Path $source "vcpkg_installed/x64-windows-release/bin/$library"
    }
    if (Test-Path -LiteralPath $srcLib -PathType Leaf) {
        Copy-Item -LiteralPath $srcLib -Destination $app.FullName
    }
}
if ($CrtDirectory) {
    Copy-Item -Path (Join-Path (Resolve-Path -LiteralPath $CrtDirectory).Path '*.dll') -Destination $app.FullName
}
foreach ($name in @('COPYING', 'LICENSE.GPL-2', 'LICENSE.GPL-3', 'LICENSE.LGPL-2.1', 'LICENSE.LGPL-3', 'LICENSE.BSD', 'LICENSE.MIT')) {
    $path = Join-Path $repository $name
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        Copy-Item -LiteralPath $path -Destination $release.FullName
    }
}
# Copyright notices of the vcpkg libraries shipped as DLLs.
$installed = Select-String -LiteralPath (Join-Path $source 'CMakeCache.txt') -Pattern '^VCPKG_INSTALLED_DIR:\w+=(.+)$' |
    ForEach-Object { $_.Matches[0].Groups[1].Value }
$notices = New-Item -ItemType Directory -Path (Join-Path $release.FullName 'third-party') -Force
foreach ($name in @('botan', 'zlib', 'libqrencode')) {
    $notice = Join-Path $installed "x64-windows-release/share/$name/copyright"
    Copy-Item -LiteralPath $notice -Destination (Join-Path $notices.FullName "$name-copyright.txt")
}
# The bundled fonts are embedded in vaultwerk.exe; the SIL OFL 1.1 requires their licences to ship too.
$fontLicences = New-Item -ItemType Directory -Path (Join-Path $release.FullName 'fonts') -Force
foreach ($name in @('OFL-SpaceGrotesk.txt', 'OFL-Geist.txt', 'README.md')) {
    Copy-Item -LiteralPath (Join-Path $repository "src/projectvault/fonts/$name") -Destination $fontLicences.FullName
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Install-Vaultwerk.ps1') -Destination $release.FullName
$docs = New-Item -ItemType Directory -Path (Join-Path $release.FullName 'docs')
foreach ($name in @('project-vault-release.md', 'project-vault-baseline.md')) {
    Copy-Item -LiteralPath (Join-Path $repository "docs/$name") -Destination $docs.FullName
}
$gateway = New-Item -ItemType Directory -Path (Join-Path $release.FullName 'utils/projectvault') -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'mystorage_gateway.py') -Destination $gateway.FullName
$manifest = [ordered]@{
    version = $version
    files = @(
        Get-ChildItem -LiteralPath $app.FullName -File -Recurse | Sort-Object FullName | ForEach-Object {
            [ordered]@{
                path = $_.FullName.Substring($app.FullName.Length + 1).Replace('\', '/')
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
            }
        }
    )
}
$manifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $release.FullName 'release.json') -Encoding utf8
$zip = Join-Path $root.FullName "Vaultwerk-$version-win64.zip"
Compress-Archive -LiteralPath $release.FullName -DestinationPath $zip -CompressionLevel Optimal
Write-Output $zip
if ($InnoCompiler) {
    & $InnoCompiler /Qp "/DAppVersion=$Version" "/DReleaseDir=$($release.FullName)" "/O$($root.FullName)" (Join-Path $PSScriptRoot 'Vaultwerk.iss')
    if ($LASTEXITCODE -ne 0) {
        throw 'The setup compiler failed.'
    }
    $setup = Join-Path $root.FullName "Vaultwerk-$Version-setup.exe"
    Write-Output $setup
    if ($NotesFile) {
        & (Join-Path $PSScriptRoot 'Sign-VaultwerkRelease.ps1') -BuildDirectory $source -QtRoot $qt `
            -Installer $setup -NotesFile $NotesFile -OutputDirectory $root.FullName -KeyFile $SigningKey
    }
}
