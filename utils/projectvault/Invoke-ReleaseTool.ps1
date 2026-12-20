# SPDX-License-Identifier: GPL-3.0-only
# Runs the built vaultwerk-release tool with the Qt and vcpkg DLLs on PATH.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$QtRoot,
    [Parameter(Mandatory)][string[]]$ToolArguments
)

$ErrorActionPreference = 'Stop'
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$tool = Join-Path $build 'src/projectvault/vaultwerk-release.exe'
if (!(Test-Path -LiteralPath $tool -PathType Leaf)) {
    throw "Build the vaultwerk-release target first: $tool is missing."
}
$installed = Select-String -LiteralPath (Join-Path $build 'CMakeCache.txt') -Pattern '^VCPKG_INSTALLED_DIR:\w+=(.+)$' |
    ForEach-Object { $_.Matches[0].Groups[1].Value }
$previousPath = $env:Path
$env:Path = "$(Join-Path $QtRoot 'bin');$(Join-Path $installed 'x64-windows-release/bin');$previousPath"
try {
    & $tool @ToolArguments
    if ($LASTEXITCODE -ne 0) {
        throw 'The release tool failed.'
    }
} finally {
    $env:Path = $previousPath
}
