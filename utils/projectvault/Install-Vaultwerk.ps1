# SPDX-License-Identifier: GPL-3.0-only
[CmdletBinding()]
param(
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA 'Programs/Vaultwerk'),
    [switch]$NoShortcut
)

$ErrorActionPreference = 'Stop'
if (-not [System.IO.Path]::IsPathRooted($InstallRoot)) {
    throw 'Use an absolute installation directory.'
}
$package = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'release.json') -Raw | ConvertFrom-Json
if ($package.version -notmatch '^[0-9a-z]+([.-][0-9a-z]+)*$') {
    throw 'Invalid package version.'
}
$source = Join-Path $PSScriptRoot 'app'
function Test-ReleaseFiles([string]$Directory) {
    if (!(Test-Path -LiteralPath $Directory -PathType Container) -or $package.files.Count -eq 0) {
        return $false
    }
    $root = (Resolve-Path -LiteralPath $Directory).Path
    $seen = @{}
    foreach ($entry in $package.files) {
        if ($entry.path -notmatch '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$' -or
            $entry.path -match '(^|/)\.{1,2}(/|$)' -or
            $entry.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or $seen.ContainsKey($entry.path)) {
            return $false
        }
        $seen[$entry.path] = $true
        $target = Join-Path $root $entry.path
        if (!(Test-Path -LiteralPath $target -PathType Leaf) -or
            (Get-Item -LiteralPath $target).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $entry.sha256) {
            return $false
        }
    }
    return $seen.ContainsKey('vaultwerk.exe') -and
           @(Get-ChildItem -LiteralPath $root -File -Force -Recurse).Count -eq $seen.Count
}

if (!(Test-ReleaseFiles $source)) {
    throw 'The packaged files do not match the release manifest.'
}

$versions = New-Item -ItemType Directory -Path (Join-Path $InstallRoot 'releases') -Force
$destination = Join-Path $versions.FullName $package.version
$executable = Join-Path $destination 'vaultwerk.exe'
if (Test-Path -LiteralPath $destination) {
    if (!(Test-ReleaseFiles $destination)) {
        throw 'An incomplete or different installation already occupies this version directory.'
    }
} else {
    $staging = New-Item -ItemType Directory -Path (Join-Path $versions.FullName ('stage-' + [guid]::NewGuid()))
    Get-ChildItem -LiteralPath $source -Force | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination $staging.FullName -Recurse
    }
    if (!(Test-ReleaseFiles $staging.FullName)) {
        throw 'The staged runtime files did not pass verification.'
    }
    $resolvedStage = (Resolve-Path -LiteralPath $staging.FullName).Path
    $resolvedDestination = [System.IO.Path]::GetFullPath($destination)
    if ([System.IO.Path]::GetDirectoryName($resolvedStage) -ne $versions.FullName -or
        [System.IO.Path]::GetDirectoryName($resolvedDestination) -ne $versions.FullName -or
        (Test-Path -LiteralPath $resolvedDestination)) {
        throw 'The staged or destination directory is outside the expected release directory.'
    }
    Move-Item -LiteralPath $resolvedStage -Destination $resolvedDestination
}

if (!$NoShortcut) {
    $startMenu = [Environment]::GetFolderPath('Programs')
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $startMenu 'Vaultwerk.lnk'))
    $shortcut.TargetPath = $executable
    $shortcut.WorkingDirectory = $destination
    $shortcut.Save()
}
Write-Output $executable
