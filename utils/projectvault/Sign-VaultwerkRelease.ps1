# SPDX-License-Identifier: GPL-3.0-only
# Writes vaultwerk-update.json and its signature for a setup executable. You type the passphrase.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$QtRoot,
    [Parameter(Mandatory)][string]$Installer,
    # Plain text shown to users before they update.
    [Parameter(Mandatory)][string]$NotesFile,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$KeyFile = (Join-Path $env:LOCALAPPDATA 'Vaultwerk-keys\vaultwerk-update.vwkey')
)

$ErrorActionPreference = 'Stop'
$arguments = @(
    'sign',
    '--key', (Resolve-Path -LiteralPath $KeyFile).Path,
    '--installer', (Resolve-Path -LiteralPath $Installer).Path,
    '--notes', (Resolve-Path -LiteralPath $NotesFile).Path,
    '--out', $OutputDirectory
)
& (Join-Path $PSScriptRoot 'Invoke-ReleaseTool.ps1') -BuildDirectory $BuildDirectory -QtRoot $QtRoot -ToolArguments $arguments
