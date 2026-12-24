# SPDX-License-Identifier: GPL-3.0-only
# Creates the update signing key, once. You type the passphrase; it is not stored or passed anywhere.
# Writes the encrypted private key outside the repository and the public key into UpdatePublicKey.h.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$QtRoot,
    [string]$KeyFile = (Join-Path $env:LOCALAPPDATA 'Vaultwerk-keys\vaultwerk-update.vwkey'),
    # Replacing the key means installed copies can never update themselves again.
    [switch]$ReplaceKey
)

$ErrorActionPreference = 'Stop'
$header = Join-Path $PSScriptRoot '..\..\src\projectvault\UpdatePublicKey.h'
$arguments = @('keygen', '--out', $KeyFile, '--header', (Resolve-Path -LiteralPath $header).Path)
if ($ReplaceKey) {
    $arguments += '--replace-key'
}
& (Join-Path $PSScriptRoot 'Invoke-ReleaseTool.ps1') -BuildDirectory $BuildDirectory -QtRoot $QtRoot -ToolArguments $arguments
