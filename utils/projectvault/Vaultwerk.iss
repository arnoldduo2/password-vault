; SPDX-License-Identifier: GPL-3.0-only
; Per-user setup for Vaultwerk. Package-Vaultwerk.ps1 calls it with /DAppVersion, /DReleaseDir and /O.
; Vault data lives in {localappdata}\Vaultwerk. Setup and uninstall must never write or delete there,
; so this script has no [UninstallDelete], [InstallDelete] or [Registry] section.

#ifndef AppVersion
  #error Define AppVersion (/DAppVersion=x.y.z)
#endif
#ifndef ReleaseDir
  #error Define ReleaseDir (/DReleaseDir=path to the packaged release folder)
#endif

[Setup]
; Never change AppId: upgrades and uninstall find the installation by it.
AppId={{C3053FE4-4102-40F4-895C-28C4A330AE9C}
AppName=Vaultwerk
AppVersion={#AppVersion}
AppVerName=Vaultwerk {#AppVersion}
VersionInfoVersion={#AppVersion}
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
DefaultDirName={localappdata}\Programs\Vaultwerk
DisableProgramGroupPage=yes
LicenseFile={#ReleaseDir}\LICENSE.GPL-3
OutputBaseFilename=Vaultwerk-{#AppVersion}-setup
SetupIconFile={#SourcePath}\..\..\src\projectvault\vaultwerk.ico
UninstallDisplayIcon={app}\vaultwerk.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#ReleaseDir}\app\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#ReleaseDir}\COPYING"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "{#ReleaseDir}\LICENSE.*"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "{#ReleaseDir}\third-party\*"; DestDir: "{app}\licenses\third-party"; Flags: ignoreversion
Source: "{#ReleaseDir}\fonts\*"; DestDir: "{app}\licenses\fonts"; Flags: ignoreversion
Source: "{#ReleaseDir}\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion

[Run]
; Offered on the last page, so an update can reopen the app.
Filename: "{app}\vaultwerk.exe"; Description: "{cm:LaunchProgram,Vaultwerk}"; Flags: nowait postinstall skipifsilent

[Icons]
Name: "{autoprograms}\Vaultwerk"; Filename: "{app}\vaultwerk.exe"
Name: "{autodesktop}\Vaultwerk"; Filename: "{app}\vaultwerk.exe"; Tasks: desktopicon
