; SPDX-License-Identifier: GPL-3.0-only
; Per-user setup for Vaultwerk. Package-Vaultwerk.ps1 calls it with /DAppVersion, /DReleaseDir and /O.
; Vault data lives in {localappdata}\Vaultwerk. Setup and uninstall must never write or delete it,
; so this script has no [UninstallDelete], [InstallDelete] or [Registry] section. The one file uninstall
; removes there is the browser connection file, which Vaultwerk writes when the connection is turned on.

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

[Code]
const
  HelperName = 'vaultwerk-bridge.exe';
  HostName = 'com.vaultwerk.bridge';

var
  HelperMoved: Boolean;

function HelperPath: String;
begin
  Result := ExpandConstant('{app}\') + HelperName;
end;

function OpenProcess(Access: Longword; Inherit: Bool; Id: Longword): Longword;
external 'OpenProcess@kernel32.dll stdcall';
function QueryFullProcessImageName(Process, Flags: Longword; Name: String; var Size: Longword): Bool;
external 'QueryFullProcessImageNameW@kernel32.dll stdcall';
function TerminateProcess(Process, ExitCode: Longword): Bool;
external 'TerminateProcess@kernel32.dll stdcall';
function WaitForSingleObject(Handle, Milliseconds: Longword): Longword;
external 'WaitForSingleObject@kernel32.dll stdcall';
function CloseHandle(Handle: Longword): Bool;
external 'CloseHandle@kernel32.dll stdcall';

procedure EndHelper(Id: Longword);
var
  Process, Size: Longword;
  Path: String;
begin
  // SYNCHRONIZE, PROCESS_QUERY_LIMITED_INFORMATION and PROCESS_TERMINATE: all that the helper allows.
  Process := OpenProcess($101001, False, Id);
  if Process = 0 then begin
    Log(Format('Helper %d could not be opened.', [Id]));
    exit;
  end;
  try
    Size := 32768;
    SetLength(Path, Size);
    if not QueryFullProcessImageName(Process, 0, Path, Size) then
      Size := 0;
    SetLength(Path, Size);
    // One of another folder, such as a portable copy, does not use our files.
    if CompareText(ExtractFileDir(Path), ExpandConstant('{app}')) <> 0 then
      Log(Format('Helper %d is left alone: %s', [Id, Path]))
    else begin
      TerminateProcess(Process, 0);
      if WaitForSingleObject(Process, 5000) = 0 then
        Log(Format('Helper %d ended.', [Id]))
      else
        Log(Format('Helper %d did not end.', [Id]));
    end;
  finally
    CloseHandle(Process);
  end;
end;

// A browser keeps the helper running, and with it the Qt files it uses. It only passes messages on, so ending it
// loses nothing: the extension starts a new one. taskkill and the Restart Manager can't end it, because they ask for
// more rights than its protection gives to other programs.
procedure EndHelpers;
var
  Locator, Service, Processes: Variant;
  I: Integer;
begin
  try
    Locator := CreateOleObject('WbemScripting.SWbemLocator');
    Service := Locator.ConnectServer('.', 'root\CIMV2');
    Processes := Service.ExecQuery('SELECT ProcessId FROM Win32_Process WHERE Name = "' + HelperName + '"');
    for I := 0 to Processes.Count - 1 do
      EndHelper(Processes.ItemIndex(I).ProcessId);
  except
    Log('The helpers could not be ended: ' + GetExceptionMessage);
  end;
end;

// Moved away first, or the browser would start it again while its files are being replaced. Runs before Setup looks for
// files in use, and again when the user goes back and forth. A setup that was killed can have left only the moved one.
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if FileExists(HelperPath) then begin
    DeleteFile(HelperPath + '.old');
    RenameFile(HelperPath, HelperPath + '.old');
  end;
  HelperMoved := FileExists(HelperPath + '.old');
  EndHelpers;
end;

// Also after a cancelled or failed setup, which must leave the installed version whole.
procedure DeinitializeSetup;
begin
  if HelperMoved then begin
    if FileExists(HelperPath) then
      DeleteFile(HelperPath + '.old')
    else
      RenameFile(HelperPath + '.old', HelperPath);
  end;
end;

// Vaultwerk can be running without a window, in the notification area. Windows lets nobody write to a running program.
function ProgramInUse: Boolean;
var
  Stream: TFileStream;
begin
  Result := False;
  if FileExists(ExpandConstant('{app}\vaultwerk.exe')) then
    try
      Stream := TFileStream.Create(ExpandConstant('{app}\vaultwerk.exe'), fmOpenReadWrite or fmShareDenyNone);
      Stream.Free;
    except
      Result := True;
    end;
end;

function InitializeUninstall: Boolean;
begin
  Result := True;
  while Result and ProgramInUse do
    Result := SuppressibleMsgBox('Vaultwerk is still running. Right-click its icon in the notification area and choose Quit, '
      + 'then try again.', mbError, MB_RETRYCANCEL, IDCANCEL) = IDRETRY;
end;

procedure Unregister(const Browser: String);
begin
  RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, 'Software\' + Browser + '\NativeMessagingHosts\' + HostName);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then begin
    // First, so that no browser starts the helper again.
    Unregister('Google\Chrome');
    Unregister('Microsoft\Edge');
    Unregister('BraveSoftware\Brave-Browser');
    DeleteFile(ExpandConstant('{localappdata}\Vaultwerk\browser\') + HostName + '.json');
    // Only when empty.
    RemoveDir(ExpandConstant('{localappdata}\Vaultwerk\browser'));
    EndHelpers;
  end;
end;
