#ifndef Version
  #error Version is required
#endif
[Setup]
AppId=LastGasp
AppName=LastGasp
AppVersion={#Version}
DefaultDirName={autopf}\LastGasp
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist
OutputBaseFilename=lastgasp-{#Version}-windows-amd64
CloseApplications=yes
UninstallDisplayIcon={app}\lastgasp-desktop.exe
#ifdef Signed
SignTool=lastgasp
SignedUninstaller=yes
#endif

[Files]
Source: "..\..\dist\lastgasp.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\lastgasp-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"
Source: "..\..\docs\*-LICENSE.txt"; DestDir: "{app}\licenses"

[Icons]
Name: "{commonprograms}\LastGasp"; Filename: "{app}\lastgasp-desktop.exe"

[Run]
Filename: "{app}\lastgasp-desktop.exe"; Description: "Open LastGasp"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Code]
var
  Upgrading: Boolean;

function ServiceAction(Action: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{app}\lastgasp.exe'), 'service ' + Action, '',
    SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  Upgrading := RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\LastGasp');
  if Upgrading then begin
    if not FileExists(ExpandConstant('{app}\lastgasp.exe')) then
      Result := 'A recorder is already registered outside this installation.'
    else if not ServiceAction('stop') then
      Result := 'The recorder could not be stopped.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then begin
    if not Upgrading and not ServiceAction('install') then
      RaiseException('Could not register the LastGasp service.');
    if not ServiceAction('start') then
      RaiseException('Could not start the recorder. Check the Windows service log.');
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := not RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\LastGasp') or ServiceAction('remove');
  if not Result then
    MsgBox('The recorder could not be removed. The installation was kept.', mbError, MB_OK);
end;
