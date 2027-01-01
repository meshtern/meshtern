#ifndef Tag
  #error Supply /DTag=vX.Y.Z
#endif
#define Bundle "..\..\bundle"

[Setup]
AppId=org.meshtern.windows
AppName=MeshTern
AppVersion={#Tag}
DefaultDirName={autopf}\MeshTern
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
MinVersion=10.0.17763
WizardStyle=modern
SetupIconFile={#Bundle}\desktop\nsh\icon.ico
OutputDir=..\..
OutputBaseFilename=MeshTern-{#Tag}-Windows-x64-Setup
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\desktop\MeshTern.exe
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "{#Bundle}\deploy\install-service.ps1"; DestDir: "{app}\deploy"; Flags: ignoreversion
Source: "{#Bundle}\service\meshtern.exe"; DestDir: "{app}\service"; Flags: ignoreversion
Source: "{#Bundle}\service\wintun.dll"; DestDir: "{app}\service"; Flags: ignoreversion
Source: "{#Bundle}\desktop\MeshTern.exe"; DestDir: "{app}\desktop"; Flags: ignoreversion
Source: "{#Bundle}\desktop\nsh\*"; DestDir: "{app}\desktop\nsh"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Bundle}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\third-party\*"; DestDir: "{app}\third-party"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\MeshTern"; Filename: "{app}\desktop\MeshTern.exe"; AppUserModelID: "org.meshtern.employee"
Name: "{autodesktop}\MeshTern"; Filename: "{app}\desktop\MeshTern.exe"; AppUserModelID: "org.meshtern.employee"; Tasks: desktopicon

[Run]
Filename: "{app}\desktop\MeshTern.exe"; Description: "{cm:LaunchProgram,MeshTern}"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Code]
function ServiceAction(Script, Operation: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' +
    Script + '" -Operation ' + Operation, '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  ExtractTemporaryFile('install-service.ps1');
  if not ServiceAction(ExpandConstant('{tmp}\install-service.ps1'), 'Stop') then
    Result := 'Could not stop the MeshTern service.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    if not ServiceAction(ExpandConstant('{app}\deploy\install-service.ps1'), 'Install') then
      RaiseException('Could not configure or start the MeshTern service.');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    if not ServiceAction(ExpandConstant('{app}\deploy\install-service.ps1'), 'Uninstall') then
      RaiseException('Could not remove the MeshTern service.');
end;
