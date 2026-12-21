; An AV Windows installer (Inno Setup 6)
; Build with: iscc installer\AnAV.iss
; The EXE must exist at dist\AnAV.exe before compiling.

#define MyAppName "An AV"
#define MyAppVersion "1.0.10"
#define MyAppPublisher "An AV Security"
#define MyAppExeName "AnAV.exe"
#define MySentinelExeName "AnAV-Sentinel.exe"
#define MyAppId "{{7D8E2F0C-6A4B-4C1E-9F3D-2B5A8C7E1D40}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL=https://github.com/antonocik/ANAv
AppSupportURL=https://github.com/antonocik/ANAv/issues
AppUpdatesURL=https://github.com/antonocik/ANAv/releases
DefaultDirName={autopf}\An AV
UsePreviousAppDir=no
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=..\dist-installer
OutputBaseFilename=AnAV-Setup-{#MyAppVersion}
SetupIconFile=..\assets\anav.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
VersionInfoVersion={#MyAppVersion}
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoCopyright=Copyright (c) 2026 {#MyAppPublisher}
VersionInfoDescription=Layered endpoint security suite
VersionInfoOriginalFileName=AnAV-Setup-{#MyAppVersion}.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "startup"; Description: "Start An AV with Windows"; GroupDescription: "Startup"; Flags: unchecked

[Files]
Source: "..\dist\AnAV.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\AnAV-Sentinel.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\anav.ico"; DestDir: "{app}\assets"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\{#MyAppName} AI Sentinel"; Filename: "{app}\{#MySentinelExeName}"; WorkingDir: "{app}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "AnAV"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: startup

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser
