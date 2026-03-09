#ifndef BuildDir
  #define BuildDir "C:\rg-build2"
#endif
#ifndef SourceDir
  #define SourceDir ".."
#endif

[Setup]
AppName=RustGuard
AppVersion=0.1.0
AppPublisher=RustGuard
DefaultDirName={localappdata}\RustGuard
PrivilegesRequired=lowest
OutputDir={#SourceDir}\installer\output
OutputBaseFilename=RustGuard-Setup-0.1.0
Compression=lzma2
SolidCompression=yes
DisableProgramGroupPage=yes
UninstallDisplayName=RustGuard Antivirus
SetupIconFile=
WizardStyle=modern

[Files]
Source: "{#BuildDir}\release\rustguard-tray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\release\rustguard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\installer\config\rustguard.toml"; DestDir: "{app}\config"; Flags: ignoreversion
Source: "{#SourceDir}\model.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\data\yara-rules\*.yar"; DestDir: "{app}\data\yara-rules"; Flags: ignoreversion

[Dirs]
Name: "{app}\data\quarantine"
Name: "{app}\data\signatures"

[Icons]
Name: "{userstartmenu}\RustGuard"; Filename: "{app}\rustguard-tray.exe"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "RustGuard"; ValueData: """{app}\rustguard-tray.exe"""; Flags: uninsdeletevalue

[Run]
Filename: "{app}\rustguard-tray.exe"; Description: "Launch RustGuard"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "taskkill"; Parameters: "/F /IM rustguard-tray.exe"; Flags: runhidden; RunOnceId: "KillTray"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\data\quarantine"
Type: filesandordirs; Name: "{app}\data\signatures"
