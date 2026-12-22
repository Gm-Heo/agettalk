; agettalk Bridge - Windows installer (Inno Setup 6). Build with installers\windows\build.ps1
; (docs/BUILDING.md). Per-user install: no admin rights, no service, no driver, no firewall or
; port changes. Unsigned development build: signing needs the owner's certificate
; (docs/RELEASING.md section 5).
;
; Defines that build.ps1 passes (the defaults are for a manual ISCC run from this folder):
;   AppVersion   the Cargo workspace version, e.g. 0.1.0 or 0.1.0-pre.1
;   AppVersionN  its numeric x.y.z.w form for the version resource
;   BinDir       folder with the release exes (cargo's target\release)
;   GuestDir     folder with the statically linked agettalk-vm-guest.exe
;                (target\guest-static\release)
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef AppVersionN
  #define AppVersionN "0.1.0.0"
#endif
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif
#ifndef GuestDir
  #define GuestDir "..\..\target\guest-static\release"
#endif
#define Root "..\.."

[Setup]
; Fixed. Never change it: upgrades and the uninstaller find the install through this id.
AppId={{3B5C2FE0-CCD7-45B7-9E02-59DE7D3DD8D4}
AppName=agettalk Bridge
AppVersion={#AppVersion}
AppVerName=agettalk Bridge {#AppVersion} (미서명 개발 빌드)
AppPublisher=agettalk
AppPublisherURL=https://github.com/Gm-Heo/agettalk
AppSupportURL=https://github.com/Gm-Heo/agettalk
AppUpdatesURL=https://github.com/Gm-Heo/agettalk/releases
VersionInfoVersion={#AppVersionN}
VersionInfoProductVersion={#AppVersionN}
VersionInfoProductTextVersion={#AppVersion}
VersionInfoTextVersion={#AppVersion}
VersionInfoDescription=agettalk Bridge 설치 프로그램 - 미서명 개발 빌드 (서명 없음)
VersionInfoProductName=agettalk Bridge
VersionInfoCopyright=agettalk contributors, MIT OR Apache-2.0
; Per-user: no UAC prompt, and no switch to an all-users install.
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\agettalk
DefaultGroupName=agettalk
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#Root}\dist
OutputBaseFilename=agettalk-bridge-{#AppVersion}-windows-x64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
InfoBeforeFile=before-install-ko.txt
InfoAfterFile=AFTER-INSTALL-ko.txt
UninstallDisplayName=agettalk Bridge
SetupIconFile={#Root}\assets\windows\agettalk.ico
UninstallDisplayIcon={app}\agettalk-desktop.exe
; Never close the Bridge for the user: closing its console window is not a safe way to stop it
; (docs/RECOVERY.md). The [Code] section below refuses to go on while it runs instead.
CloseApplications=no
RestartApplications=no
ShowLanguageDialog=no

[Languages]
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"

[Messages]
FinishedLabel=[name] 설치가 끝났습니다. 시작 메뉴의 agettalk 폴더에서 실행하세요.%n%n이 설치 프로그램은 방화벽, 포트, 공유기, Windows 보안 설정을 바꾸지 않았습니다. 외부(휴대폰) 접속은 설치 폴더의 docs\NETWORK.md를 보고 직접 설정해야 합니다.%n%n미서명 개발 빌드 (서명 없음)
FinishedLabelNoIcons=[name] 설치가 끝났습니다.%n%n이 설치 프로그램은 방화벽, 포트, 공유기, Windows 보안 설정을 바꾸지 않았습니다. 외부(휴대폰) 접속은 설치 폴더의 docs\NETWORK.md를 보고 직접 설정해야 합니다.%n%n미서명 개발 빌드 (서명 없음)
ConfirmUninstall=%1을(를) 제거합니다.%n%n프로그램 파일과 바로 가기만 지웁니다. 데이터 폴더(AppData\Local\AGETTALK)와 HKCU\Software\AGETTALK의 기록(기기, 키, 감사 기록)은 지우지 않습니다.%n%n데이터를 일부러 지우려면 지금 취소하고, 제거하기 전에 docs\RECOVERY.md의 "처음부터 다시 시작"(agettalk-bridge recover의 FORGET)을 따르세요. 레지스트리를 직접 고치지 마세요.%n%n계속하시겠습니까?
UninstalledAll=%1을(를) 제거했습니다.%n%n데이터 폴더(AppData\Local\AGETTALK)와 HKCU\Software\AGETTALK의 기록은 남아 있습니다. 지우는 방법은 https://github.com/Gm-Heo/agettalk 의 docs/RECOVERY.md("처음부터 다시 시작")를 참고하세요.

[Tasks]
Name: "desktopicon"; Description: "바탕 화면에 관리 GUI 바로 가기 만들기"; GroupDescription: "추가 바로 가기:"; Flags: unchecked

[Files]
; Fresh release builds only (docs/RELEASING.md section 3): build.ps1 checks for test-hooks first.
Source: "{#BinDir}\agettalk-bridge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\agettalk-admin.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\agettalk-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
; The desktop VM helper (docs/design/agent-desktop-vm.md). Never run from here: the admin GUI's
; "도우미 설치" copies it, with one administrator prompt, into the admin-only
; %ProgramFiles%\agettalk-vm-helper and registers the service there. Nothing is done at install.
Source: "{#BinDir}\agettalk-vm-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
; The program inside the desktop VM. Never run on this PC: "도우미 설치" copies it (hash checked)
; next to the helper, which hands it to the VM (answer media, tools disc, updates).
Source: "{#GuestDir}\agettalk-vm-guest.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "AFTER-INSTALL-ko.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Root}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Root}\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Root}\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Root}\THIRD_PARTY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Root}\docs\INSTALL.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#Root}\docs\RECOVERY.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#Root}\docs\NETWORK.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#Root}\third_party\oracledb\LICENSE.txt"; DestDir: "{app}\third_party\oracledb"; Flags: ignoreversion
Source: "{#Root}\third_party\oracledb\NOTICE.txt"; DestDir: "{app}\third_party\oracledb"; Flags: ignoreversion
Source: "{#Root}\third_party\libsqlite3-sys\LICENSE"; DestDir: "{app}\third_party\libsqlite3-sys"; Flags: ignoreversion
Source: "{#Root}\third_party\mysql_async\LICENSE-MIT"; DestDir: "{app}\third_party\mysql_async"; Flags: ignoreversion
Source: "{#Root}\third_party\mysql_async\LICENSE-APACHE"; DestDir: "{app}\third_party\mysql_async"; Flags: ignoreversion
Source: "{#Root}\third_party\tokio-postgres\LICENSE-MIT"; DestDir: "{app}\third_party\tokio-postgres"; Flags: ignoreversion
Source: "{#Root}\third_party\tokio-postgres\LICENSE-APACHE"; DestDir: "{app}\third_party\tokio-postgres"; Flags: ignoreversion
Source: "{#Root}\third_party\postgres-protocol\LICENSE-MIT"; DestDir: "{app}\third_party\postgres-protocol"; Flags: ignoreversion
Source: "{#Root}\third_party\postgres-protocol\LICENSE-APACHE"; DestDir: "{app}\third_party\postgres-protocol"; Flags: ignoreversion

[Icons]
; Per-user Start Menu ({autoprograms} is the user's folder under PrivilegesRequired=lowest).
Name: "{autoprograms}\agettalk\agettalk 관리"; Filename: "{app}\agettalk-desktop.exe"; WorkingDir: "{app}"; Comment: "관리 GUI (실행 중인 Bridge에 연결, 없으면 시작)"
; The GUI attaches to a running Bridge and cannot start one, so the Bridge needs its own shortcut.
Name: "{autoprograms}\agettalk\agettalk Bridge"; Filename: "{app}\agettalk-bridge.exe"; WorkingDir: "{app}"; Comment: "Bridge 시작 (콘솔 창, 끝낼 때는 quit 입력)"
Name: "{autoprograms}\agettalk\설치 안내"; Filename: "{app}\AFTER-INSTALL-ko.txt"
Name: "{autoprograms}\agettalk\agettalk 제거"; Filename: "{uninstallexe}"
Name: "{autodesktop}\agettalk 관리"; Filename: "{app}\agettalk-desktop.exe"; WorkingDir: "{app}"; Tasks: desktopicon

; No [Run], no [Registry], no [UninstallDelete]: nothing is started, nothing is written to HKCU
; beyond Inno's own uninstall entry, and the uninstaller removes only what was installed. The data
; folder (%LOCALAPPDATA%\AGETTALK) and HKCU\Software\AGETTALK are never touched. The one value the
; GUI may write when the owner opts in (start at sign-in, B1) is deleted at uninstall: see
; RemoveAutoStart below. So is the one Windows Error Reporting exclusion value that the Bridge
; writes for this user at start (RemoveWerExclusion).

[Code]
const
  ProcQuery = 'SELECT ProcessId FROM Win32_Process WHERE Name=''agettalk-bridge.exe'' OR Name=''agettalk-desktop.exe'' OR Name=''agettalk-admin.exe''';

{ The number of running agettalk processes, or -1 if it cannot be found out. The daemon has no
  named mutex (its instance lock is the bridge.lock file in its data folder), so AppMutex cannot
  be used. Counts processes of every user: refusing too often is the safe side. }
function CountRunning(): Integer;
var
  Locator, Service, Items: Variant;
begin
  Result := -1;
  try
    Locator := CreateOleObject('WbemScripting.SWbemLocator');
    Service := Locator.ConnectServer('.', 'root\CIMV2');
    Items := Service.ExecQuery(ProcQuery);
    Result := Items.Count;
  except
    Result := -1;
  end;
end;

{ True once no agettalk program runs, or the user confirms it after a failed check. }
function WaitUntilClosed(): Boolean;
var
  N: Integer;
begin
  Result := False;
  while True do
  begin
    N := CountRunning();
    if N = 0 then
    begin
      Result := True;
      Exit;
    end;
    if N < 0 then
    begin
      Result := SuppressibleMsgBox(
        'agettalk 프로그램(agettalk-bridge, agettalk-desktop, agettalk-admin)이 실행 중인지 확인하지 못했습니다.' + #13#10#13#10 +
        '모두 종료했으면 [확인]을, 아니면 [취소]를 누르세요. Bridge는 콘솔 창에 quit을 입력해 끝내세요.',
        mbConfirmation, MB_OKCANCEL, IDCANCEL) = IDOK;
      Exit;
    end;
    if SuppressibleMsgBox(
      'agettalk 프로그램(agettalk-bridge, agettalk-desktop, agettalk-admin)이 실행 중입니다.' + #13#10#13#10 +
      '모두 종료한 뒤 [다시 시도]를 누르세요. Bridge는 콘솔 창에 quit을 입력해 끝내세요(창을 그냥 닫지 마세요).' + #13#10 +
      '이 프로그램은 실행 중인 agettalk를 대신 종료하지 않습니다.',
      mbError, MB_RETRYCANCEL, IDCANCEL) <> IDRETRY then
      Exit;
  end;
end;

{ The install folder must not be the data folder, inside it, or one of its parents. }
function DirConflictsWithData(Dir: String): Boolean;
var
  D, Data: String;
begin
  D := AddBackslash(Lowercase(Dir));
  Data := AddBackslash(Lowercase(ExpandConstant('{localappdata}\AGETTALK')));
  Result := (Pos(Data, D) = 1) or (Pos(D, Data) = 1);
end;

function InitializeSetup(): Boolean;
begin
  Result := WaitUntilClosed();
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = wpSelectDir) and DirConflictsWithData(WizardDirValue) then
  begin
    SuppressibleMsgBox('이 폴더에는 설치할 수 없습니다. agettalk 데이터 폴더(AppData\Local\AGETTALK)이거나 그 안 또는 상위 폴더입니다.',
      mbError, MB_OK, IDOK);
    Result := False;
  end;
end;

{ Last check just before files are written (also covers /SILENT and /DIR=). }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if DirConflictsWithData(WizardDirValue) then
    Result := '이 폴더에는 설치할 수 없습니다: agettalk 데이터 폴더와 겹칩니다.'
  else if CountRunning() > 0 then
    Result := 'agettalk 프로그램이 실행 중입니다. 모두 종료한 뒤 다시 설치하세요.';
end;

{ The desktop VM helper is a Windows service in %ProgramFiles%\agettalk-vm-helper, installed by the
  admin GUI with an administrator prompt; this per-user uninstaller does not remove it. When it is
  there, the owner is told to remove the VM and the helper in the GUI first (or go on and keep them). }
function VmHelperInstalled(): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'query AgettalkVmHelper', '', SW_HIDE,
    ewWaitUntilTerminated, Code) and (Code = 0);
end;

function InitializeUninstall(): Boolean;
begin
  Result := WaitUntilClosed();
  if Result and VmHelperInstalled() then
    Result := SuppressibleMsgBox(
      '데스크톱 VM 도우미(Windows 서비스 AgettalkVmHelper)가 설치되어 있습니다.' + #13#10 +
      '이 제거 프로그램은 도우미와 VM을 지우지 않습니다.' + #13#10#13#10 +
      '지우려면 [취소]를 누르고 agettalk 관리의 "데스크톱 VM" 화면에서 VM 삭제와 도우미 제거를 먼저 하세요.' + #13#10 +
      '그대로 두고 프로그램만 제거하려면 [확인]을 누르세요.',
      mbConfirmation, MB_OKCANCEL, IDCANCEL) = IDOK;
end;

{ Windows Firewall rule (owner decision 2026-12-07): the app makes one rule named AGETTALK-Bridge
  only when the owner turns network access on (docs/NETWORK.md). The uninstaller removes it: it
  looks for the rule without rights first, and asks for administrator rights (UAC) only when the
  rule is there, and only for the system's own netsh.exe (system folder), never for a program of this
  user-writable install. A refused prompt leaves the rule; the uninstall goes on. Never at
  install. }
const
  FirewallRule = 'AGETTALK-Bridge';

procedure RemoveFirewallRule();
var
  Netsh: String;
  Code: Integer;
begin
  Netsh := ExpandConstant('{sys}\netsh.exe');
  if not Exec(Netsh, 'advfirewall firewall show rule name=' + FirewallRule + ' dir=in', '',
    SW_HIDE, ewWaitUntilTerminated, Code) then
    Exit;
  if Code <> 0 then
    Exit;
  if not ShellExec('runas', Netsh, 'advfirewall firewall delete rule name=' + FirewallRule + ' dir=in',
    '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
    SuppressibleMsgBox('Windows 방화벽 규칙 ' + FirewallRule + '을(를) 지우지 못했습니다.' + #13#10 +
      'Windows 보안 → 방화벽 및 네트워크 보호 → 고급 설정 → 인바운드 규칙에서 직접 지우세요.',
      mbInformation, MB_OK, IDOK);
end;

{ Start at sign-in (B1): the GUI writes this one value under the user's Run key only when the
  owner checks the box (apps/desktop/src/autostart.rs, same name). Deleted here so nothing starts
  a removed Bridge. Per-user install: HKCU is the owner's. Nothing else under Run is touched. }
const
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  AutoStartValue = 'AGETTALK Bridge';

procedure RemoveAutoStart();
begin
  if RegValueExists(HKCU, RunKey, AutoStartValue) then
    RegDeleteValue(HKCU, RunKey, AutoStartValue);
end;

{ Windows Error Reporting exclusion: at every start the Bridge calls
  WerAddExcludedApplication('agettalk-bridge.exe', FALSE) (crates/bridge-daemon/src/rooms/harden.rs),
  which writes this one value for this user. Deleted here; nothing else under the key is touched. }
const
  WerExcludedKey = 'Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications';
  WerExcludedValue = 'agettalk-bridge.exe';

procedure RemoveWerExclusion();
begin
  if RegValueExists(HKCU, WerExcludedKey, WerExcludedValue) then
    RegDeleteValue(HKCU, WerExcludedKey, WerExcludedValue);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    RemoveAutoStart();
    RemoveWerExclusion();
    RemoveFirewallRule();
  end;
end;
