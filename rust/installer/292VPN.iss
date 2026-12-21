; Inno Setup script for 292VPN 2.x
;
; Deliberate differences from the 1.5.x installer (installer.iss in the old
; repo), all of them required by the Rust rewrite:
;
;  * One service binary, `292vpn-svc.exe`, instead of `292VPN.Service.exe`.
;    The service *name* (`292VPNService`) is unchanged so an in-place upgrade
;    keeps the existing SCM entry and its failure actions.
;  * `start= auto`, not `demand`. The daemon owns the MIRAGE-X tunnel and must
;    be able to reconnect at boot, before anyone logs in, so `connect_on_start`
;    survives a reboot.
;  * The client is `292vpn-ui.exe`, an asInvoker Slint binary. The 1.5.x
;    `292VPN.exe` declared requireAdministrator, which is why the old script
;    needed `shellexec` to launch it. The new one must NOT run elevated.
;  * No `netsh` allow rules. The rules added in commit 1749aab were removed from
;    the 1.5.x script and are only *deleted* here, so upgraded machines do not
;    keep orphan rules.
;  * Uninstall still purges network filters through `292vpn-svc.exe
;    --purge-filters` before the binaries are removed. This build installs none
;    - the QUIC carrier cannot strand a filter when it dies - but a machine
;    upgrading from 1.5.x/2.0 can, and without this it loses all networking
;    permanently.
;  * `sing-box.exe` is stopped and its process killed on uninstall: with the
;    tunnel gone from memory, its TUN adapter must not outlive the product.
;
; The script is ASCII-only on purpose: Inno reads non-BOM files as ANSI, and a
; Vietnamese comment saved as UTF-8 without BOM turns into mojibake in the
; compiler log. User-visible Vietnamese lives in the app, not here.

#define MyAppName "292VPN"
#ifndef MyAppVersion
  #define MyAppVersion GetVersionNumbersString("dist\292vpn-svc.exe")
#endif
#define MyAppPublisher "292VPN Team"
#define MyAppExeName "292vpn-ui.exe"
#define ServiceExeName "292vpn-svc.exe"
#define CtlExeName "292vpnctl.exe"
#define ServiceName "292VPNService"
#define VoiceProbeDir "tools"

[Setup]
; Preserved from 1.5.x. Changing it would register a second product, leave the
; old uninstall entry behind, and break the in-place upgrade path.
AppId={{E6F01103-9A10-4A00-8F39-FA4AE1742ED1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DisableDirPage=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; This intentionally writes to the installing user's LocalAppData (the v1
; migration source) and removes machine-wide state.
UsedUserAreasWarning=no
; Sources are resolved against the workspace root, not against this script's
; directory, so every path below reads like the `dist/` layout.
SourceDir=..
; The updater downloads `292VPN-<ver>-Setup.exe` from a fixed GitHub URL, so
; the name is part of the release contract.
OutputDir=dist
OutputBaseFilename=292VPN-{#MyAppVersion}-Setup
SetupIconFile=installer\assets\icon.ico
Compression=lzma
SolidCompression=yes
WizardStyle=modern
; We stop the service and terminate 292vpn-ui / sing-box / helper processes
; explicitly in `PrepareToInstall` and `InitializeUninstall`. Keeping Inno's
; built-in Restart Manager (`CloseApplications=yes`) enabled would prompt the
; user with "Setup will attempt to close the following applications" and then
; fail to close `292vpn-ui.exe` because the tray UI intercepts WM_CLOSE to hide
; instead of exiting.
CloseApplications=no
RestartIfNeededByRun=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[InstallDelete]
; 1.5.x binaries. They are a different product shape (WPF client + net48
; service) and must not survive an upgrade: the old service would still be
; reachable under the same name and the start-menu shortcut would point at a
; client that can no longer talk to the daemon.
Type: files; Name: "{app}\292VPN.exe"
Type: files; Name: "{app}\292VPN.exe.config"
Type: files; Name: "{app}\292VPN.Service.exe"
Type: files; Name: "{app}\292VPN.Service.exe.config"
Type: files; Name: "{app}\292VPN.runtimeconfig.json"
Type: files; Name: "{app}\292VPN.deps.json"
Type: filesandordirs; Name: "{app}\tools"

[Files]
Source: "dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\{#ServiceExeName}"; DestDir: "{app}"; Flags: ignoreversion
; The daemon only accepts IPC from binaries in {app} (Administrators-only).
; `292vpnctl` is the supported way to script the service and to run the
; phase-2 smoke tests without the UI.
Source: "dist\{#CtlExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\sing-box.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\libcronet.dll"; DestDir: "{app}"; Flags: ignoreversion
; App-local VC++ runtime. Skia is C++, so the UI imports MSVCP140/VCRUNTIME140;
; shipping them here is what lets the app start on a machine that never installed
; the Redistributable. The list is produced by `cargo xtask stage --release`.
Source: "dist\vcruntime140*.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "dist\msvcp140*.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "dist\concrt140.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "dist\third_party_manifest.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\update_sources.json"; DestDir: "{app}"; Flags: ignoreversion
; VoiceProbe stays a .NET tool in 2.x: it must present the exact process name
; the routing rules match, and nothing about it changes with the rewrite.
Source: "dist\tools\292VPN-VoiceProbe.exe"; DestDir: "{app}\{#VoiceProbeDir}"; Flags: ignoreversion
Source: "dist\tools\VoiceProbe.bat"; DestDir: "{app}\{#VoiceProbeDir}"; Flags: ignoreversion
Source: "dist\tools\VoiceProbe-CallWatch.bat"; DestDir: "{app}\{#VoiceProbeDir}"; Flags: ignoreversion skipifsourcedoesntexist
; Phase 1-3 still ship WireGuard for Windows. Phase 4 replaces it with
; wireguard-nt loaded in-process, at which point this line goes away.
Source: "dist\wireguard-amd64-1.1.msi"; DestDir: "{tmp}"; Flags: deleteafterinstall; Check: not IsWireGuardInstalled; AfterInstall: InstallWireGuard

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autoprograms}\{#MyAppName} VoiceProbe"; Filename: "{app}\{#VoiceProbeDir}\VoiceProbe.bat"; WorkingDir: "{app}\{#VoiceProbeDir}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
; Remove any WFP filters 1.5.x/2.0 left on this machine before the service
; starts. This build installs none, so on a fresh install it is a no-op.
Filename: "{app}\{#ServiceExeName}"; Parameters: "--purge-filters"; Flags: runhidden waituntilterminated
; Register or re-point the service. `sc create` fails with 1073 when the name
; already exists (upgrade from 1.5.x), so the create is gated and every install
; then runs `sc config` to fix the binPath and the start type.
Filename: "{sys}\sc.exe"; Parameters: "create {#ServiceName} binPath= ""{app}\{#ServiceExeName}"" start= auto DisplayName= ""292VPN Service"""; Flags: runhidden waituntilterminated; Check: not IsServiceInstalled('{#ServiceName}')
Filename: "{sys}\sc.exe"; Parameters: "config {#ServiceName} binPath= ""{app}\{#ServiceExeName}"" start= auto DisplayName= ""292VPN Service"""; Flags: runhidden waituntilterminated
; Restart three times with backoff, and count crashes (not only "did not
; respond") towards the failure counter.
Filename: "{sys}\sc.exe"; Parameters: "failure {#ServiceName} reset= 86400 actions= restart/5000/restart/15000/restart/60000"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failureflag {#ServiceName} 1"; Flags: runhidden waituntilterminated
; Start last so the pipe server is listening by the time the UI appears.
Filename: "{sys}\sc.exe"; Parameters: "start {#ServiceName}"; Flags: runhidden waituntilterminated
; Launch the UI as the interactive user. `292vpn-ui.exe` is asInvoker (see the
; header), so no `runas` flag and no elevation prompt: the daemon is the only
; elevated piece, and the pipe ACL is what lets an unprivileged UI reach it.
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent shellexec
; App-triggered updates are silent, so the postinstall entry above is skipped.
; Relaunch only when the updater supplied its private marker.
Filename: "{app}\{#MyAppExeName}"; Parameters: "--from-updater"; WorkingDir: "{app}"; Flags: nowait shellexec; Check: ShouldRelaunchApp

[UninstallRun]
; Order matters, and it matters for the *old* build: a machine upgrading from
; 1.5.x can still have persistent fail-closed filters installed. If the service
; were deleted while those stayed, the machine would lose all networking with no
; binary left that knows how to remove them.
; 1. Purge filters while the service binary still exists.
Filename: "{app}\{#ServiceExeName}"; Parameters: "--purge-filters"; Flags: runhidden waituntilterminated; RunOnceId: "PurgeFilters"
; 2. Ask SCM to stop it. `sc stop` returns before the process exits, so the
;    wait is done in [Code] (PrepareToUninstall) before this point is reached;
;    this entry only handles the case where the service was never running.
Filename: "{sys}\sc.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#ServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteService"
; 3. Orphan artefacts. `292VPN_Startup` was an elevated scheduled task created
;    by 1.5.x; the firewall rules come from commit 1749aab. Both are removed
;    defensively: `netsh ... delete` returns 1 when the rule is absent, which
;    is fine because the run flag only logs the exit code.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""292VPN_Startup"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveStartupTask"
; The autostart entry lives in the user's hive, which Setup cannot write via
; [Registry] (that section is machine-scoped unless HKCU is explicit). Left
; behind, it would launch a deleted executable at every logon.
Filename: "{sys}\reg.exe"; Parameters: "delete ""HKCU\Software\Microsoft\Windows\CurrentVersion\Run"" /v 292VPN /f"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAutostartValue"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""292VPN - Client - Inbound"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveFwClientIn"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""292VPN - Client - Outbound"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveFwClientOut"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""292VPN - sing-box - Inbound"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveFwSingBoxIn"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""292VPN - sing-box - Outbound"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveFwSingBoxOut"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""292VPN - WireGuard - Inbound"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveFwWireGuardIn"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""292VPN - WireGuard - Outbound"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveFwWireGuardOut"

[UninstallDelete]
Type: files; Name: "{autodesktop}\{#MyAppName}.lnk"
; Machine state owned by the service. `config.json` and profiles in
; LocalAppData belong to the user and are kept: deleting them would lose the
; node list on every uninstall.
Type: filesandordirs; Name: "{commonappdata}\292VPN\runtime"
Type: filesandordirs; Name: "{commonappdata}\292VPN\logs"
Type: filesandordirs; Name: "{commonappdata}\292VPN\diagnostics"
; Left behind by 1.5.x; the new service writes secrets to {commonappdata}.
Type: filesandordirs; Name: "{localappdata}\292VPN\runtime"
Type: filesandordirs; Name: "{localappdata}\292VPN\logs"
Type: filesandordirs; Name: "{localappdata}\292VPN\cache"
; WireGuard configs contain a device private key.
Type: filesandordirs; Name: "{commonappdata}\292VPN\WireGuard"

[Code]
function IsDigitsOnly(const S: string): Boolean;
var
  I: Integer;
begin
  Result := Length(S) > 0;
  for I := 1 to Length(S) do
  begin
    if (S[I] < '0') or (S[I] > '9') then
    begin
      Result := False;
      Exit;
    end;
  end;
end;

function ShouldRelaunchApp: Boolean;
var
  OldProcessId: string;
  ResultCode: Integer;
begin
  Result := False;
  if not WizardSilent or
    (ExpandConstant('{param:RELAUNCHAPP|0}') <> '1') then
    Exit;

  OldProcessId := ExpandConstant('{param:OLDPID|}');
  if (not IsDigitsOnly(OldProcessId)) or (Length(OldProcessId) > 10) then
    Exit;

  { Avoid racing the old instance's single-instance mutex during cleanup. }
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -Command "$deadline=(Get-Date).AddSeconds(30); ' +
    'while((Get-Process -Id ' + OldProcessId + ' -ErrorAction SilentlyContinue) -and ' +
    '(Get-Date) -lt $deadline){Start-Sleep -Milliseconds 200}; ' +
    'if(Get-Process -Id ' + OldProcessId + ' -ErrorAction SilentlyContinue){exit 1}"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

function IsServiceInstalled(const ServiceName: string): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'query ' + ServiceName,
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

{ The service name is shared with 1.5.x, so before touching it we must be sure it
  is *our* service. `qc` on a foreign service that happens to use the name would
  otherwise have its binPath rewritten. }
function IsExpectedService: Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'qc {#ServiceName}', '', SW_HIDE,
    ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
  if Result and
     (not FileExists(ExpandConstant('{app}\{#ServiceExeName}'))) and
     (not FileExists(ExpandConstant('{app}\292VPN.Service.exe'))) then
    Result := False;
end;

function IsWireGuardInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{autopf}\WireGuard\wireguard.exe'));
end;

{ Stop the service and wait for the process to actually exit. `sc stop` only
  sends the control, and Inno would otherwise replace the binary while it is
  still mapped by a running process. }
function StopServiceAndWait: Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -Command "' +
    '$ErrorActionPreference=''Stop''; try {' +
    '$s=Get-Service -Name ''{#ServiceName}'' -ErrorAction Stop; $s.Refresh(); ' +
    'if($s.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped){' +
    'if($s.Status -ne [System.ServiceProcess.ServiceControllerStatus]::StopPending){$s.Stop()}; ' +
    '$s.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30))}; ' +
    '$s.Refresh(); if($s.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped){exit 1}; exit 0' +
    '} catch {exit 1}"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := Result and (ResultCode = 0);
end;

{ Stop any lingering 292VPN client / engine processes that keep binaries locked.
  The UI intercepts WM_CLOSE to hide in the system tray, so Inno's Restart
  Manager cannot terminate it cleanly on its own. Each process name is killed
  in its own call and waited on until exit so image mappings are actually gone
  before Inno copies files. }
procedure KillProcessImage(const ImageName: string);
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'),
    '/F /T /IM ' + ImageName,
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure StopRunningProcesses;
var
  ResultCode: Integer;
begin
  KillProcessImage('{#MyAppExeName}');
  KillProcessImage('292VPN.exe');
  KillProcessImage('sing-box.exe');
  KillProcessImage('292vpnctl.exe');
  KillProcessImage('292VPN-VoiceProbe.exe');
  { Wait up to 5s for processes to fully disappear and release file handles. }
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -Command "' +
    '$names=@(''292vpn-ui'',''292VPN'',''sing-box'',''292vpnctl'',''292VPN-VoiceProbe''); ' +
    '$deadline=(Get-Date).AddSeconds(5); ' +
    'while((Get-Date) -lt $deadline){' +
    '$p=Get-Process -Name $names -ErrorAction SilentlyContinue; ' +
    'if(-not $p){break}; ' +
    '$p | Stop-Process -Force -ErrorAction SilentlyContinue; ' +
    'Start-Sleep -Milliseconds 150}"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  { Stop UI / helper processes first so Inno's CloseApplications / file-copy
    steps never see a tray-hidden 292vpn-ui.exe holding the executable open. }
  StopRunningProcesses;
  if IsServiceInstalled('{#ServiceName}') then
  begin
    if not IsExpectedService then
    begin
      Result := 'An unexpected service already uses the {#ServiceName} name.';
      Exit;
    end;
    if not StopServiceAndWait then
    begin
      { Fall back to killing the service process if SCM timed out in StopPending. }
      KillProcessImage('{#ServiceExeName}');
      KillProcessImage('292VPN.Service.exe');
      Sleep(500);
      if not StopServiceAndWait then
      begin
        Result := 'Unable to stop {#ServiceName} before updating.';
        Exit;
      end;
    end;
  end;
  { Kill any sing-box / helper process that may have lingered after service stop. }
  StopRunningProcesses;
end;

function InitializeUninstall: Boolean;
var
  ResultCode: Integer;
begin
  Result := True;
  if IsServiceInstalled('{#ServiceName}') then
  begin
    { Purge first. If this is skipped the filters outlive the binary and the
      machine stays offline; there is no second chance once [UninstallRun]
      has deleted the exe. }
    if FileExists(ExpandConstant('{app}\{#ServiceExeName}')) then
    begin
      if not Exec(ExpandConstant('{app}\{#ServiceExeName}'), '--purge-filters',
        '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      begin
        if MsgBox('292VPN could not remove its network filters. ' +
          'Continuing may leave this computer without internet access.' + #13#10#13#10 +
          'Continue uninstalling anyway?', mbConfirmation, MB_YESNO) = IDNO then
        begin
          Result := False;
          Exit;
        end;
      end;
    end;
    StopServiceAndWait;
  end;
  StopRunningProcesses;
end;

procedure VerifyInstalledFiles;
var
  AppDir: string;
begin
  AppDir := ExpandConstant('{app}\');
  if not FileExists(AppDir + '{#MyAppExeName}') then
    RaiseException('Installation is incomplete: {#MyAppExeName} is missing.');
  if not FileExists(AppDir + '{#ServiceExeName}') then
    RaiseException('Installation is incomplete: {#ServiceExeName} is missing.');
  if not FileExists(AppDir + 'sing-box.exe') then
    RaiseException('Installation is incomplete: sing-box.exe is missing.');
  if not FileExists(AppDir + 'wintun.dll') then
    RaiseException('Installation is incomplete: wintun.dll is missing.');
  if not FileExists(AppDir + 'libcronet.dll') then
    RaiseException('Installation is incomplete: libcronet.dll is missing.');
  if not FileExists(AppDir + 'third_party_manifest.json') then
    RaiseException('Installation is incomplete: third_party_manifest.json is missing.');
  if not FileExists(AppDir + 'update_sources.json') then
    RaiseException('Installation is incomplete: update_sources.json is missing.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    VerifyInstalledFiles;
    { The daemon's `reconcile_autostart` repairs `292VPN_Startup` automatically
      if it was pointing at the old 1.5.x `292VPN.exe`, while preserving the
      user's enabled elevated logon task across 2.x upgrades. }
  end;
end;

procedure InstallWireGuard;
var
  ResultCode: Integer;
begin
  WizardForm.StatusLabel.Caption := 'Installing WireGuard for Windows...';
  if not Exec(ExpandConstant('{sys}\msiexec.exe'),
    '/i "' + ExpandConstant('{tmp}\wireguard-amd64-1.1.msi') +
    '" /qn /norestart REBOOT=ReallySuppress DO_NOT_LAUNCH=1',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    RaiseException('Could not start the WireGuard installer.');
  end;

  { 3010 is "success, reboot required", which the TUN driver always reports on
    a machine that has never had it installed. }
  if (ResultCode <> 0) and (ResultCode <> 3010) then
  begin
    RaiseException(Format('WireGuard installation failed with code %d.', [ResultCode]));
  end;

  if not IsWireGuardInstalled then
  begin
    RaiseException('WireGuard installation completed but wireguard.exe was not found.');
  end;
end;
