//! The fixed PowerShell scripts. Nothing is ever put into a script's text at run time, with one
//! exception for the elevated scripts ([`crate::ps::elevated_parameters`]): a single Base64
//! literal whose alphabet cannot leave its quotes. The helper's scripts read their data as JSON
//! from standard input; the elevated ones decode that literal. Every script checks its data again.
//!
//! Every script's **first statement** is [`MODULE_PATH`]: modules are then only loaded from the
//! system folder, never from the user's `Documents\WindowsPowerShell\Modules` or
//! `%ProgramFiles%\WindowsPowerShell\Modules`, which PowerShell would search first (an elevated
//! or SYSTEM PowerShell would otherwise auto-load a module that the user's account can write).
//!
//! The owner's password and product key never pass through a script: the answer media is written
//! by Rust ([`crate::unattend`], [`crate::iso9660`]).

/// One script: a name for errors and the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Script {
    pub name: &'static str,
    pub body: &'static str,
}

/// The first statement of every script: plain .NET and string concatenation, no cmdlet (so no
/// module can be loaded before it).
pub const MODULE_PATH: &str = r#"$env:PSModulePath=[Environment]::SystemDirectory+'\WindowsPowerShell\v1.0\Modules'
"#;

/// Before every helper script (after [`MODULE_PATH`]): strict errors, UTF-8 JSON in on stdin
/// (`$in`), `Out-Json` out. An error ends the script with exit code 1 and its message as plain
/// UTF-8 on standard error (with `-EncodedCommand`, PowerShell's own report is CLIXML).
pub const PRELUDE: &str = r#"$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$u=New-Object Text.UTF8Encoding($false)
trap{$b=$u.GetBytes($_.Exception.Message+"`n");$s=[Console]::OpenStandardError();$s.Write($b,0,$b.Length);$s.Flush();exit 1}
$in=(New-Object IO.StreamReader([Console]::OpenStandardInput(),$u)).ReadToEnd()|ConvertFrom-Json
function Out-Json($o){$b=$u.GetBytes(($o|ConvertTo-Json -Compress -Depth 6));$s=[Console]::OpenStandardOutput();$s.Write($b,0,$b.Length);$s.Flush()}
"#;

/// Folder checks shared by the helper's and the elevated scripts.
/// - `Test-AdminOnly`: not a link, owned by SYSTEM or Administrators, and no other account (VM
///   accounts `S-1-5-83-*` and TrustedInstaller aside) holds any write, delete or permission
///   right on it. Also aside: what Hyper-V itself adds to a VM's folder (its capability SID, and
///   an inherit-only `CREATOR OWNER`, which gives nothing on the folder).
/// - `New-AdminOnlySecurity`: SYSTEM and Administrators full (and Users read/execute), protected,
///   owner Administrators. Used **at creation** (`[IO.Directory]::CreateDirectory(path, sd)`), so
///   the folder never exists with a looser descriptor.
/// - `Test-ParentSafe`: no other account may delete or rename what is in the parent (delete-child,
///   permission or owner rights, full control) and the parent's owner is SYSTEM, Administrators
///   or TrustedInstaller, so the admin-only folder can't be swapped.
/// - `Remove-VmFolder`: the elevated delete the owner confirmed. The folder may have gained rights
///   since the helper made it (Hyper-V's own; Explorer adds the user's full control, inherited,
///   when the user opens it), so the user's own unelevated processes can change it while it is
///   deleted. Nothing is re-ACLed (a hard link would carry that outside) and nothing is deleted
///   through a path the user could have redirected:
///   - `Lock-Dir` pins a folder: it holds a new delete-on-close file in it, opened without
///     sharing, and checks the file's final path (`GetFinalPathNameByHandleW`, declared in memory:
///     `Add-Type` would compile through the user's writable `%TEMP%`) and that the folder is not
///     a link. While that file is open, NTFS refuses to rename the folder or any folder above it
///     and to make the non-empty folder a junction, so its path stays that folder. If a link was
///     swapped in before the check, the file landed elsewhere and is deleted again on close.
///   - `Remove-Pinned` lists a pinned folder (the listing's attributes don't follow links), deletes
///     files and links by name (`DeleteFile`/`RemoveDirectory` act on the link itself), and only
///     descends into a folder after pinning it; a folder is removed after its own file is closed.
///     A name ending in `.` or space (which Win32 would rewrite) stops it.
///   - Owner SYSTEM or Administrators is checked once the folder is pinned. A refusal throws
///     `unsafe: ...` (exit 13 in the scripts); a failed delete is any other error.
pub const FOLDER_FUNCTIONS: &str = r#"$adminSids=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$hyperVSid='S-1-15-3-1024-2268835264-3721307629-241982045-173645152-1490879176-104643441-2915960892-1612460704'
function Test-AdminOnly([string]$p){
$i=Get-Item -LiteralPath $p -Force
if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'folder is a link'}
$a=Get-Acl -LiteralPath $p
$o=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value
if(@('S-1-5-18','S-1-5-32-544') -notcontains $o){throw 'folder owner is not an administrator'}
foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
$s=$r.IdentityReference.Value
if($r.AccessControlType -ne 'Allow' -or $adminSids -contains $s -or $s -like 'S-1-5-83-*' -or $s -eq $hyperVSid){continue}
if($s -eq 'S-1-3-0' -and ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)){continue}
if(([int64]$r.FileSystemRights -band 0x500D0156) -ne 0){throw 'folder is writable by others'}}}
function Test-ParentSafe([string]$p){
$a=Get-Acl -LiteralPath $p
if($adminSids -notcontains $a.GetOwner([Security.Principal.SecurityIdentifier]).Value){throw 'the drive root is not owned by an administrator'}
foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
$s=$r.IdentityReference.Value
if($r.AccessControlType -ne 'Allow' -or $adminSids -contains $s){continue}
if($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly){continue}
if(([int64]$r.FileSystemRights -band 0x100C0040) -ne 0){throw 'other accounts may rename or delete folders on this drive'}}}
function New-AdminOnlySecurity([bool]$users){
$s=New-Object Security.AccessControl.DirectorySecurity
$s.SetAccessRuleProtection($true,$false)
$s.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
foreach($x in 'S-1-5-18','S-1-5-32-544'){$s.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$x,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))}
if($users){$s.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]'S-1-5-32-545','ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')))}
$s}
"#;

/// The delete half of the folder functions (`Get-FinalPath`, `Lock-Dir`, `Remove-Pinned`,
/// `Remove-VmFolder`, see [`FOLDER_FUNCTIONS`]): in the helper scripts, and in an elevated script
/// only if it calls `Remove-VmFolder` ([`crate::ps::elevated_text`]), which keeps the install's
/// command line short.
pub const FOLDER_DELETE_FUNCTIONS: &str = r#"function Get-FinalPath([IntPtr]$h){
if(-not $script:fpn){$t=[AppDomain]::CurrentDomain.DefineDynamicAssembly((New-Object Reflection.AssemblyName 'fpn'),'Run').DefineDynamicModule('fpn').DefineType('Fpn','Public,Class')
$t.DefinePInvokeMethod('GetFinalPathNameByHandleW','kernel32.dll','Public,Static','Standard',[int],[Type[]]@([IntPtr],[Text.StringBuilder],[int],[int]),'Winapi','Unicode').SetImplementationFlags('PreserveSig')
$script:fpn=$t.CreateType()}
$b=New-Object Text.StringBuilder 1024
$n=$script:fpn::GetFinalPathNameByHandleW($h,$b,1024,0)
if($n -le 0 -or $n -ge 1024){throw 'unsafe: no final path'}
$b.ToString()}
function Lock-Dir([string]$p){
$r=[IO.FileAttributes]::ReparsePoint
if((Get-Item -LiteralPath $p -Force).Attributes -band $r){throw 'unsafe: link in the VM folder'}
$n=$p+'\agettalk-delete-'+[guid]::NewGuid().ToString('N')
$f=New-Object IO.FileStream($n,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,1,[IO.FileOptions]::DeleteOnClose)
try{if((Get-FinalPath $f.SafeFileHandle.DangerousGetHandle()) -cne '\\?\'+$n -or ((Get-Item -LiteralPath $p -Force).Attributes -band $r)){throw 'unsafe: the VM folder changed'}}catch{$f.Close();throw}
$f}
function Remove-Pinned([string]$p,[string]$keep){
foreach($c in (New-Object IO.DirectoryInfo $p).GetFileSystemInfos()){$n=$c.Name
if($n -ceq $keep){continue}
if($n -match '[. ]$'){throw 'unsafe: odd name in the VM folder'}
$q=$p+'\'+$n;$a=$c.Attributes
if(-not($a -band [IO.FileAttributes]::Directory)){[IO.File]::Delete($q)}
elseif($a -band [IO.FileAttributes]::ReparsePoint){[IO.Directory]::Delete($q)}
else{$g=Lock-Dir $q;try{Remove-Pinned $q ([IO.Path]::GetFileName($g.Name))}finally{$g.Close()};[IO.Directory]::Delete($q)}}}
function Remove-VmFolder([string]$p){
$f=Lock-Dir $p
try{if(@('S-1-5-18','S-1-5-32-544') -notcontains (Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value){throw 'unsafe: folder owner is not an administrator'}
Remove-Pinned $p ([IO.Path]::GetFileName($f.Name))}finally{$f.Close()}
[IO.Directory]::Delete($p)}
"#;

/// The PC's state, read **without** rights by the GUI: edition, Hyper-V, the helper service,
/// memory, fixed drives.
pub const HOST_CHECK: Script = Script {
    name: "host check",
    body: r#"$cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$cs=Get-CimInstance Win32_ComputerSystem
$os=Get-CimInstance Win32_OperatingSystem
$vmms=Get-Service -Name vmms -ErrorAction SilentlyContinue
$h=Get-Service -Name AgettalkVmHelper -ErrorAction SilentlyContinue
$drv=@()
foreach($x in [IO.DriveInfo]::GetDrives()){if($x.DriveType -eq 'Fixed' -and $x.IsReady){$drv+=@{letter=$x.Name.Substring(0,1);freeBytes=[int64]$x.AvailableFreeSpace;format=[string]$x.DriveFormat}}}
$vs='';if($vmms){$vs=[string]$vmms.Status}
$hs='';if($h){$hs=[string]$h.Status}
Out-Json @{edition=[string]$cv.EditionID;hypervisor=[bool]$cs.HypervisorPresent;vmms=$vs;helper=$hs;ramMb=[int64]($cs.TotalPhysicalMemory/1MB);freeRamMb=[int64]($os.FreePhysicalMemory/1KB);drives=$drv}
"#,
};

/// Helper: `X:\AGETTALK-VM`. The drive root must not let other accounts rename or delete
/// folders. A missing folder is created with its admin-only descriptor in the same call; an
/// existing one must pass `Test-AdminOnly` (so one that a user made, or a link, is refused) and
/// hold only the helper's own names. Free space out.
pub const PREPARE_ROOT: Script = Script {
    name: "prepare VM folder",
    body: r#"$r=[string]$in.root
if($r -cnotmatch '^[A-Z]:\\AGETTALK-VM$'){throw 'bad folder'}
$d=New-Object IO.DriveInfo($r.Substring(0,1))
if($d.DriveType -ne 'Fixed' -or @('NTFS','ReFS') -notcontains $d.DriveFormat){throw 'the drive must be a fixed NTFS drive'}
Test-ParentSafe $r.Substring(0,3)
if(-not(Test-Path -LiteralPath $r)){[void][IO.Directory]::CreateDirectory($r,(New-AdminOnlySecurity $false))}
Test-AdminOnly $r
$known=@('install.iso','answer.iso','tools.iso','disk.vhdx','agettalk-desktop')
foreach($c in Get-ChildItem -LiteralPath $r -Force){
if($known -notcontains $c.Name){throw ('unexpected item in the VM folder: '+$c.Name)}
if($c.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'link in the VM folder'}}
Out-Json @{free=[int64]$d.AvailableFreeSpace}
"#,
};

/// Helper: mounts the copied ISO read-only, checks the Microsoft signatures of the boot files
/// and reads the editions of `install.wim`/`install.esd`, then dismounts it.
pub const ISO_INFO: Script = Script {
    name: "read ISO",
    body: r#"$p=[string]$in.iso
$img=Mount-DiskImage -ImagePath $p -Access ReadOnly -StorageType ISO -PassThru
try{
$v=$img|Get-Volume
$b=[string]$v.Path;if($v.DriveLetter){$b=[string]$v.DriveLetter+':\'}
$sig=@()
foreach($f in 'efi\boot\bootx64.efi','sources\setup.exe'){
$x=Join-Path $b $f;$ok=$false
if(Test-Path -LiteralPath $x){$s=Get-AuthenticodeSignature -LiteralPath $x;$ok=($s.Status -eq 'Valid') -and ($s.SignerCertificate.Subject -match 'O=Microsoft Corporation')}
$sig+=@{file=$f;ok=[bool]$ok}}
$w=Join-Path $b 'sources\install.wim'
if(-not(Test-Path -LiteralPath $w)){$w=Join-Path $b 'sources\install.esd'}
if(-not(Test-Path -LiteralPath $w)){throw 'no install image on the ISO'}
$e=@()
foreach($i in Get-WindowsImage -ImagePath $w){
$d=Get-WindowsImage -ImagePath $w -Index $i.ImageIndex
$e+=@{index=[int]$i.ImageIndex;name=[string]$i.ImageName;arch=[int]$d.Architecture;language=[string]@($d.Languages)[[int]$d.DefaultLanguageIndex]}}
Out-Json @{signatures=$sig;editions=$e}
}finally{Dismount-DiskImage -ImagePath $p|Out-Null}
"#,
};

/// Helper: dismounts the copied ISO (after [`ISO_INFO`] failed or was killed at its time limit).
pub const DISMOUNT: Script = Script {
    name: "dismount ISO",
    body: r#"$p=[string]$in.iso
if(Test-Path -LiteralPath $p){Dismount-DiskImage -ImagePath $p -ErrorAction SilentlyContinue|Out-Null}
Out-Json @{ok=$true}
"#,
};

/// Helper: makes the VM (generation 2, Secure Boot with the Windows template, a virtual TPM with
/// a local key protector, static memory, 2 processors, no network until [`CONNECT_NETWORK`]), puts the two ISOs in
/// DVD drives with the install ISO first, lets the owner's account open its window, and removes
/// what **this run** made if a step fails.
pub const CREATE_VM: Script = Script {
    name: "create VM",
    body: r#"$name='agettalk-desktop'
if(Get-VM -Name $name -ErrorAction SilentlyContinue){throw 'a VM with this name already exists'}
$vhd=[string]$in.vhd
if(Test-Path -LiteralPath $vhd){throw 'the VM disk already exists'}
$vm=$null;$madeVhd=$false
try{
New-VHD -Path $vhd -SizeBytes ([uint64]$in.diskGb*1GB) -Dynamic|Out-Null
$madeVhd=$true
$vm=New-VM -Name $name -Generation 2 -MemoryStartupBytes ([int64]$in.ramMb*1MB) -VHDPath $vhd -Path ([string]$in.root)
Set-VM -VM $vm -ProcessorCount ([Math]::Min(4,[Environment]::ProcessorCount)) -StaticMemory -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown -Notes 'agettalk desktop VM'
Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
Enable-VMTPM -VM $vm
$gs=Get-VMIntegrationService -VM $vm|Where-Object{$_.Id -like '*6C09BB55-D683-4DA0-8931-C9BF705F6480'}
if($gs){Disable-VMIntegrationService -VMIntegrationService $gs}
$dvd=Add-VMDvdDrive -VM $vm -Path ([string]$in.iso) -Passthru
Add-VMDvdDrive -VM $vm -Path ([string]$in.answer)
Set-VMFirmware -VM $vm -FirstBootDevice $dvd
$who=(New-Object Security.Principal.SecurityIdentifier([string]$in.ownerSid)).Translate([Security.Principal.NTAccount]).Value
Grant-VMConnectAccess -VMId $vm.Id -UserName $who
Out-Json @{id=[string]$vm.Id.Guid}
}catch{
if($vm){Remove-VM -VM $vm -Force -ErrorAction SilentlyContinue}
if($madeVhd -and (Test-Path -LiteralPath $vhd)){Remove-Item -LiteralPath $vhd -Force -ErrorAction SilentlyContinue}
throw}
"#,
};

/// Helper: the id of the helper's VM if one exists (name **and** notes), after [`CREATE_VM`]
/// failed or was killed, so that the VM is never left without its record.
pub const FIND_VM: Script = Script {
    name: "find VM",
    body: r#"$vm=Get-VM -Name 'agettalk-desktop' -ErrorAction SilentlyContinue|Where-Object{$_.Notes -eq 'agettalk desktop VM'}|Select-Object -First 1
$id='';if($vm){$id=[string]$vm.Id.Guid}
Out-Json @{id=$id}
"#,
};

/// Helper: turns the VM on (if off) and presses Space for `seconds` so that "Press any key to
/// boot from CD or DVD" goes to the install ISO.
pub const BOOT_KEYS: Script = Script {
    name: "first start",
    body: r#"$vm=Get-VM -Id ([string]$in.id)
if($vm.State -ne 'Running'){Start-VM -VM $vm}
$end=(Get-Date).AddSeconds([int]$in.seconds);$n=0;$kb=$null
while((Get-Date) -lt $end){
if(-not $kb){$kb=Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_Keyboard|Where-Object{$_.SystemName -eq $vm.Id.Guid}}
if($kb){Invoke-CimMethod -InputObject $kb -MethodName TypeKey -Arguments @{KeyCode=[uint32]32}|Out-Null;$n++}
Start-Sleep -Milliseconds 700}
Out-Json @{keys=$n}
"#,
};

/// Helper: the VM's state, its disk size and whether the guest said that setup is done (the
/// guest's `...\Virtual Machine\Guest` values arrive in `GuestExchangeItems`).
pub const VM_STATE: Script = Script {
    name: "VM state",
    body: r#"$vm=Get-VM -Id ([string]$in.id) -ErrorAction SilentlyContinue
if(-not $vm){Out-Json @{exists=$false};return}
$done=$false
$kvp=Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_KvpExchangeComponent|Where-Object{$_.SystemName -eq $vm.Id.Guid}
if($kvp){foreach($x in @($kvp.GuestExchangeItems)){if(-not $x){continue}
$xml=[xml]$x;$n=($xml.INSTANCE.PROPERTY|Where-Object{$_.NAME -eq 'Name'}).VALUE;$v=($xml.INSTANCE.PROPERTY|Where-Object{$_.NAME -eq 'Data'}).VALUE
if($n -eq 'AgettalkSetup' -and $v -eq 'done'){$done=$true}}}
$size=0;$hd=Get-VMHardDiskDrive -VM $vm|Select-Object -First 1
if($hd -and $hd.Path){$size=(Get-Item -LiteralPath $hd.Path).Length}
Out-Json @{exists=$true;state=[string]$vm.State;uptime=[int64]$vm.Uptime.TotalSeconds;memoryMb=[int64]($vm.MemoryStartup/1MB);vhdBytes=[int64]$size;setupDone=$done}
"#,
};

/// Helper: after the install, takes both ISOs out of the DVD drives (the VM may run).
pub const EJECT: Script = Script {
    name: "eject install media",
    body: r#"$vm=Get-VM -Id ([string]$in.id)
foreach($d in Get-VMDvdDrive -VM $vm){if($d.Path){Set-VMDvdDrive -VMDvdDrive $d -Path $null}}
Out-Json @{ok=$true}
"#,
};

/// Helper: after the install, puts the VM's network adapter on the Default Switch.
pub const CONNECT_NETWORK: Script = Script {
    name: "connect network",
    body: r#"$vm=Get-VM -Id ([string]$in.id)
$sw=Get-VMSwitch -Id 'c08cb7b8-9b3c-408e-8e30-5e16a3aeb444' -ErrorAction SilentlyContinue
if($sw){Get-VMNetworkAdapter -VM $vm|Connect-VMNetworkAdapter -SwitchName $sw.Name}
Out-Json @{ok=$true}
"#,
};

/// Helper: puts the tools disc (`X:\AGETTALK-VM\tools.iso`, written by the helper) into an
/// empty DVD drive of the VM (the install's two drives stay after [`EJECT`]), else adds a
/// drive. The VM may run (a media change).
pub const ATTACH_TOOLS: Script = Script {
    name: "attach tools disc",
    body: r#"$p=[string]$in.iso
if($p -cnotmatch '^[A-Z]:\\AGETTALK-VM\\tools\.iso$'){throw 'bad tools disc path'}
$vm=Get-VM -Id ([string]$in.id)
$d=Get-VMDvdDrive -VM $vm|Where-Object{-not $_.Path}|Select-Object -First 1
if($d){Set-VMDvdDrive -VMDvdDrive $d -Path $p}else{Add-VMDvdDrive -VM $vm -Path $p}
Out-Json @{ok=$true}
"#,
};

/// Helper: takes the tools disc out of every DVD drive that holds it (only that file; a disc
/// the owner put in stays). A VM that is gone has nothing to take out.
pub const EJECT_TOOLS: Script = Script {
    name: "eject tools disc",
    body: r#"$p=[string]$in.iso
$vm=Get-VM -Id ([string]$in.id) -ErrorAction SilentlyContinue
if($vm){foreach($d in Get-VMDvdDrive -VM $vm){if($d.Path -and ([string]$d.Path -eq $p)){Set-VMDvdDrive -VMDvdDrive $d -Path $null}}}
Out-Json @{ok=$true}
"#,
};

pub const START: Script = Script {
    name: "start VM",
    body: r#"Start-VM -VM (Get-VM -Id ([string]$in.id));Out-Json @{ok=$true}
"#,
};

/// A shutdown through the guest's shutdown service (no power cut).
pub const STOP: Script = Script {
    name: "stop VM",
    body: r#"Stop-VM -VM (Get-VM -Id ([string]$in.id)) -Force;Out-Json @{ok=$true}
"#,
};

/// Before [`DESKTOP_WORKER`] (after [`MODULE_PATH`]): strict errors, standard input read line by
/// line (`$rd`), `Say` writes one JSON line. (The helper scripts' prelude reads all of standard
/// input first, which a worker can't.)
pub const WORKER_PRELUDE: &str = r#"$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$u=New-Object Text.UTF8Encoding($false)
$rd=New-Object IO.StreamReader([Console]::OpenStandardInput(),$u)
$so=[Console]::OpenStandardOutput()
function Say($o){$b=$u.GetBytes(($o|ConvertTo-Json -Compress -Depth 4)+"`n");$so.Write($b,0,$b.Length);$so.Flush()}
"#;

/// Helper (SYSTEM), long-running: the VM's screen and input through Hyper-V's WMI
/// (`crate::desktop`). The first line names the VM by the helper's **stored id**; the VM must
/// also carry the helper's name. Then one command per line, one answer per line; a screen's raw
/// RGB565 bytes follow its answer line (`bytes`). Commands: `size`, `shot{w,h}`, `move{x,y}`,
/// `click{x,y,button,count}`, `drag{x,y,toX,toY}`, `scroll{x,y,delta}`, `keys{mods,key}`,
/// `text{parts:[{t}|{k}]}` (checked by the helper before they get here). It never starts a
/// program in the guest and never names another VM.
///
/// Method and parameter names are exactly those of `Get-CimClass` ([`WMI_METHODS`]; checked by
/// the tests, against this PC's WMI by an ignored one). There is no double-click method: a double
/// click is two `ClickButton` calls a moment apart.
pub const DESKTOP_WORKER: Script = Script {
    name: "desktop worker",
    body: r#"$ns='root\virtualization\v2'
$first=$rd.ReadLine()|ConvertFrom-Json
$id=[string]$first.id
if($id -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'){Say @{ok=$false;error='bad VM id'};exit 1}
$cs=Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem|Where-Object{$_.Name -eq $id}|Select-Object -First 1
if(-not $cs -or $cs.ElementName -cne 'agettalk-desktop'){Say @{ok=$false;error='the VM was not found'};exit 1}
$svc=Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemManagementService|Select-Object -First 1
function Dev($c){Get-CimAssociatedInstance -InputObject $cs -ResultClassName $c|Select-Object -First 1}
function Running{$x=Get-CimInstance -InputObject $cs;[int]$x.EnabledState -eq 2}
function Ok($r){if($r -and $r.ReturnValue -ne 0){throw ('WMI '+[string]$r.ReturnValue)}}
function Pos($m,$x,$y){Ok (Invoke-CimMethod -InputObject $m -MethodName SetAbsolutePosition -Arguments @{HorizontalPosition=[int]$x;VerticalPosition=[int]$y})}
Say @{ok=$true}
while($true){
$line=$rd.ReadLine();if($null -eq $line){break}
try{
$c=$line|ConvertFrom-Json;$op=[string]$c.op
if($op -eq 'size'){$h=Dev 'Msvm_VideoHead';$run=[bool](Running);Say @{ok=$true;running=$run;w=[int]$h.CurrentHorizontalResolution;h=[int]$h.CurrentVerticalResolution};continue}
if(-not (Running)){Say @{ok=$false;running=$false;error='the VM is not running'};continue}
switch($op){
'shot'{$vs=Get-CimAssociatedInstance -InputObject $cs -ResultClassName Msvm_VirtualSystemSettingData|Where-Object{$_.VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized'}|Select-Object -First 1
$r=Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -Arguments @{TargetSystem=$vs;WidthPixels=[uint16]$c.w;HeightPixels=[uint16]$c.h}
Ok $r;$d=[byte[]]$r.ImageData;Say @{ok=$true;bytes=$d.Length};$so.Write($d,0,$d.Length);$so.Flush()}
'move'{Pos (Dev 'Msvm_SyntheticMouse') $c.x $c.y;Say @{ok=$true}}
'click'{$m=Dev 'Msvm_SyntheticMouse';Pos $m $c.x $c.y;$b=[uint32]$c.button
Ok (Invoke-CimMethod -InputObject $m -MethodName ClickButton -Arguments @{ButtonIndex=$b})
if([int]$c.count -eq 2){Start-Sleep -Milliseconds 60;Ok (Invoke-CimMethod -InputObject $m -MethodName ClickButton -Arguments @{ButtonIndex=$b})}
Say @{ok=$true}}
'drag'{$m=Dev 'Msvm_SyntheticMouse';Pos $m $c.x $c.y
Ok (Invoke-CimMethod -InputObject $m -MethodName SetButtonState -Arguments @{ButtonIndex=[uint32]1;IsDown=$true})
try{for($i=1;$i -le 8;$i++){Pos $m ([int]$c.x+([int]$c.toX-[int]$c.x)*$i/8) ([int]$c.y+([int]$c.toY-[int]$c.y)*$i/8);Start-Sleep -Milliseconds 30}}
finally{Invoke-CimMethod -InputObject $m -MethodName SetButtonState -Arguments @{ButtonIndex=[uint32]1;IsDown=$false}|Out-Null}
Say @{ok=$true}}
'scroll'{$m=Dev 'Msvm_SyntheticMouse';Pos $m $c.x $c.y;Ok (Invoke-CimMethod -InputObject $m -MethodName SetScrollPosition -Arguments @{ScrollPositionDelta=[int]$c.delta});Say @{ok=$true}}
'keys'{$k=Dev 'Msvm_Keyboard';$held=New-Object Collections.ArrayList
try{foreach($x in @($c.mods)){Ok (Invoke-CimMethod -InputObject $k -MethodName PressKey -Arguments @{KeyCode=[uint32]$x});[void]$held.Insert(0,[uint32]$x)}
Ok (Invoke-CimMethod -InputObject $k -MethodName TypeKey -Arguments @{KeyCode=[uint32]$c.key})}
finally{foreach($x in $held){Invoke-CimMethod -InputObject $k -MethodName ReleaseKey -Arguments @{KeyCode=$x}|Out-Null}}
Say @{ok=$true}}
'text'{$k=Dev 'Msvm_Keyboard'
foreach($p in @($c.parts)){if($null -ne $p.t){Ok (Invoke-CimMethod -InputObject $k -MethodName TypeText -Arguments @{AsciiText=[string]$p.t})}else{Ok (Invoke-CimMethod -InputObject $k -MethodName TypeKey -Arguments @{KeyCode=[uint32]$p.k})}}
Say @{ok=$true}}
default{Say @{ok=$false;error='unknown command'}}
}
}catch{Say @{ok=$false;error=[string]$_.Exception.Message}}
}
"#,
};

/// The Hyper-V WMI methods that [`DESKTOP_WORKER`] and [`BOOT_KEYS`] call: (class, method, the
/// input parameters in `Get-CimClass`'s spelling). Every one is required.
pub const WMI_METHODS: &[(&str, &str, &[&str])] = &[
    (
        "Msvm_SyntheticMouse",
        "SetAbsolutePosition",
        &["HorizontalPosition", "VerticalPosition"],
    ),
    ("Msvm_SyntheticMouse", "ClickButton", &["ButtonIndex"]),
    (
        "Msvm_SyntheticMouse",
        "SetButtonState",
        &["ButtonIndex", "IsDown"],
    ),
    (
        "Msvm_SyntheticMouse",
        "SetScrollPosition",
        &["ScrollPositionDelta"],
    ),
    ("Msvm_Keyboard", "PressKey", &["KeyCode"]),
    ("Msvm_Keyboard", "ReleaseKey", &["KeyCode"]),
    ("Msvm_Keyboard", "TypeKey", &["KeyCode"]),
    ("Msvm_Keyboard", "TypeText", &["AsciiText"]),
    (
        "Msvm_VirtualSystemManagementService",
        "GetVirtualSystemThumbnailImage",
        &["TargetSystem", "WidthPixels", "HeightPixels"],
    ),
];

/// Every `Invoke-CimMethod ... -MethodName <name> -Arguments @{<k>=...;<k>=...}` of a script:
/// (method, argument names). A method given by a variable comes out as `$...` (refused by the
/// tests: every name must be checkable).
#[cfg(test)]
pub fn cim_calls(body: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for part in body.split("-MethodName ").skip(1) {
        let method: String = part
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
            .collect();
        let mut args = Vec::new();
        let head = part.split("Invoke-CimMethod").next().unwrap_or("");
        if let Some(a) = head.split("-Arguments @{").nth(1) {
            // Keys are at depth 0 of the hashtable, before '='.
            let (mut depth, mut key, mut in_key) = (0i32, String::new(), true);
            for c in a.chars() {
                match c {
                    '{' | '(' | '[' => depth += 1,
                    '}' | ')' | ']' if depth == 0 => break,
                    '}' | ')' | ']' => depth -= 1,
                    '=' if depth == 0 && in_key => {
                        args.push(std::mem::take(&mut key).trim().to_owned());
                        in_key = false;
                    }
                    ';' if depth == 0 => in_key = true,
                    _ if in_key && depth == 0 => key.push(c),
                    _ => {}
                }
            }
        }
        out.push((method, args));
    }
    out
}

/// Before every elevated script (after [`MODULE_PATH`] and `$d='<base64 JSON>'`): strict errors,
/// `$j` (the data), the helper's paths, `Stop-Helper` and `Restore-Helper` (start the service
/// again when its program is there: run in `finally`, so a failed step never leaves it stopped).
pub const ELEVATED_PRELUDE: &str = r#"$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$j=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($d))|ConvertFrom-Json
$pf=[Environment]::GetFolderPath('ProgramFiles');$dir=Join-Path $pf 'agettalk-vm-helper';$exe=Join-Path $dir 'agettalk-vm-helper.exe'
$sf=Join-Path $dir 'state.json'
$svcName='AgettalkVmHelper';$sc=Join-Path ([Environment]::SystemDirectory) 'sc.exe'
function Stop-Helper{$s=Get-Service -Name $svcName -ErrorAction SilentlyContinue
if($s -and $s.Status -ne 'Stopped'){try{Stop-Service -Name $svcName -Force}catch{};$s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60))}}
function Restore-Helper{try{if((Test-Path -LiteralPath $exe) -and (Get-Service -Name $svcName -ErrorAction SilentlyContinue)){Start-Service -Name $svcName}}catch{}}
function Read-State{if(Test-Path -LiteralPath $sf){Get-Content -LiteralPath $sf -Raw -Encoding UTF8|ConvertFrom-Json}else{$null}}
function Find-OurVm{Get-VM -Name 'agettalk-desktop' -ErrorAction SilentlyContinue|Where-Object{$_.Notes -eq 'agettalk desktop VM'}|Select-Object -First 1}
$code=20
"#;

/// After every elevated body: the exit code. The body is `try{$code=@(& { ... ; return N })[-1]}`
/// `catch{$code=20}finally{...}` so that `finally` always runs (an `exit` inside `try` would skip
/// it).
pub const ELEVATED_END: &str = "exit $code\n";

/// Exit codes of the elevated scripts.
pub const EXIT_OK: i64 = 0;
pub const EXIT_BAD_ARGUMENT: i64 = 10;
pub const EXIT_HASH_MISMATCH: i64 = 11;
pub const EXIT_NOT_OURS: i64 = 12;
pub const EXIT_UNSAFE_FOLDER: i64 = 13;
pub const EXIT_VM_EXISTS: i64 = 14;
pub const EXIT_FAILED: i64 = 20;

/// Elevated (one administrator prompt): copies the helper and the guest program from the
/// per-user install into an admin-only `%ProgramFiles%\agettalk-vm-helper` (created with its
/// descriptor), checks that each copy has the SHA-256 that was **built into the GUI** (both are
/// checked before either replaces an earlier copy), records the owner's SID in HKLM, and
/// (re)creates and starts the service with a quoted path and restart-on-failure. On any failure
/// the earlier helper (if any) is started again.
pub const INSTALL_HELPER: Script = Script {
    name: "install helper",
    body: r#"try{$code=@(& {
$sid=[string]$j.sid;$hash=[string]$j.sha256;$src=[string]$j.source;$ghash=[string]$j.guestSha256;$gsrc=[string]$j.guestSource
if($sid -cnotmatch '^S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}$' -or $hash -cnotmatch '^[0-9a-f]{64}$' -or $ghash -cnotmatch '^[0-9a-f]{64}$'){return 10}
foreach($x in @($src,'agettalk-vm-helper.exe'),@($gsrc,'agettalk-vm-guest.exe')){if(-not [IO.Path]::IsPathRooted($x[0]) -or [IO.Path]::GetFileName($x[0]) -ne $x[1] -or $x[0].StartsWith('\\')){return 10}}
Stop-Helper
if(Test-Path -LiteralPath $dir){
if((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){return 13}
Set-Acl -LiteralPath $dir -AclObject (New-AdminOnlySecurity $true)}
else{[void][IO.Directory]::CreateDirectory($dir,(New-AdminOnlySecurity $true))}
Test-AdminOnly $dir
$tmp=$exe+'.new';$gexe=Join-Path $dir 'agettalk-vm-guest.exe';$gtmp=$gexe+'.new'
Copy-Item -LiteralPath $src -Destination $tmp -Force
Copy-Item -LiteralPath $gsrc -Destination $gtmp -Force
if((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hash -or (Get-FileHash -LiteralPath $gtmp -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ghash){Remove-Item -LiteralPath $tmp,$gtmp -Force;return 11}
Move-Item -LiteralPath $tmp -Destination $exe -Force
Move-Item -LiteralPath $gtmp -Destination $gexe -Force
New-Item -Path 'HKLM:\SOFTWARE\AGETTALK\VmHelper' -Force|Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\AGETTALK\VmHelper' -Name OwnerSid -Value $sid
if(-not(Get-Service -Name $svcName -ErrorAction SilentlyContinue)){
New-Service -Name $svcName -BinaryPathName ('"'+$exe+'"') -DisplayName 'agettalk VM helper' -Description 'agettalk desktop VM helper (Hyper-V)' -StartupType Automatic|Out-Null}
& $sc failure $svcName reset= 86400 actions= restart/5000/restart/60000//|Out-Null
& $sc failureflag $svcName 1|Out-Null
Start-Service -Name $svcName
return 0
})[-1]}catch{$code=20}finally{Restore-Helper}
"#,
};

/// Elevated: stops and deletes the service, its folder (with the stored stage), its HKLM key, the
/// guest program's Hyper-V socket registration (made by the helper at start, `crate::hvsock`) and
/// a VM folder without a VM (an imported ISO). Refuses (exit 14) while a VM of the helper exists:
/// delete the VM first, so that it is never left without the record that the delete script needs.
pub const REMOVE_HELPER: Script = Script {
    name: "remove helper",
    body: r#"try{$code=@(& {
$st=Read-State
if(($st -and $st.vmId) -or (Find-OurVm)){return 14}
Stop-Helper
if($st -and $st.drive){$dl=[string]$st.drive
if($dl -cnotmatch '^[A-Z]$'){return 10}
$root=$dl+':\AGETTALK-VM'
if(Test-Path -LiteralPath $root){try{Remove-VmFolder $root}catch{if("$_" -like 'unsafe:*'){return 13};throw}}}
if(Get-Service -Name $svcName -ErrorAction SilentlyContinue){& $sc delete $svcName|Out-Null}
if(Test-Path -LiteralPath $dir){if((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){return 13};Remove-Item -LiteralPath $dir -Recurse -Force}
if(Test-Path 'HKLM:\SOFTWARE\AGETTALK\VmHelper'){Remove-Item -Path 'HKLM:\SOFTWARE\AGETTALK\VmHelper' -Recurse -Force}
$gk='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices\985905f5-bae7-4995-aa87-2a7c3f45ca9c'
if(Test-Path -LiteralPath $gk){Remove-Item -LiteralPath $gk -Recurse -Force}
return 0
})[-1]}catch{$code=20}finally{if($code -ne 0){Restore-Helper}}
"#,
};

/// Elevated (the owner's confirmation in the GUI, then the administrator prompt): stops the
/// helper, turns the VM off and removes it (only if it is the helper's own: same id **and** name,
/// or, without a stored id, name **and** notes), deletes `X:\AGETTALK-VM` (`Remove-VmFolder`: only
/// that exact folder, owned by an administrator, never through a link), forgets the stage, and
/// always starts the helper again.
pub const DELETE_VM: Script = Script {
    name: "delete VM",
    body: r#"try{$code=@(& {
Stop-Helper
$st=Read-State
$vm=$null
if($st -and $st.vmId){$id=[string]$st.vmId
if($id -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'){return 10}
$vm=Get-VM -Id $id -ErrorAction SilentlyContinue
if($vm -and $vm.Name -cne 'agettalk-desktop'){return 12}}
else{$vm=Find-OurVm}
if($vm){Stop-VM -VM $vm -TurnOff -Force -ErrorAction SilentlyContinue;Remove-VM -VM $vm -Force}
if($st -and $st.drive){$dl=[string]$st.drive
if($dl -cnotmatch '^[A-Z]$'){return 10}
$root=$dl+':\AGETTALK-VM'
if(Test-Path -LiteralPath $root){
foreach($m in 'install.iso','answer.iso'){$f=Join-Path $root $m;if(Test-Path -LiteralPath $f){Dismount-DiskImage -ImagePath $f -ErrorAction SilentlyContinue|Out-Null}}
try{Remove-VmFolder $root}catch{if("$_" -like 'unsafe:*'){return 13};throw}}}
if(Test-Path -LiteralPath $sf){Remove-Item -LiteralPath $sf -Force}
return 0
})[-1]}catch{$code=20}finally{Restore-Helper}
"#,
};

#[cfg(test)]
mod tests {
    use super::*;

    pub const HELPER_SCRIPTS: [Script; 15] = [
        HOST_CHECK,
        PREPARE_ROOT,
        ISO_INFO,
        DISMOUNT,
        CREATE_VM,
        FIND_VM,
        BOOT_KEYS,
        VM_STATE,
        EJECT,
        CONNECT_NETWORK,
        ATTACH_TOOLS,
        EJECT_TOOLS,
        START,
        STOP,
        DESKTOP_WORKER,
    ];
    pub const ELEVATED_SCRIPTS: [Script; 3] = [INSTALL_HELPER, REMOVE_HELPER, DELETE_VM];

    #[test]
    fn scripts_take_no_format_placeholders_and_use_literal_paths() {
        for s in HELPER_SCRIPTS.iter().chain(&ELEVATED_SCRIPTS) {
            // Nothing is formatted into a body; braces are PowerShell's own.
            assert!(!s.body.contains("{}"), "{}", s.name);
            // Paths from data are always -LiteralPath (no wildcard expansion), never -Path $in..
            assert!(!s.body.contains("-Path $in"), "{}", s.name);
            assert!(!s.body.contains("Invoke-Expression"), "{}", s.name);
            assert!(!s.body.contains("iex "), "{}", s.name);
        }
        // Elevated bodies never `exit` inside `try` (it would skip `finally`).
        for s in ELEVATED_SCRIPTS {
            assert!(!s.body.contains("exit"), "{}", s.name);
            assert!(s.body.contains("finally{"), "{}", s.name);
        }
    }

    /// Every WMI call of the worker names a known method with exactly its parameters (spelled as
    /// `Get-CimClass` does); `ps::system_tests::wmi_names_match_this_pc` checks the table itself.
    #[test]
    fn wmi_calls_use_the_real_method_and_parameter_names() {
        for s in [DESKTOP_WORKER, BOOT_KEYS] {
            let calls = cim_calls(s.body);
            assert_eq!(
                calls.len(),
                s.body.matches("Invoke-CimMethod").count(),
                "{}",
                s.name
            );
            for (method, args) in calls {
                let Some((_, _, params)) = WMI_METHODS.iter().find(|(_, m, _)| *m == method) else {
                    panic!("{}: unknown WMI method {method}", s.name);
                };
                let mut want: Vec<&str> = params.to_vec();
                let mut got: Vec<&str> = args.iter().map(String::as_str).collect();
                want.sort_unstable();
                got.sort_unstable();
                assert_eq!(got, want, "{}: {method}", s.name);
            }
        }
        // A double click is two clicks (there is no DoubleClickButton).
        let calls = cim_calls(DESKTOP_WORKER.body);
        assert_eq!(calls.iter().filter(|(m, _)| m == "ClickButton").count(), 2);
        assert!(!DESKTOP_WORKER.body.contains("DoubleClick"));
        // The parser itself.
        assert_eq!(
            cim_calls(
                "Invoke-CimMethod -InputObject $m -MethodName X -Arguments @{A=[int]$x;B=@(1);C=$c.d}"
            ),
            vec![(
                "X".to_owned(),
                vec!["A".to_owned(), "B".to_owned(), "C".to_owned()]
            )]
        );
    }

    /// The VM folder is only deleted by `Remove-VmFolder` (pinned, link-safe, no re-ACL), never by
    /// a recursive `Remove-Item`, and its refusals are exit 13.
    #[test]
    fn the_vm_folder_is_deleted_only_through_remove_vm_folder() {
        for s in [REMOVE_HELPER, DELETE_VM] {
            assert!(
                s.body.contains(
                    "try{Remove-VmFolder $root}catch{if(\"$_\" -like 'unsafe:*'){return 13};throw}"
                ),
                "{}",
                s.name
            );
            assert!(
                !s.body.contains("Remove-Item -LiteralPath $root"),
                "{}",
                s.name
            );
        }
        for f in [FOLDER_FUNCTIONS, FOLDER_DELETE_FUNCTIONS] {
            assert!(!f.contains("Set-Acl"));
            assert!(!f.contains("Remove-Item"));
            assert!(!f.contains("Add-Type"));
        }
        // Every refusal of the folder functions' delete is marked for exit 13.
        assert!(FOLDER_DELETE_FUNCTIONS.starts_with("function Get-FinalPath"));
        assert!(!FOLDER_FUNCTIONS.contains("function Get-FinalPath"));
        for t in FOLDER_DELETE_FUNCTIONS.split("throw '").skip(1) {
            assert!(t.starts_with("unsafe: "), "{t}");
        }
        // The elevated scripts that delete get the delete functions; the install does not.
        let data = serde_json::json!({});
        for s in [REMOVE_HELPER, DELETE_VM] {
            assert!(crate::ps::elevated_text(&s, &data).contains(FOLDER_DELETE_FUNCTIONS));
        }
        let install = crate::ps::elevated_text(&INSTALL_HELPER, &data);
        assert!(!install.contains("function Remove-VmFolder"));
        assert!(!INSTALL_HELPER.body.contains("Remove-VmFolder"));
        assert!(install.contains("function Test-AdminOnly"));
        assert!(install.contains("function New-AdminOnlySecurity"));
    }

    /// The install copies both programs into the admin-only folder and checks **both** copies
    /// against the hashes built into the GUI before either replaces an earlier copy; the removal
    /// deletes the whole folder (both programs).
    #[test]
    fn install_checks_both_programs_and_removal_deletes_them() {
        let b = INSTALL_HELPER.body;
        let check = b.find("Get-FileHash").unwrap();
        let first_move = b.find("Move-Item").unwrap();
        assert!(check < first_move);
        assert!(b.contains("$ghash -cnotmatch '^[0-9a-f]{64}$'"));
        assert!(b.contains("'agettalk-vm-guest.exe'"));
        assert!(b.contains(
            "(Get-FileHash -LiteralPath $gtmp -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ghash"
        ));
        assert!(b.contains("Move-Item -LiteralPath $gtmp -Destination $gexe -Force"));
        assert_eq!(crate::proto::GUEST_EXE, "agettalk-vm-guest.exe");
        assert!(
            REMOVE_HELPER
                .body
                .contains("Remove-Item -LiteralPath $dir -Recurse -Force")
        );
        // The tools disc is one of the helper's names in the VM folder.
        assert!(PREPARE_ROOT.body.contains("'tools.iso'"));
        assert!(
            ATTACH_TOOLS
                .body
                .contains(r"^[A-Z]:\\AGETTALK-VM\\tools\.iso$")
        );
    }

    /// The removal deletes exactly the key that the helper registers.
    #[test]
    fn removal_deletes_the_guest_service_key() {
        let key = format!(
            r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices\{}",
            crate::guest_proto::SERVICE_ID
        );
        assert!(REMOVE_HELPER.body.contains(&format!("$gk='{key}'")));
        #[cfg(windows)]
        assert!(key.ends_with(&format!(
            r"{}\{}",
            crate::hvsock::SERVICES_KEY,
            crate::guest_proto::SERVICE_ID
        )));
    }

    #[test]
    fn module_path_is_plain_and_first() {
        // No cmdlet (Verb-Noun) before or in it: only .NET and a string.
        let first = MODULE_PATH.trim();
        assert!(first.starts_with("$env:PSModulePath=[Environment]::SystemDirectory+'"));
        assert!(!first.contains('-'));
        assert_eq!(first.lines().count(), 1);
    }
}
