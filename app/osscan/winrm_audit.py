"""WinRM-based audit for Windows targets (read-only PowerShell)."""
from __future__ import annotations

import json

PS_SCRIPT = r'''
$ErrorActionPreference='SilentlyContinue';
$os = Get-CimInstance Win32_OperatingSystem;
$hotfixes = @(Get-HotFix | ForEach-Object {[ordered]@{id=$_.HotFixID; installed=([string]$_.InstalledOn); desc=$_.Description}});
$users = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | ForEach-Object {[ordered]@{name=$_.Name; sid=$_.SID; enabled=(-not $_.Disabled); disabled=$_.Disabled; pw_expires=$_.PasswordExpires; changeable=$_.PasswordChangeable}});
$admins = @(Get-LocalGroupMember Administrators | ForEach-Object {$_.Name});
if (-not $admins) { $admins = @(Get-CimInstance Win32_GroupUser -Filter "GroupComponent=""Win32_Group.Domain='$env:COMPUTERNAME',Name='Administrators'""" | ForEach-Object {$_.PartComponent.Name}) };
$software = @();
foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',"HKU:\Software\Microsoft\Windows\CurrentVersion\Uninstall") {
  Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath;
    if ($p.DisplayName) { $software += [ordered]@{name=$p.DisplayName; version=$p.DisplayVersion; publisher=$p.Publisher} }
  }
}
$services = @(Get-Service | Where-Object {$_.Status -eq 'Running'} | ForEach-Object {[ordered]@{name=$_.Name; display=$_.DisplayName; start=[string]$_.StartType}});
$fw = @(Get-NetFirewallProfile | ForEach-Object {[ordered]@{name=$_.Name; enabled=[bool]$_.Enabled}});
if (-not $fw) { $fw = @(Get-Service MpsSvc -ErrorAction SilentlyContinue | ForEach-Object {[ordered]@{name='MpsSvc'; enabled=($_.Status -eq 'Running')}}) };
$cfg = [ordered]@{
  firewall = $fw;
  uac = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA;
  rdp = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections;
  smb1 = (Get-SmbServerConfiguration -ErrorAction SilentlyContinue).Smb1Protocol;
  admin_enabled = ((Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Where-Object {$_.SID.EndsWith('-500')}).Disabled -eq $false);
};
$cpu = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | ForEach-Object {[ordered]@{name=$_.Name; cores=$_.NumberOfCores; logical=$_.NumberOfLogicalProcessors}});
$rammb = [int64]((Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).TotalPhysicalMemory/1MB);
$disks = @(Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {[ordered]@{number=$_.Number; name=$_.FriendlyName; serial=$_.SerialNumber; size_gb=[math]::Round($_.Size/1GB,1); media=(switch([int]$_.MediaType){3{'SSD'}4{'HDD'}default{'other'}}); bus=$_.BusType}});
$rel = @();
try { $rel = @(Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_StorageReliabilityCounter -ErrorAction Stop | ForEach-Object {[ordered]@{number=$_.Number; temp=$_.Temperature; poweron=$_.PowerOnHours; realloc=$_.ReallocatedSectors; pending=$_.PendingSectorRelocations; readerr=$_.ReadErrors; writeerr=$_.WriteErrors}}) } catch {};
$payload = [ordered]@{
  os = [ordered]@{caption=$os.Caption; version=$os.Version; build=$os.BuildNumber; sp=$os.ServicePackMajorVersion; installed=([string]$os.InstallDate); arch=$os.OSArchitecture; cs=$env:COMPUTERNAME};
  hotfixes = $hotfixes;
  users = $users;
  admins = $admins;
  software = $software;
  services = $services;
  config = $cfg;
  cpu = $cpu;
  ram_mb = $rammb;
  disks = $disks;
  reliability = $rel;
};
ConvertTo-Json -InputObject $payload -Compress -Depth 6
'''


def _session(cred: dict, host: str):
    from winrm import Session
    auth = cred.get("auth", {})
    kwargs = {}
    if auth.get("transport"):
        kwargs["protocol"] = auth["transport"]
    port = int(cred.get("port", 5985))
    endpoint = f"http://{host}:{port}/wsman"
    return Session(endpoint, auth=(cred["username"], auth.get("password", "")), **kwargs)


def run_winrm_audit(cred: dict, host: str) -> dict:
    """Run the PowerShell inventory script; returns parsed payload dict."""
    sess = _session(cred, host)
    r = sess.run_ps(PS_SCRIPT)
    out = (r.stdout or b"").decode("utf-8", "replace").strip()
    if r.status_code != 0 and not out:
        raise RuntimeError(f"WinRM exit {r.status_code}: {(r.stderr or b'').decode('utf-8','replace')[:300]}")
    payload = json.loads(out)
    return payload


def winrm_connection_test(cred: dict, host: str) -> dict:
    sess = _session(cred, host)
    r = sess.run_ps("$env:COMPUTERNAME; (Get-CimInstance Win32_OperatingSystem).Caption")
    if r.status_code != 0 and not r.stdout:
        raise RuntimeError((r.stderr or b"").decode("utf-8", "replace")[:300])
    return {"ok": True, "output": (r.stdout or b"").decode("utf-8", "replace").strip()}
