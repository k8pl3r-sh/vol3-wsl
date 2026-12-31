#Requires -RunAsAdministrator
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
<#
.SYNOPSIS
    Build a disposable Hyper-V VM (Windows 11, 4 GB, nested virtualization, no
    network) and produce one small memory image holding WSL1 and WSL2 activity.

.DESCRIPTION
    Build     apply the ISO's Windows image to a new VHDX, inject the lab files
    Provision boot, wait for the guest, run guest-scenario.ps1 in its desktop session
    Acquire   run WinPmem in the guest, shut it down, copy the image to -OutDir

    The VM has no network adapter: the image cannot contain host network data.
    Inside this VM only, VBS, the vulnerable-driver blocklist and Defender
    scanning of C:\lab are turned off so that WinPmem can load. Host settings
    are never changed.
#>
param(
    [string]   $IsoPath,
    [string]   $WslMsi,
    [string]   $RootFs,
    [string]   $WinPmem = (Join-Path $PSScriptRoot "..\wsl2-plugin\tools\winpmem_mini_x64_rc2.exe"),
    [string]   $Name    = "wsl-lab",
    [string]   $VmRoot  = "$env:USERPROFILE\VMs",
    [string]   $OutDir  = "$env:USERPROFILE\VMs\dumps",
    [int]      $MemoryGB = 4,
    [int]      $DiskGB   = 40,
    [ValidateSet("Build", "Provision", "Acquire")]
    [string[]] $Stage = @("Build", "Provision", "Acquire"),
    [switch]   $Replace      # Build: first delete the lab VM left by an earlier run
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$vmDir    = Join-Path $VmRoot $Name
$vhd      = Join-Path $vmDir "$Name.vhdx"
$credFile = Join-Path $vmDir "credential.xml"     # DPAPI-protected, current user only
New-Item -ItemType Directory -Force $vmDir, $OutDir | Out-Null
Start-Transcript -Path (Join-Path $vmDir "lab-host.log") -Append | Out-Null

function Write-Step([string] $Text) { Write-Host "[$(Get-Date -Format HH:mm:ss)] $Text" }

function Invoke-Guest([scriptblock] $Script) {
    Invoke-Command -VMName $Name -Credential (Import-Clixml $credFile) -ScriptBlock $Script
}

function Wait-Guest([scriptblock] $Condition, [int] $Minutes, [string] $What) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    $off = 0
    while ((Get-Date) -lt $deadline) {
        try { Save-Screen } catch { $shot = "$_" }
        if ((Get-VM $Name).State -eq "Off") { $off++ } else { $off = 0 }
        if ($off -ge 3) { throw "The VM powered itself off while waiting for: $What (last display in screen.rgb565)" }
        try { if (Invoke-Guest $Condition) { return } } catch { }
        Start-Sleep -Seconds 10
    }
    if ($shot) { Write-Step "no screenshot: $shot" }
    throw "Timed out after $Minutes min waiting for: $What"
}

function Save-Screen {
    # What the VM displays (raw RGB565 pixels, 1024x768 requested), to diagnose a
    # guest that does not answer.
    $ns = "root\virtualization\v2"
    $vm = Get-WmiObject -Namespace $ns -Class Msvm_ComputerSystem -Filter "ElementName='$Name'"
    $settings = Get-WmiObject -Namespace $ns -Query ("ASSOCIATORS OF {$($vm.__PATH)} WHERE " +
        "AssocClass=Msvm_SettingsDefineState ResultClass=Msvm_VirtualSystemSettingData") | Select-Object -First 1
    $svc = Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemManagementService
    $image = $svc.GetVirtualSystemThumbnailImage($settings.__PATH, 1024, 768)
    if (-not $image.ImageData) { throw "thumbnail not available, code $($image.ReturnValue)" }
    [IO.File]::WriteAllBytes((Join-Path $vmDir "screen.rgb565"), [byte[]] $image.ImageData)
}

function Invoke-Native([string] $File, [string[]] $Arguments) {
    # Captured output: nothing can block on a console in selection mode.
    $ErrorActionPreference = "Continue"
    $out = & $File @Arguments 2>&1 | ForEach-Object { "$_" }
    [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($out -join "`n") }
}

function Set-SystemStore([string] $Bcd) {
    # "bcdedit /createstore" does not flag the store as the system one, and Windows
    # setup then stops with "BCD: File is not system store". offreg.dll edits the
    # file without loading it into the host's registry.
    Add-Type -Namespace Lab -Name OffReg -MemberDefinition @'
[DllImport("offreg.dll", CharSet = CharSet.Unicode)] public static extern int OROpenHive(string file, out IntPtr hive);
[DllImport("offreg.dll", CharSet = CharSet.Unicode)] public static extern int OROpenKey(IntPtr key, string name, out IntPtr result);
[DllImport("offreg.dll", CharSet = CharSet.Unicode)] public static extern int ORSetValue(IntPtr key, string name, int type, byte[] data, int size);
[DllImport("offreg.dll", CharSet = CharSet.Unicode)] public static extern int ORSaveHive(IntPtr hive, string file, int major, int minor);
[DllImport("offreg.dll")] public static extern int ORCloseKey(IntPtr key);
[DllImport("offreg.dll")] public static extern int ORCloseHive(IntPtr hive);
'@
    $check = { param([int] $code, [string] $what) if ($code) { throw "$what failed: error $code" } }
    $hive = $key = [IntPtr]::Zero
    & $check ([Lab.OffReg]::OROpenHive($Bcd, [ref] $hive)) "OROpenHive"
    try {
        & $check ([Lab.OffReg]::OROpenKey($hive, "Description", [ref] $key)) "OROpenKey"
        foreach ($name in "System", "TreatAsSystem") {
            & $check ([Lab.OffReg]::ORSetValue($key, $name, 4, [BitConverter]::GetBytes(1), 4)) "ORSetValue"
        }
        [Lab.OffReg]::ORCloseKey($key) | Out-Null
        Remove-Item "$Bcd.new" -ErrorAction SilentlyContinue
        & $check ([Lab.OffReg]::ORSaveHive($hive, "$Bcd.new", 5, 1)) "ORSaveHive"
    } finally { [Lab.OffReg]::ORCloseHive($hive) | Out-Null }
    Remove-Item "$Bcd.LOG*" -Force -ErrorAction SilentlyContinue
    Move-Item "$Bcd.new" $Bcd -Force
}

function Install-BootFiles([string] $Efi, [string] $Root) {
    $bcd = "$Efi\EFI\Microsoft\Boot\BCD"
    $done = $false
    foreach ($exe in "$Root\Windows\System32\bcdboot.exe", "$env:windir\System32\bcdboot.exe") {
        $res = Invoke-Native $exe @("$Root\Windows", "/s", $Efi, "/f", "UEFI", "/c")
        Write-Step "$exe -> $($res.Code) $($res.Text)"
        if ($res.Code -eq 0) { $done = $true; break }
        Remove-Item "$Efi\EFI" -Recurse -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3
    }
    if (-not $done) {
        Write-Step "bcdboot failed, writing the boot files by hand"
        New-Item -ItemType Directory -Force "$Efi\EFI\Microsoft\Boot", "$Efi\EFI\Boot" | Out-Null
        Copy-Item "$Root\Windows\Boot\EFI\*" "$Efi\EFI\Microsoft\Boot\" -Recurse -Force
        Copy-Item "$Root\Windows\Boot\EFI\bootmgfw.efi" "$Efi\EFI\Boot\bootx64.efi" -Force
        $edit = {
            param([string[]] $a)
            $x = Invoke-Native bcdedit.exe $a
            if ($x.Code) { throw "bcdedit $($a -join ' '): $($x.Text)" }
            $x.Text
        }
        & $edit @("/createstore", $bcd) | Out-Null
        & $edit @("/store", $bcd, "/create", "{bootmgr}") | Out-Null
        & $edit @("/store", $bcd, "/set", "{bootmgr}", "device", "hd_partition=$Efi") | Out-Null
        & $edit @("/store", $bcd, "/set", "{bootmgr}", "path", "\EFI\Microsoft\Boot\bootmgfw.efi") | Out-Null
        $text = & $edit @("/store", $bcd, "/create", "/d", "Windows", "/application", "osloader")
        $id = [regex]::Match($text, "\{[0-9a-fA-F-]{36}\}").Value
        # "partition=X:" would be stored as "the VHDX file on the host's disk", which
        # does not exist inside the VM; "hd_partition=" stores the partition itself.
        foreach ($kv in @("path", "\Windows\system32\winload.efi"), @("systemroot", "\Windows"), @("nx", "OptIn"),
                        @("device", "hd_partition=$Root"), @("osdevice", "hd_partition=$Root")) {
            & $edit @("/store", $bcd, "/set", $id, $kv[0], $kv[1]) | Out-Null
        }
        & $edit @("/store", $bcd, "/default", $id) | Out-Null
        & $edit @("/store", $bcd, "/displayorder", $id) | Out-Null
    }
    # WSL2 needs the hypervisor inside the VM.
    $res = Invoke-Native bcdedit.exe @("/store", $bcd, "/set", "{default}", "hypervisorlaunchtype", "auto")
    Write-Step "hypervisorlaunchtype -> $($res.Code) $($res.Text)"
    if ($res.Code) { throw "Cannot enable the hypervisor in the boot store" }
    Write-Step (Invoke-Native bcdedit.exe @("/store", $bcd, "/enum", "all")).Text
    if (-not $done) { Set-SystemStore $bcd }
}

function New-LabDisk {
    foreach ($f in $IsoPath, $WslMsi, $RootFs, $WinPmem) {
        if (-not $f -or -not (Test-Path $f)) { throw "Missing input file: '$f'" }
    }
    $old = Get-VM -Name $Name -ErrorAction SilentlyContinue
    if ($old) {
        # Only ever delete a VM whose single disk is the one this script creates.
        $disks = @(Get-VMHardDiskDrive -VMName $Name)
        if (-not $Replace -or @($old).Count -ne 1 -or $disks.Count -ne 1 -or $disks[0].Path -ne $vhd) {
            throw "VM '$Name' already exists (use -Replace to rebuild it)."
        }
        Write-Step "Deleting the previous '$Name' VM and its disk"
        if ($old.State -ne "Off") { Stop-VM -Name $Name -TurnOff -Force }
        Remove-VM -Name $Name -Force
        Remove-Item $vhd
    }
    if (Test-Path $vhd) { throw "$vhd already exists." }

    $password = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 20 | ForEach-Object { [char]$_ })
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    New-Object Management.Automation.PSCredential("lab", $secure) | Export-Clixml $credFile

    $iso = Mount-DiskImage -ImagePath $IsoPath -PassThru
    $disk = $null
    try {
        $wim = "$(($iso | Get-Volume).DriveLetter):\sources\install.wim"
        $image = Get-WindowsImage -ImagePath $wim | Where-Object ImageName -like "*Enterprise*" | Select-Object -First 1
        if (-not $image) { throw "No Enterprise edition in $wim" }
        Write-Step "Applying '$($image.ImageName)'"

        New-VHD -Path $vhd -SizeBytes ($DiskGB * 1GB) -Dynamic | Out-Null
        $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
        Initialize-Disk -Number $disk.Number -PartitionStyle GPT
        Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue | Remove-Partition -Confirm:$false
        $efi = New-Partition -DiskNumber $disk.Number -Size 260MB -AssignDriveLetter
        Format-Volume -Partition $efi -FileSystem FAT32 -Confirm:$false | Out-Null
        New-Partition -DiskNumber $disk.Number -Size 16MB -GptType "{e3c9e316-0b5c-4db8-817d-f92df00215ae}" | Out-Null
        $os = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
        Format-Volume -Partition $os -FileSystem NTFS -NewFileSystemLabel "Windows" -Confirm:$false | Out-Null
        $root = "$($os.DriveLetter):"

        Expand-WindowsImage -ImagePath $wim -Index $image.ImageIndex -ApplyPath "$root\" | Out-Null
        foreach ($f in "ntoskrnl.exe", "winload.efi", "config\SYSTEM", "config\SOFTWARE") {
            $item = Get-Item "$root\Windows\System32\$f" -Force
            Write-Step "applied: $f $($item.Length) bytes $($item.VersionInfo.FileVersion)"
            if (-not $item.Length) { throw "The Windows image was not applied correctly: $f is empty" }
        }
        Install-BootFiles "$($efi.DriveLetter):" $root
        Set-Partition -DiskNumber $disk.Number -PartitionNumber $efi.PartitionNumber `
            -GptType "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"

        New-Item -ItemType Directory -Force "$root\lab", "$root\Windows\Panther" | Out-Null
        Copy-Item $WslMsi "$root\lab\wsl.msi"
        Copy-Item $RootFs "$root\lab\rootfs.tar.gz"
        Copy-Item $WinPmem "$root\lab\winpmem.exe"
        Copy-Item "$PSScriptRoot\guest-scenario.ps1", "$PSScriptRoot\lab.rc" "$root\lab\"

        $component = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
        @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $component>
      <ComputerName>WSL-LAB</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $component>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" $component>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts><LocalAccounts><LocalAccount wcm:action="add">
        <Name>lab</Name><Group>Administrators</Group>
        <Password><Value>$password</Value><PlainText>true</PlainText></Password>
      </LocalAccount></LocalAccounts></UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled><Username>lab</Username><LogonCount>20</LogonCount>
        <Password><Value>$password</Value><PlainText>true</PlainText></Password>
      </AutoLogon>
    </component>
  </settings>
</unattend>
"@ | Set-Content -Encoding UTF8 "$root\Windows\Panther\unattend.xml"

        # Without this, a busy volume can lose its last writes at dismount.
        Write-VolumeCache -DriveLetter $efi.DriveLetter
        Write-VolumeCache -DriveLetter $os.DriveLetter
    } finally {
        if ($disk) { Dismount-VHD -Path $vhd }
        Dismount-DiskImage -ImagePath $IsoPath | Out-Null
    }

    Write-Step "Creating VM '$Name' ($MemoryGB GB fixed, no network)"
    New-VM -Name $Name -Generation 2 -MemoryStartupBytes ($MemoryGB * 1GB) -VHDPath $vhd -Path $VmRoot | Out-Null
    Get-VMNetworkAdapter -VMName $Name | Remove-VMNetworkAdapter
    Set-VMMemory -VMName $Name -DynamicMemoryEnabled $false
    Set-VMProcessor -VMName $Name -Count 4 -ExposeVirtualizationExtensions $true
    Set-VM -Name $Name -AutomaticCheckpointsEnabled $false
    # Key-value exchange would write the host's name into the guest registry.
    Get-VMIntegrationService -VMName $Name |
        Where-Object Id -like "*2A34B1C2-FD73-4043-8A5B-DD2159BC743F*" | Disable-VMIntegrationService
}

function Start-Scenario {
    if ((Get-VM $Name).State -ne "Running") { Start-VM $Name }
    Write-Step "Waiting for the guest desktop (first boot takes several minutes)"
    Wait-Guest { [bool](Get-Process explorer -ErrorAction SilentlyContinue) } 20 "guest desktop"
    Start-Sleep -Seconds 30
    # Refresh the scripts, so that this stage can be re-run after a fix.
    $session = New-PSSession -VMName $Name -Credential (Import-Clixml $credFile)
    Copy-Item "$PSScriptRoot\guest-scenario.ps1", "$PSScriptRoot\lab.rc" -Destination C:\lab\ -ToSession $session -Force
    Remove-PSSession $session

    $boot = Invoke-Guest {
        $names = "Microsoft-Windows-Subsystem-Linux", "VirtualMachinePlatform"
        if ($names | Where-Object { (Get-WindowsOptionalFeature -Online -FeatureName $_).State -ne "Enabled" }) {
            # Lab-only settings, in the guest's own registry; the restart below applies them.
            # Empty PagingFiles = no pagefile: what the plugins need stays resident.
            $ctl = "HKLM:\SYSTEM\CurrentControlSet\Control"
            foreach ($v in @(
                @("$ctl\DeviceGuard", "EnableVirtualizationBasedSecurity", "DWord", 0),
                @("$ctl\Lsa", "LsaCfgFlags", "DWord", 0),
                @("$ctl\CI\Config", "VulnerableDriverBlocklistEnable", "DWord", 0),
                @("$ctl\BitLocker", "PreventDeviceEncryption", "DWord", 1),
                @("$ctl\Session Manager\Memory Management", "PagingFiles", "MultiString", [string[]]@()))) {
                if (-not (Test-Path $v[0])) { New-Item -Path $v[0] -Force -ErrorAction Stop | Out-Null }
                New-ItemProperty -Path $v[0] -Name $v[1] -PropertyType $v[2] -Value $v[3] -Force -ErrorAction Stop | Out-Null
            }
            Enable-WindowsOptionalFeature -Online -All -NoRestart -FeatureName $names -WarningAction SilentlyContinue | Out-Null
            (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks
            shutdown.exe /r /f /t 3
        }
    } | Select-Object -First 1
    if ($boot) {
        Write-Step "WSL features enabled, restarting the guest"
        Start-Sleep -Seconds 20
        Wait-Guest {
            [bool](Get-Process explorer -ErrorAction SilentlyContinue) -and
            ((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalMinutes -lt 15 -and
            (Get-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform).State -eq "Enabled"
        } 15 "guest desktop after the restart"
        Start-Sleep -Seconds 20
    }

    Write-Step "Running the WSL scenario"
    Invoke-Guest {
        Remove-Item C:\lab\scenario.ok -ErrorAction SilentlyContinue
        try { Add-MpPreference -ExclusionPath C:\lab -ErrorAction Stop } catch { "Defender exclusion: $_" }
        try { Disable-MMAgent -MemoryCompression -ErrorAction Stop } catch { "Memory compression: $_" }
        $action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\lab\guest-scenario.ps1"
        $principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\lab" -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName wsl-lab -Action $action -Principal $principal -Force | Out-Null
        Start-ScheduledTask -TaskName wsl-lab
    }
    try { Wait-Guest { Test-Path C:\lab\scenario.ok } 20 "WSL scenario" }
    finally {
        Invoke-Guest { Get-Content C:\lab\scenario.log -ErrorAction SilentlyContinue } |
            Tee-Object -FilePath (Join-Path $OutDir "scenario.log") | Out-Host
    }
    if ((Invoke-Guest { Get-Content C:\lab\scenario.ok }) -ne "ok") { throw "WSL scenario failed, see scenario.log" }
}

function Save-MemoryImage {
    # Let the guest settle: less memory changes while it is being read.
    Start-Sleep -Seconds 60
    Write-Step "Acquiring memory with WinPmem"
    Invoke-Guest {
        Remove-Item C:\lab\dump.raw -ErrorAction SilentlyContinue
        & cmd.exe /c "C:\lab\winpmem.exe C:\lab\dump.raw > C:\lab\winpmem.log 2>&1"
        "exit code: $LASTEXITCODE"
        Get-Content C:\lab\winpmem.log | Select-Object -Last 40
        $size = (Get-Item C:\lab\dump.raw -ErrorAction SilentlyContinue).Length
        "size: $size"
        if ($size -lt 3GB) { throw "WinPmem produced no usable image" }
    } | Out-Host

    Write-Step "Shutting down and copying the image"
    Invoke-Guest { shutdown.exe /s /f /t 2 }
    $deadline = (Get-Date).AddMinutes(5)
    while ((Get-VM $Name).State -ne "Off") {
        if ((Get-Date) -gt $deadline) { throw "The guest did not shut down" }
        Start-Sleep -Seconds 3
    }
    $drive = (Mount-VHD -Path $vhd -ReadOnly -Passthru | Get-Disk | Get-Partition |
        Where-Object DriveLetter | Sort-Object Size -Descending | Select-Object -First 1).DriveLetter
    try {
        Copy-Item "${drive}:\lab\dump.raw" (Join-Path $OutDir "wsl-lab.raw") -Force
        Copy-Item "${drive}:\lab\*.truth.txt", "${drive}:\lab\winpmem.log" $OutDir -Force
    } finally { Dismount-VHD -Path $vhd }
    Get-FileHash (Join-Path $OutDir "wsl-lab.raw") -Algorithm SHA256 | Format-List | Out-Host
}

try {
    if ("Build"     -in $Stage) { New-LabDisk }
    if ("Provision" -in $Stage) { Start-Scenario }
    if ("Acquire"   -in $Stage) { Save-MemoryImage }
    Write-Step "LAB_DONE"
} catch {
    Write-Step "LAB_FAILED: $_"
    $_.ScriptStackTrace | Out-Host
    exit 1
} finally {
    Stop-Transcript | Out-Null
}
