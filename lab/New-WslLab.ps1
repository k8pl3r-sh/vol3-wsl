#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Crée la VM Hyper-V "wsl-lab" (Windows 11 + virtualisation imbriquée) pour
    produire de petits dumps de test WSL1 / WSL2.

.EXAMPLE
    .\New-WslLab.ps1 -IsoPath "C:\Users\kpr\Downloads\Win11_Eval.iso"
#>
param(
    [Parameter(Mandatory)] [string] $IsoPath,
    [string] $Name     = "wsl-lab",
    [string] $VmRoot   = "C:\Users\kpr\VMs",
    [int64]  $MemoryGB = 4,
    [int64]  $DiskGB   = 60,
    [int]    $Cpus     = 2
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $IsoPath)) { throw "ISO introuvable : $IsoPath" }
if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "La VM '$Name' existe déjà." }

$vmDir = Join-Path $VmRoot $Name
New-Item -ItemType Directory -Force -Path $vmDir | Out-Null
$vhd = Join-Path $vmDir "$Name.vhdx"

# Switch NAT fourni par Hyper-V (accès Internet pour installer WSL)
$switch = (Get-VMSwitch -Name "Default Switch" -ErrorAction SilentlyContinue).Name
if (-not $switch) { throw "Le commutateur 'Default Switch' est absent : créez un switch externe ou NAT." }

New-VM -Name $Name -Generation 2 -MemoryStartupBytes ($MemoryGB * 1GB) `
       -NewVHDPath $vhd -NewVHDSizeBytes ($DiskGB * 1GB) -SwitchName $switch -Path $VmRoot | Out-Null

# Mémoire FIXE : dumps petits et reproductibles (pas de ballooning)
Set-VMMemory    -VMName $Name -DynamicMemoryEnabled $false
# Virtualisation imbriquée : indispensable pour WSL2 dans la VM
Set-VMProcessor -VMName $Name -Count $Cpus -ExposeVirtualizationExtensions $true
# Windows 11 exige Secure Boot + TPM
Set-VMFirmware  -VMName $Name -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
Set-VMKeyProtector -VMName $Name -NewLocalKeyProtector
Enable-VMTPM    -VMName $Name
# Pas de points de contrôle automatiques (on les gère à la main par scénario)
Set-VM -Name $Name -AutomaticCheckpointsEnabled $false -CheckpointType Standard

Add-VMDvdDrive -VMName $Name -Path $IsoPath
Set-VMFirmware -VMName $Name -FirstBootDevice (Get-VMDvdDrive -VMName $Name)

Write-Host "[+] VM '$Name' créée ($MemoryGB Go RAM fixe, $Cpus vCPU, imbrication activée)."
Write-Host "    Démarrage + console : appuyez vite sur une touche pour booter sur l'ISO."
Start-VM -Name $Name
vmconnect.exe localhost $Name
