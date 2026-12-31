# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
# Runs INSIDE the disposable lab VM, in the interactive session (WSL needs one).
# Installs WSL offline, imports the same Ubuntu rootfs as a WSL2 and a WSL1
# distro, then leaves one interactive bash and one `sleep` marker alive in each.
$ErrorActionPreference = "Continue"
$env:WSL_UTF8 = "1"
Set-Location C:\lab
Remove-Item C:\lab\scenario.ok -ErrorAction SilentlyContinue
Start-Transcript -Path C:\lab\scenario.log -Force | Out-Null

function Invoke-Step([string] $Label, [scriptblock] $Block) {
    Write-Output "== $Label"
    & $Block 2>&1 | ForEach-Object { "$_" }
    Write-Output "   exit code: $LASTEXITCODE"
}

if (-not (Test-Path "C:\Program Files\WSL\wsl.exe")) {
    $p = Start-Process msiexec.exe -ArgumentList '/i C:\lab\wsl.msi /qn /norestart /l*v C:\lab\wsl-msi.log' -Wait -PassThru
    Write-Output "== WSL package, msiexec exit code: $($p.ExitCode)"
}

# Small guest, no swap, no WSLg system distro.
@"
[wsl2]
memory=1GB
processors=1
swap=0
guiApplications=false
vmIdleTimeout=-1
"@ | Set-Content -Encoding ASCII "$env:USERPROFILE\.wslconfig"

$wsl = "C:\Program Files\WSL\wsl.exe"
Invoke-Step "version" { & $wsl --version }

$distros = @(
    @{ Name = "lab-wsl2"; Version = 2; Marker = "1029" },
    @{ Name = "lab-wsl1"; Version = 1; Marker = "10000000" }
)
foreach ($d in $distros) {
    if (-not (Test-Path "C:\wsl\$($d.Name)")) {
        New-Item -ItemType Directory -Force "C:\wsl\$($d.Name)" | Out-Null
        Invoke-Step "import $($d.Name)" {
            & $wsl --import $d.Name "C:\wsl\$($d.Name)" C:\lab\rootfs.tar.gz --version $d.Version
        }
    }
    # Interactive bash with known history + marker process; the window stays open.
    (Get-Content C:\lab\lab.rc -Raw).Replace("@MARKER@", $d.Marker).Replace("`r`n", "`n") |
        Set-Content -NoNewline -Encoding ASCII "C:\lab\$($d.Name).rc"
    Start-Process $wsl -ArgumentList "-d $($d.Name) -u root --cd / -- bash --rcfile /mnt/c/lab/$($d.Name).rc -i"
    Start-Sleep -Seconds 15
}

Invoke-Step "distros" { & $wsl --list --verbose }
$ok = $true
foreach ($d in $distros) {
    # Ground truth to compare with the plugins' output.
    $out = & $wsl -d $d.Name -u root --cd / -- sh -c "uname -a; ps -ef" 2>&1 | ForEach-Object { "$_" }
    $out | Set-Content "C:\lab\$($d.Name).truth.txt"
    Write-Output "== truth $($d.Name)"; $out
    if (-not ($out -match "sleep $($d.Marker)")) { $ok = $false; Write-Output "!! marker missing in $($d.Name)" }
}
Get-Process vmmem*, wsl*, vmwp -ErrorAction SilentlyContinue |
    Format-Table Id, ProcessName, WorkingSet64 -AutoSize | Out-String | Write-Output
Stop-Transcript | Out-Null
if ($ok) { "ok" | Set-Content C:\lab\scenario.ok } else { "failed" | Set-Content C:\lab\scenario.ok }
