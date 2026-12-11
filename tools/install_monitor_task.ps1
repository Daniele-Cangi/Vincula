# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$CoreAgent,
    [Parameter(Mandatory)][string]$Runtime,
    [switch]$History,
    [switch]$Run
)
$ErrorActionPreference = 'Stop'
$Python = (Resolve-Path -LiteralPath $Python).Path
$CoreAgent = (Resolve-Path -LiteralPath $CoreAgent).Path
$Runtime = (Resolve-Path -LiteralPath $Runtime).Path
$script = Join-Path $Runtime 'agent\vincula_monitor.py'
$assets = Join-Path $Runtime 'monitor'
$prometheus = Join-Path $assets 'prometheus\prometheus.exe'
foreach ($required in @($script,(Join-Path $CoreAgent 'server.py'),(Join-Path $assets 'index.html'))) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) { throw "Required Monitor file missing: $required" }
}
if ($History -and !(Test-Path -LiteralPath $prometheus -PathType Leaf)) { throw 'Prometheus is missing from the offline Monitor assets.' }

if ($Run) {
    $arguments = @('-IB', ('"{0}"' -f $script), '--core-agent', ('"{0}"' -f $CoreAgent),
        '--assets', ('"{0}"' -f $assets))
    if ($History) { $arguments += @('--prometheus', ('"{0}"' -f $prometheus)) }
    $process = Start-Process -FilePath $Python -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru -WorkingDirectory $Runtime
    exit $process.ExitCode
}

$taskName = 'Vincula Monitor'
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    throw 'The Vincula Monitor task already exists. Review the existing settings before replacing it.'
}
$account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $account
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([timespan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$call = '-NoProfile -NonInteractive -WindowStyle Hidden -File "{0}" -Python "{1}" -CoreAgent "{2}" -Runtime "{3}" -Run' -f $MyInvocation.MyCommand.Path,$Python,$CoreAgent,$Runtime
if ($History) { $call += ' -History' }
$action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') -Argument $call -WorkingDirectory $Runtime
Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Trigger $trigger -Settings $settings | Out-Null
Start-ScheduledTask -TaskName $taskName
