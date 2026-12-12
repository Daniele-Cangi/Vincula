# SPDX-License-Identifier: GPL-3.0-or-later
$ErrorActionPreference = 'Stop'
$tokens = $null
$diagnostics = $null
$source = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'refresh-windows-wifi-firewall.ps1'), [ref]$tokens, [ref]$diagnostics)
if ($diagnostics.Count) { throw ($diagnostics.Message -join '\n') }
$setter = $source.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Set-PairedRules'
}, $false)
. ([scriptblock]::Create($setter.Extent.Text))

$kept = 'Vincula-WiFi-Pair-00000000000040008000000000000001-SSH'
$stale = 'Vincula-WiFi-Pair-00000000000040008000000000000002-SSH'
$added = 'Vincula-WiFi-Pair-00000000000040008000000000000003-SSH'
$outside = 'Vincula-Pilot-ASUSTUF-WiFi-SSH'
$script:log = @()
$script:collision = $false
function Get-NetFirewallRule($Group, $Name) {
    if ($Group) {
        foreach ($ruleName in @($kept,$stale,$outside)) {
            [pscustomobject]@{Name=$ruleName; Enabled='True'}
        }
    } elseif ($script:collision -and $Name -eq $added) {
        [pscustomobject]@{Name=$Name; Enabled='True'}
    }
}
function Disable-NetFirewallRule($InputObject) { $script:log += "disable $($InputObject.Name)" }
function Set-NetFirewallRule($Name, $RemoteAddress) { $script:log += "set $Name $RemoteAddress" }
function New-NetFirewallRule($Name, $RemoteAddress, $DisplayName, $Group) {
    if ($Group -ne 'Vincula Paired Wi-Fi' -or $DisplayName -ne $Name) {
        throw 'A paired rule lacks its ownership metadata.'
    }
    $script:log += "add $Name $RemoteAddress"
}

$wanted = @(@{Name=$kept; RemoteAddress='192.0.2.3'}, @{Name=$added; RemoteAddress='192.0.2.4'})
Set-PairedRules $wanted
if (($script:log -join '|') -ne "disable $stale|set $kept 192.0.2.3|add $added 192.0.2.4") {
    throw 'Reconciliation did not preserve the old group boundary and both approved peers.'
}
$script:log = @()
Set-PairedRules @()
if ($script:log.Count -ne 2 -or $script:log -notcontains "disable $kept" -or $script:log -notcontains "disable $stale") {
    throw 'An unapproved network must disable each owned paired rule.'
}
$script:log = @()
$script:collision = $true
try {
    Set-PairedRules $wanted
    throw 'Unexpected success'
} catch {
    if ($_.Exception.Message -notmatch 'conflicts' -or $script:log.Count) { throw }
}
Write-Output 'Scoped paired-rule reconciliation passed.'

$source = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'install-windows-wifi-task.ps1'), [ref]$tokens, [ref]$diagnostics)
if ($diagnostics.Count) { throw ($diagnostics.Message -join '\n') }
$definition = $source.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Task-Xml'
}, $false)
. ([scriptblock]::Create($definition.Extent.Text))
$root = 'C:\ProgramData\Vincula & test'
$scriptPath = Join-Path $root 'refresh-windows-wifi-firewall.ps1'
$policyFile = Join-Path $root 'wifi-policy.json'
[xml]$task = Task-Xml
if ($task.Task.Principals.Principal.UserId -ne 'S-1-5-18' -or
    $task.Task.Triggers.TimeTrigger.Repetition.Interval -ne 'PT1M' -or
    !$task.Task.Triggers.EventTrigger.Subscription -or !$task.Task.Triggers.BootTrigger -or
    $task.Task.Settings.MultipleInstancesPolicy -ne 'IgnoreNew' -or
    $task.Task.Actions.Exec.WorkingDirectory -ne $root -or
    !$task.Task.Actions.Exec.Arguments.Contains($scriptPath) -or
    !$task.Task.Actions.Exec.Arguments.Contains($policyFile)) {
    throw 'The task must use the protected inputs and run at boot, on network changes and every minute.'
}
Write-Output 'Scoped Wi-Fi task definition passed.'

$legacyCheck = $source.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-LegacyTask'
}, $false)
. ([scriptblock]::Create($legacyCheck.Extent.Text))
$legacyRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Vincula-WiFi'
$legacy = @{
    Actions = @(@{
        Execute = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
        Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -PolicyPath "{1}" -Watch' -f
            (Join-Path $legacyRoot 'refresh-windows-wifi-firewall.ps1'), (Join-Path $legacyRoot 'wifi-firewall.json')
    })
    Principal = @{UserId='SYSTEM'}
}
Assert-LegacyTask $legacy
$legacy.Principal.UserId = 'different-user'
try {
    Assert-LegacyTask $legacy
    throw 'Unexpected success'
} catch {
    if ($_.Exception.Message -notmatch 'supported legacy') { throw }
}
Write-Output 'Legacy Wi-Fi migration target validation passed.'

$retire = $source.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Retire-LegacyTask'
}, $false)
. ([scriptblock]::Create($retire.Extent.Text))
$oldTask = @{TaskName='Vincula Wi-Fi Firewall'; TaskPath='\'; Settings=@{Enabled=$true}; State='Running'}
$newTask = @{TaskName='Vincula Paired Wi-Fi'}
$script:failStop = $false
function Disable-ScheduledTask($InputObject) {
    $script:log += "disable $($InputObject.TaskName)"
    $InputObject.Settings.Enabled = $false
}
function Stop-ScheduledTask($InputObject) {
    $script:log += "stop $($InputObject.TaskName)"
    if ($script:failStop) { throw 'Simulated stop failure.' }
}
function Enable-ScheduledTask($TaskName, $TaskPath) { $script:log += "enable $TaskName" }
function Start-ScheduledTask($TaskName, $TaskPath) { $script:log += "start $TaskName" }
function Unregister-ScheduledTask($InputObject, [switch]$Confirm) {
    $script:log += "unregister $($InputObject.TaskName)"
}
$script:log = @()
Retire-LegacyTask $oldTask $newTask
if (($script:log -join '|') -ne 'disable Vincula Wi-Fi Firewall|stop Vincula Wi-Fi Firewall') {
    throw 'Successful migration must retain the previous task definition.'
}
$oldTask.Settings.Enabled = $true
$script:log = @()
$script:failStop = $true
try {
    Retire-LegacyTask $oldTask $newTask
    throw 'Unexpected success'
} catch {
    if ($_.Exception.Message -notmatch 'Simulated stop failure') { throw }
}
if (($script:log -join '|') -ne ('disable Vincula Wi-Fi Firewall|stop Vincula Wi-Fi Firewall|' +
    'enable Vincula Wi-Fi Firewall|start Vincula Wi-Fi Firewall|unregister Vincula Paired Wi-Fi')) {
    throw 'Failed retirement must restore the prior task before removing the replacement.'
}
Write-Output 'Legacy Wi-Fi migration rollback passed.'
