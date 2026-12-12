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
