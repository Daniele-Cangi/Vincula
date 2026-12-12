# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory=$true)][string]$PolicyPath,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$PolicySha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$ScriptSha256,
    [switch]$Apply
)
$ErrorActionPreference = 'Stop'
$taskName = 'Vincula Paired Wi-Fi'
$root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Vincula-WiFiPolicy'
$source = Join-Path $PSScriptRoot 'refresh-windows-wifi-firewall.ps1'
$scriptPath = Join-Path $root 'refresh-windows-wifi-firewall.ps1'
$policyFile = Join-Path $root 'wifi-policy.json'
$trusted = @('S-1-5-18','S-1-5-32-544')

function Read-PinnedFile($path, $digest, $maximum) {
    $file = Get-Item -LiteralPath $path -ErrorAction Stop
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $file.Length -gt $maximum) { throw 'Wi-Fi input must be a bounded regular file.' }
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $actual = ([BitConverter]::ToString($hash.ComputeHash($bytes))) -replace '-', '' }
    finally { $hash.Dispose() }
    if ($bytes.Length -gt $maximum -or $actual -ne $digest) { throw 'Wi-Fi input differs from its reviewed SHA-256.' }
    return ,$bytes
}

function Assert-Protected($path) {
    $item = Get-Item -LiteralPath $path
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'A protected Wi-Fi path is redirected.'
    }
    $acl = Get-Acl -LiteralPath $path
    $sid = [Security.Principal.SecurityIdentifier]
    $owner = $acl.GetOwner($sid).Value
    $rules = @($acl.GetAccessRules($true,$true,$sid))
    if ($owner -notin $trusted -or $rules.Count -ne 2 -or
        @($rules | Where-Object {
            $_.AccessControlType -ne 'Allow' -or
            $_.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl
        }).Count -or
        @(Compare-Object $trusted @($rules | ForEach-Object {$_.IdentityReference.Value})).Count -or
        ($item.PSIsContainer -and !$acl.AreAccessRulesProtected)) {
        throw 'The Wi-Fi task directory and inputs must be writable only by SYSTEM and Administrators.'
    }
}

function Publish-Input($path, [byte[]]$bytes, $digest, $maximum) {
    if (Test-Path -LiteralPath $path) {
        Assert-Protected $path
        [void](Read-PinnedFile $path $digest $maximum)
        return
    }
    $staged = Join-Path $root ('.vincula-' + [Guid]::NewGuid().ToString('N'))
    try {
        $fs = [IO.File]::Open($staged,'CreateNew','Write','None')
        try { $fs.Write($bytes,0,$bytes.Length); $fs.Flush($true) }
        finally { $fs.Dispose() }
        $acl = Get-Acl -LiteralPath $staged
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Set-Acl -LiteralPath $staged -AclObject $acl
        Assert-Protected $staged
        [void](Read-PinnedFile $staged $digest $maximum)
        [IO.File]::Move($staged,$path)
    } finally {
        if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged }
    }
}

function Task-Xml {
    $binary = [Security.SecurityElement]::Escape(
        (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'))
    $arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -File "{0}" -PolicyPath "{1}" -Apply' -f $scriptPath,$policyFile
    $arguments = [Security.SecurityElement]::Escape($arguments)
    $work = [Security.SecurityElement]::Escape($root)
    $start = (Get-Date).AddSeconds(15).ToString('yyyy-MM-ddTHH:mm:ssK')
    return @"
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Vincula paired Wi-Fi firewall reconciliation.</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <EventTrigger><Enabled>true</Enabled><Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[(EventID=10000 or EventID=10001)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription></EventTrigger>
    <TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>$start</StartBoundary><Enabled>true</Enabled></TimeTrigger>
  </Triggers>
  <Principals><Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT1M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="System"><Exec><Command>$binary</Command><Arguments>$arguments</Arguments><WorkingDirectory>$work</WorkingDirectory></Exec></Actions>
</Task>
"@
}

$scriptBytes = Read-PinnedFile $source $ScriptSha256 32768
$policyBytes = Read-PinnedFile $PolicyPath $PolicySha256 16384
$xml = Task-Xml
# Ask the native engine to parse the definition without registering or starting it.
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$definition = $scheduler.NewTask(0)
$definition.XmlText = $xml

if ($Apply -and $PSCmdlet.ShouldProcess($taskName, 'Install the protected Wi-Fi reconciliation task')) {
    $identity = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installing the Wi-Fi task requires a local administrator.'
    }
    foreach ($name in @($taskName,'Vincula Wi-Fi Firewall')) {
        if (Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction SilentlyContinue) {
            throw 'A Vincula Wi-Fi task already exists. Review it before installing another one.'
        }
    }
    if (!(Test-Path -LiteralPath $root)) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [void][IO.Directory]::CreateDirectory($root,$acl)
    }
    Assert-Protected $root
    Publish-Input $scriptPath $scriptBytes $ScriptSha256 32768
    Publish-Input $policyFile $policyBytes $PolicySha256 16384

    # Plan using only the verified copies. Failed policy validation cannot register a task.
    $null = & $scriptPath -PolicyPath $policyFile
    Register-ScheduledTask -TaskPath '\' -TaskName $taskName -Xml $definition.XmlText | Out-Null
    [pscustomobject]@{task=$taskName; state='registered'; path=$root} | ConvertTo-Json -Compress
} else {
    [pscustomobject]@{task=$taskName; state='validated'; path=$root; definition=$definition.XmlText} |
        ConvertTo-Json -Compress
}
