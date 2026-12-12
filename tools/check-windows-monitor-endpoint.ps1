# SPDX-License-Identifier: GPL-3.0-or-later
param([Parameter(Mandatory = $true)][string]$Application)

$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($Application))
$window = $assembly.GetType('DockWindow', $true)
$privateStatic = [Reflection.BindingFlags]'Static,NonPublic'
$read = $window.GetMethod('ReadMonitorUrl', $privateStatic)
$ready = $window.GetMethod('ReadyMonitorUrl', $privateStatic)
$directory = Join-Path ([IO.Path]::GetTempPath()) ('Vincula-Monitor-QA-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($directory)
$endpoint = Join-Path $directory 'endpoint.json'
[string[]]$arguments = @($endpoint)
try {
    if ($null -ne $ready.Invoke($null, $arguments)) { throw 'A missing endpoint cannot be ready.' }

    $token = 'A' * 43
    $invalid = @(
        '{"port":',
        '[]',
        ('{"port":5555,"token":"' + ('<' * 4097) + '"}'),
        ('{"port":80,"token":"' + $token + '"}'),
        '{"port":5555,"token":"short"}'
    )
    foreach ($value in $invalid) {
        [IO.File]::WriteAllText($endpoint, $value)
        if ($null -ne $ready.Invoke($null, $arguments)) { throw 'An invalid endpoint cannot be ready.' }
    }

    [IO.File]::WriteAllText($endpoint, ('{"port":5555,"token":"' + $token + '"}'))
    $uri = $read.Invoke($null, $arguments)
    if ($uri.Host -ne '127.0.0.1' -or $uri.Scheme -ne 'http' -or $uri.Port -ne 5555 -or
        $uri.Fragment -ne ('#token=' + $token)) {
        throw 'A corrected endpoint must resolve locally with its token.'
    }
    Write-Output 'Monitor endpoint recovery passed.'
} finally {
    Remove-Item -LiteralPath $directory -Recurse -Force
}
