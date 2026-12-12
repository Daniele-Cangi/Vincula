# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory=$true)][string]$PolicyPath,
    [switch]$Apply,
    [switch]$RequireAllPeers
)
$ErrorActionPreference = 'Stop'
if ($Apply) {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Applying paired Wi-Fi rules requires a local administrator.'
    }
}

function Initialize-WifiProbe {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

public static class VinculaWifiNeighbors {
    [DllImport("iphlpapi.dll")]
    private static extern int SendARP(uint destination, uint source, byte[] mac, ref uint size);
    private static uint Address(string text) {
        return BitConverter.ToUInt32(IPAddress.Parse(text).GetAddressBytes(), 0);
    }
    public static string Mac(string local, string remote) {
        byte[] buffer = new byte[8];
        uint size = (uint)buffer.Length;
        if (SendARP(Address(remote), Address(local), buffer, ref size) != 0 || size != 6) return "";
        return BitConverter.ToString(buffer, 0, 6).Replace("-", "").ToLowerInvariant();
    }
    public static string[] Hosts(string local, int prefix) {
        if (prefix < 24 || prefix > 30) return new string[0];
        byte[] bytes = IPAddress.Parse(local).GetAddressBytes();
        int size = 1 << (32 - prefix);
        int start = bytes[3] / size * size;
        string subnet = String.Join(".", bytes.Take(3));
        return Enumerable.Range(start + 1, size - 2).Select(host => subnet + "." + host)
            .Where(host => host != local).ToArray();
    }
    public static ConcurrentDictionary<string, string> Find(string local, string[] addresses, string[] allowed) {
        var matches = new ConcurrentDictionary<string, string>();
        Parallel.ForEach(addresses.Distinct(), new ParallelOptions { MaxDegreeOfParallelism = 16 }, address => {
            var mac = Mac(local, address);
            if (Array.IndexOf(allowed, mac) >= 0) matches.TryAdd(address, mac);
        });
        return matches;
    }
}
'@
}

function Canonical-Mac($value) {
    $normalized = [string]$value -replace '[-:]',''
    if ($normalized -notmatch '^[0-9a-f]{12}$') { throw 'Invalid MAC in the Wi-Fi policy.' }
    return $normalized.ToLowerInvariant()
}

function Read-Policy {
    $file = Get-Item -LiteralPath $PolicyPath
    if ($file.Length -gt 16384 -or $file.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Invalid paired Wi-Fi policy file.'
    }
    $document = Get-Content -LiteralPath $PolicyPath -Raw | ConvertFrom-Json
    if ($document.version -ne 1 -or $document.interface -notmatch '^[\p{L}\p{N}_. -]{1,72}$' -or
        $document.desktop_rule -notmatch '^[a-zA-Z0-9_.-]{1,100}$' -or
        @($document.profiles).Count -notin (1..16) -or @($document.peers).Count -notin (1..8)) {
        throw 'Invalid paired Wi-Fi policy.'
    }
    $profiles = @{}
    foreach ($profile in $document.profiles) {
        if ($profile.name -isnot [string] -or !$profile.name.Trim() -or $profile.name.Length -gt 72 -or
            $profiles.ContainsKey($profile.name) -or @($profile.gateways).Count -notin (1..8)) {
            throw 'Invalid approved Wi-Fi profiles.'
        }
        $profiles[$profile.name] = @($profile.gateways | ForEach-Object { Canonical-Mac $_ })
    }
    $paired = @{}
    $ids = @{}
    foreach ($peer in $document.peers) {
        $id = [Guid]::Empty
        if (![Guid]::TryParseExact($peer.id,'D',[ref]$id) -or $id -eq [Guid]::Empty -or
            $ids.ContainsKey($id) -or @($peer.macs).Count -notin (1..8)) {
            throw 'Invalid paired node identity.'
        }
        $ids[$id] = $true
        foreach ($candidate in $peer.macs) {
            $mac = Canonical-Mac $candidate
            if ($paired.ContainsKey($mac)) { throw 'An interface is assigned more than once.' }
            $paired[$mac] = $id
        }
    }
    return @{Interface=$document.interface; DesktopRule=$document.desktop_rule; Profiles=$profiles; Peers=$paired}
}

function Approved-Link($policy) {
    $profile = @(Get-NetConnectionProfile -InterfaceAlias $policy.Interface -ErrorAction SilentlyContinue)
    if ($profile.Count -ne 1 -or !$policy.Profiles.ContainsKey($profile[0].Name)) { return }
    $index = $profile[0].InterfaceIndex
    $address = @(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -AddressState Preferred |
        Where-Object { $_.PrefixLength -ge 24 -and $_.PrefixLength -le 30 -and $_.IPAddress -notlike '169.254.*' })
    $routes = @(Get-NetRoute -InterfaceIndex $index -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
        Sort-Object RouteMetric)
    if ($address.Count -ne 1 -or !$routes.Count) { return }
    if ($routes.Count -gt 1 -and $routes[0].RouteMetric -eq $routes[1].RouteMetric) { return }
    $gateway = [VinculaWifiNeighbors]::Mac($address[0].IPAddress,$routes[0].NextHop)
    if ($gateway -notin $policy.Profiles[$profile[0].Name]) { return }
    [pscustomobject]@{Address=$address[0].IPAddress; Prefix=$address[0].PrefixLength; Index=$index
                      Gateway=$gateway; Name=$profile[0].Name; Category=[string]$profile[0].NetworkCategory}
}

function Peer-Addresses($policy, $link) {
    $hosts = [VinculaWifiNeighbors]::Hosts($link.Address,$link.Prefix)
    $nearby = @(Get-NetNeighbor -InterfaceIndex $link.Index -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -in $hosts -and $_.LinkLayerAddress -and
                      $policy.Peers.ContainsKey(($_.LinkLayerAddress -replace '[-:]','')) } |
        Select-Object -ExpandProperty IPAddress)
    $allowed = [string[]]@($policy.Peers.Keys)
    $found = [VinculaWifiNeighbors]::Find($link.Address,$nearby,$allowed)
    $missing = [string[]]@($allowed | Where-Object {
        $known = $_
        !@($found.Values | Where-Object { $policy.Peers[$_] -eq $policy.Peers[$known] }).Count
    })
    if ($missing.Count) {
        $extra = [VinculaWifiNeighbors]::Find($link.Address,$hosts,$missing)
        foreach ($address in $extra.Keys) {
            if (!$found.TryAdd($address,$extra[$address]) -and $found[$address] -ne $extra[$address]) {
                $discard = ''
                [void]$found.TryRemove($address,[ref]$discard)
            }
        }
    }
    $byPeer = @{}
    foreach ($address in $found.Keys) {
        $id = $policy.Peers[$found[$address]]
        $byPeer[$id] += @($address)
    }
    $result = @{}
    foreach ($id in $byPeer.Keys) {
        if ($byPeer[$id].Count -eq 1) { $result[$id]=$byPeer[$id][0] }
    }
    return $result
}

function Desired-Rules($policy, $link, $peers) {
    if (!$link -or !$peers.Count) { return }
    $baselines = @(Get-NetFirewallRule -Name $policy.DesktopRule)
    if ($baselines.Count -ne 1) { throw 'Expected one installed Deskflow firewall rule.' }
    $baseline = $baselines[0]
    $engine = [Environment]::ExpandEnvironmentVariables(($baseline | Get-NetFirewallApplicationFilter).Program)
    $ports = $baseline | Get-NetFirewallPortFilter
    $portList = @($ports.LocalPort | ForEach-Object { [string]$_ })
    $sshd = Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'
    if ($baseline.Action -ne 'Allow' -or $baseline.Direction -ne 'Inbound' -or $ports.Protocol -ne 'TCP' -or
        !$portList.Count -or @($portList | Where-Object { $_ -notmatch '^[1-9][0-9]{0,4}$' -or [int]$_ -gt 65535 }).Count -or
        !(Test-Path -LiteralPath $engine -PathType Leaf) -or !(Test-Path -LiteralPath $sshd -PathType Leaf)) {
        throw 'Installed OpenSSH or Deskflow firewall policy is incomplete.'
    }
    $profile = if ($link.Category -eq 'DomainAuthenticated') { 'Domain' } else { $link.Category }
    foreach ($id in $peers.Keys) {
        $prefix = 'Vincula-WiFi-Pair-' + $id.ToString('N')
        $scope = @{Direction='Inbound'; Action='Allow'; Enabled='True'; Protocol='TCP'; Profile=$profile
                   InterfaceAlias=$policy.Interface; LocalAddress=$link.Address; RemoteAddress=$peers[$id]
                   EdgeTraversalPolicy='Block'}
        $scope + @{Name="$prefix-SSH"; Program=$sshd; LocalPort=@('22')}
        $scope + @{Name="$prefix-Deskflow"; Program=$engine; LocalPort=$portList}
    }
}

function Set-PairedRules($desired) {
    $group = 'Vincula Paired Wi-Fi'
    $owned = @{}
    Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match '^Vincula-WiFi-Pair-[0-9a-f]{32}-(SSH|Deskflow)$'
    } | ForEach-Object { $owned[$_.Name]=$_ }
    foreach ($rule in $desired) {
        if (!$owned.ContainsKey($rule.Name) -and (Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue)) {
            throw 'A paired firewall rule name conflicts with an existing rule.'
        }
    }
    foreach ($rule in $owned.Values) {
        if ($rule.Name -notin @($desired.Name) -and $rule.Enabled -eq 'True') {
            Disable-NetFirewallRule -InputObject $rule
        }
    }
    foreach ($rule in $desired) {
        if ($owned.ContainsKey($rule.Name)) {
            Set-NetFirewallRule @rule
        } else {
            New-NetFirewallRule @rule -DisplayName $rule.Name -Group $group | Out-Null
        }
    }
}

$reconcile = $Apply -and $PSCmdlet.ShouldProcess('Vincula paired Wi-Fi', 'Reconcile managed firewall rules')
try {
    $policy = Read-Policy
    Initialize-WifiProbe
    $link = Approved-Link $policy
    $rules = @()
    if ($link) {
        $peers = Peer-Addresses $policy $link
        $current = Approved-Link $policy
        if ($current -and ($link | ConvertTo-Json -Compress) -eq ($current | ConvertTo-Json -Compress)) {
            $rules = @(Desired-Rules $policy $link $peers)
        } else {
            $link = $null
        }
    }
    if ($RequireAllPeers -and (!$link -or $rules.Count -ne (2 * @($policy.Peers.Values | Select-Object -Unique).Count))) {
        throw 'Connect to an approved Wi-Fi network with all configured peers reachable before migrating.'
    }
    if ($reconcile) { Set-PairedRules $rules }
    [pscustomobject]@{approved_link=[bool]$link; rules=$rules} | ConvertTo-Json -Depth 4 -Compress
} catch {
    if ($reconcile) { Set-PairedRules @() }
    throw
}
