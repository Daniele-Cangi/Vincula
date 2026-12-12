# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Read Discovery's neighbor and DHCP inventory independently of onboarding."""

from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_address
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from uuid import UUID


DNS_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
WINDOWS_DNS = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$dns = @{}
Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object {
    $dns[$_.InterfaceIndex] = @($_.ServerAddresses)
}
$rows = @(Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object {
    @{ bind = $_.IPAddress; servers = @($dns[$_.InterfaceIndex]) }
})
ConvertTo-Json -InputObject $rows -Depth 4 -Compress
"""


def inventory_segments(links):
    """Derive a passive collection plan from the host's on-link networks."""
    scopes = []
    for name, address in sorted(set(links), key=lambda item: (
            item[1].version, item[1].network.prefixlen, item[1].network, item[0])):
        network = address.network
        if address.ip.is_loopback or address.ip.is_multicast or network.network_address.is_unspecified:
            continue
        zone = name if address.version == 6 and address.ip.is_link_local else None
        match = next((entry for entry in scopes if entry[0].version == address.version
                      and entry[1] == zone and network.subnet_of(entry[0])), None)
        if match is None:
            match = (network, zone, set())
            scopes.append(match)
        match[2].add(name)
    return [{"id": f"lan-{index}", "cidr": str(network), "interfaces": sorted(names)}
            for index, (network, _, names) in enumerate(scopes, start=1)]


def inventory_rows(snapshot):
    """Keep the original provenance of neighbors and DHCP assignments."""
    rows = {}
    for entry in snapshot["observations"]:
        source = entry.get("source")
        if source not in {"arp", "ndp", "dhcp"} or not entry.get("mac"):
            continue
        address = str(ip_address(entry["address"]))
        mac = entry["mac"]
        interface = entry["interface"]["name"] if source != "dhcp" else ""
        row = {"address": address, "interface": interface, "mac": mac, "source": source, "status": entry["status"]}
        if source == "dhcp":
            row.update(name=entry.get("hostname"), lease_state=entry["lease_state"], expires_at=entry["expires_at"])
        key = (address, interface, mac, source, row.get("expires_at") or "")
        rows[key] = row
    return sorted(rows.values(), key=lambda row: (
        ip_address(row["address"]).version, ip_address(row["address"]),
        row["mac"], row["source"], row["interface"].casefold()))


def _windows_neighbor_json(arguments):
    from vincula_discovery.neighbors import MAX_NATIVE_BYTES

    result = subprocess.run(arguments, capture_output=True, timeout=8, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode or len(result.stdout) > MAX_NATIVE_BYTES:
        raise ValueError("Lettura della cache dei vicini Windows non riuscita.")
    return json.loads(result.stdout)


def _configured_ipv4_dns():
    if sys.platform == "win32":
        rows = _windows_neighbor_json(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", WINDOWS_DNS])
        return {row["bind"]: row["servers"] for row in rows}

    program = shutil.which("resolvectl")
    if not program:
        return {}
    result = subprocess.run([program, "dns"], capture_output=True, timeout=4, encoding="utf-8", errors="replace")
    return _resolvectl_dns(result.stdout) if result.returncode == 0 else {}


def _resolvectl_dns(output):
    values = {}
    for line in output.splitlines():
        if not line.startswith("Link "):
            continue
        index, opening, rest = line[5:].partition(" (")
        name, closing, servers = rest.partition("):")
        if opening and closing and index.isascii() and index.isdecimal() and name:
            values[name] = servers.split()
    return values


def on_link_resolvers(links, configured, *, windows=False):
    """Only DNS servers configured on the same local link may receive its PTR queries."""
    result = {}
    for name, address in links:
        if address.version != 4:
            continue
        key = str(address.ip) if windows else name
        for raw in configured.get(key, ()):
            try:
                resolver = IPv4Address(raw)
            except (TypeError, ValueError):
                continue
            if (resolver in address.network and resolver != address.ip and not resolver.is_loopback
                    and not resolver.is_multicast and not resolver.is_unspecified):
                result.setdefault(name, []).append((address.network, str(resolver)))
    return result


def ptr_name(output, pointer):
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator and key.split() and key.split()[0].rstrip(".").casefold() == pointer:
            name = value.strip().rstrip(".")
            return name if DNS_NAME.fullmatch(name) else None
    return None


def _resolve_inventory_names(rows, links, *, cancelled=None):
    neighbors = [row for row in rows if row["source"] in {"arp", "arp-active"}]
    if not neighbors:
        return
    try:
        resolvers = on_link_resolvers(links, _configured_ipv4_dns(), windows=sys.platform == "win32")
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        return
    program = shutil.which("nslookup")
    if not program or not resolvers:
        return
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    lookups = []
    for row in neighbors:
        address = ip_address(row["address"])
        server = next((server for network, server in resolvers.get(row["interface"], ()) if address in network), None)
        if server:
            lookups.append((row, address.reverse_pointer, server))

    def resolve(query):
        if cancelled is not None and cancelled():
            return
        row, pointer, server = query
        try:
            result = subprocess.run([program, "-type=PTR", "-timeout=1", "-retry=1", pointer, server],
                                    capture_output=True, encoding="utf-8", errors="replace", timeout=3, **options)
        except (OSError, subprocess.TimeoutExpired):
            return
        if result.returncode == 0:
            row["name"] = ptr_name(result.stdout, pointer)

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(resolve, lookups[:64]))


def _dhcp_inventory(profile, plan):
    from vincula_discovery.inventory import InventoryFilter, collect_inventory

    try:
        profile.stat()
    except FileNotFoundError:
        return "unconfigured", None
    except OSError:
        return "unavailable", None
    try:
        from vincula_discovery.inventory import load_lease_profile
    except ImportError:
        return "runtime_update", None
    try:
        feeds = load_lease_profile(profile, plan)
        if not feeds:
            return "out_of_scope", None
        snapshot = collect_inventory(plan, feeds, InventoryFilter(), only_sources={"dhcp"})
    except (OSError, ValueError):
        return "unavailable", None
    summaries = snapshot["sources"]
    if not any(item["status"] == "read" for item in summaries):
        return "unavailable", snapshot
    if any(item["status"] != "read" or item["invalid"] for item in summaries) or snapshot["limits"]["limit_reached"]:
        return "partial", snapshot
    return "read", snapshot


def local_inventory(state, *, dhcp_only=False, resolve_names=True, ipv4_only=False):
    from vincula_discovery import neighbors
    from vincula_discovery.cooperative import MAX_SEGMENTS, Plan, parse_plan
    from vincula_discovery.inventory import InventoryFilter, collect_inventory
    from vincula_discovery.network import interfaces, ipv6_interfaces

    links = list(interfaces())
    if not dhcp_only and not ipv4_only:
        links.extend((name, address) for name, address, _ in ipv6_interfaces())
    segments = inventory_segments(links)
    snapshots = []
    ipv4 = [segment for segment in segments if ":" not in segment["cidr"]]
    profile = state / "inventory-leases.json"
    plan = (parse_plan({"schema_version": 1, "site": "locale", "segments": ipv4[:MAX_SEGMENTS]})
            if ipv4 else Plan("locale", ()))
    dhcp_status, leases = _dhcp_inventory(profile, plan)
    if leases is not None:
        snapshots.append(leases)
    windows = sys.platform == "win32" and not dhcp_only
    original_reader = neighbors.native_json
    if windows:
        # Discovery's read-only Windows provider invokes PowerShell. Keep its
        # exact commands and schema, suppressing the console for this GUI read.
        neighbors.native_json = _windows_neighbor_json
    try:
        if not dhcp_only:
            if ipv4:
                snapshots.append(collect_inventory(plan, [], InventoryFilter(), only_sources={"arp"}))
            ipv6 = [segment for segment in segments if ":" in segment["cidr"]]
            if ipv6:
                plan = parse_plan({"schema_version": 1, "site": "locale", "segments": ipv6[:MAX_SEGMENTS]})
                snapshots.append(collect_inventory(plan, [], InventoryFilter(), only_sources={"ndp"}))
    finally:
        if windows:
            neighbors.native_json = original_reader
    sources = [source for snapshot in snapshots for source in snapshot["sources"]]
    uncovered = any(source["status"] != "read" or source.get("interface_unavailable")
                    or source.get("segments_unavailable") for source in sources)
    rows = inventory_rows({"observations": [row for snapshot in snapshots for row in snapshot["observations"]]})
    if not dhcp_only and resolve_names:
        _resolve_inventory_names(rows, links)
    return {"devices": rows, "available": any(source["status"] == "read" for source in sources),
            "partial": uncovered or any(snapshot["limits"]["limit_reached"] for snapshot in snapshots)
            or len(segments) > MAX_SEGMENTS, "dhcp_status": dhcp_status}


def arp_links():
    """Treat an older provider as passive-only."""
    try:
        from vincula_discovery.lan_arp import available_links

        links = available_links()
        if len(links) <= 128:
            seen = set()
            valid = []
            for scope in links:
                if set(scope) != {"interface", "bind", "network", "profile"}:
                    continue
                interface = scope["interface"]
                network = IPv4Network(scope["network"])
                if (not isinstance(interface, str) or not 1 <= len(interface) <= 180 or not interface.isprintable()
                        or IPv4Address(scope["bind"]) not in network or network.num_addresses > 256):
                    continue
                if scope["profile"] is not None and str(UUID(scope["profile"])) != scope["profile"]:
                    continue
                link = (interface, str(network))
                if link not in seen:
                    valid.append(scope)
                    seen.add(link)
            return valid
    except (ImportError, OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return []


def active_arp(scope, cancelled, *, resolve_names=True):
    from vincula_discovery.inventory import normalize_mac
    from vincula_discovery.lan_arp import scan

    network = IPv4Network(scope["network"])
    result = scan(scope["interface"], IPv4Address(scope["bind"]), network, scope["profile"], cancelled=cancelled)
    rows = []
    for row in result["devices"]:
        mac = normalize_mac(row["mac"])
        address = IPv4Address(row["address"])
        if mac and address in network and str(address) != scope["bind"]:
            rows.append({"address": str(address), "mac": mac, "status": "observed",
                         "interface": scope["interface"], "source": "arp-active",
                         "collected_at": row["collected_at"]})
    if resolve_names and not cancelled():
        _resolve_inventory_names(rows, [(scope["interface"], IPv4Interface((scope["bind"], network.prefixlen)))],
                                 cancelled=cancelled)
    return {**result, "devices": rows}


def combine_inventory(passive, active):
    if not active:
        return passive
    def key(row):
        return row["interface"], row["address"], row["mac"]

    rows = {key(row): row for row in passive if row["source"] == "arp"}
    observations = []
    for row in active:
        name = row.get("name") or rows.get(key(row), {}).get("name")
        observations.append({**row, "name": name})
    seen = {key(row) for row in observations}
    combined = [row for row in passive if row["source"] != "arp" or key(row) not in seen]
    return sorted(combined + observations, key=lambda row: (
        ip_address(row["address"]).version, ip_address(row["address"]), row["interface"], row["source"], row["mac"]))


class ActiveArpPreferences:
    """One marker per locally recognized network profile and CIDR."""

    def __init__(self, state):
        self.directory = state / "inventory-arp"

    def marker(self, scope):
        if not scope["profile"]:
            return None
        identifier = UUID(scope["profile"])
        network = IPv4Network(scope["network"])
        return self.directory / f"{identifier}-{network.network_address}-{network.prefixlen}"

    def enabled(self, scope):
        import transfer_storage as storage

        try:
            path = self.marker(scope)
            if path is not None:
                storage._directory(self.directory, private=True)
                with storage._open(path, private=True) as marker:
                    return marker.read(2) == b"1"
        except (OSError, ValueError):
            return False
        return False

    def change(self, scope, enabled):
        import transfer_storage as storage

        path = self.marker(scope)
        if path is None:
            return
        if enabled:
            storage._directory(self.directory, private=True, create=True)
            try:
                with storage._open(path, write=True, create=True, private=True) as marker:
                    marker.write(b"1")
            except FileExistsError:
                if not self.enabled(scope):
                    raise ValueError("Preferenza ARP locale non valida.") from None
        else:
            try:
                storage._directory(self.directory, private=True)
                path.unlink(missing_ok=True)
            except FileNotFoundError:
                pass
