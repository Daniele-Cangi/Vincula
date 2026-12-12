# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Windows-specific bindings for the fixed OpenSSH Core receiver."""

import base64
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

import jobs
import node_access
import node_owner
import node_ssh
import professional
import transfer_storage
import transfer_wire
import wire_framing


def account_name():
    import win32api

    security, sid = transfer_storage._windows_account()
    name, domain, _ = security.LookupAccountSid(None, security.ConvertStringSidToSid(sid))
    return f"{domain}\\{name}" if domain and domain.casefold() != win32api.GetComputerName().casefold() else name


def default_host_key():
    return Path(node_ssh.environment()["PROGRAMDATA"]) / "ssh/ssh_host_ed25519_key.pub"


def _encode(shell, script):
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"{shell} -NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}"


def _literal(value):
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return f"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'))"


def _compact_literal(value):
    # ASCII quotes use PowerShell's literal escaping. Keep the encoded form
    # for Unicode, which can include other characters parsed as quote marks.
    if value.isascii() and value.isprintable():
        return "'" + value.replace("'", "''") + "'"
    return _literal(value)


def _launch_arguments(catalog, state_id, binding):
    import win32api

    shell = Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe"
    professional.require(re.fullmatch(r"[a-zA-Z]:[a-zA-Z0-9._\\-]+", str(shell)) and shell.is_file(),
                         "The system Windows PowerShell executable must have a literal shell-safe path.")
    arguments = ["-I", "-B", str(jobs.ROOT / "jobs.py"), "core-stdin",
                 "--catalog", str(catalog), "--state-id", state_id]
    if binding:
        arguments += ["--key-binding", binding]
    return shell, arguments


def forced_command(catalog, state_id, binding=None, *, binary=True, stream=True, transfer_in_core=False,
                   compact_literals=False):
    """Use a raw stdio relay for the installed Core's bounded frame parsers."""
    if not binary or not stream:
        return _framed_command(catalog, state_id, binding, binary=binary)
    shell, arguments = _launch_arguments(catalog, state_id, binding)
    if transfer_in_core:
        arguments.append("--windows-transfer-envelope")
    commands = [node_ssh.CORE_RPC_COMMAND, node_ssh.CORE_TRANSFER_COMMAND, node_ssh.CORE_DESKTOP_COMMAND]
    if binding:
        commands.append(node_ssh.CORE_WITHDRAW_COMMAND)
    allowed = ",".join(f"'{command}'" for command in commands)
    binary_input = ""
    if not transfer_in_core:
        # Keep the Windows envelope at the SSH boundary. A restored worker
        # can receive the same bare transfer frame as it did before streaming.
        binary_input = f"""$incoming = [Console]::OpenStandardInput()
if ($env:SSH_ORIGINAL_COMMAND -ceq '{node_ssh.CORE_TRANSFER_COMMAND}') {{
    $reader = [IO.BinaryReader]::new($incoming)
    $text = [Text.Encoding]::ASCII.GetString($reader.ReadBytes({wire_framing.HEADER_BYTES}))
    if ($text -cnotmatch '\\A[0-9a-f]{{8}}\\n\\z') {{ exit 19 }}
    $length = [Convert]::ToInt32($text.Substring(0, 8), 16)
    if ($length -lt 0 -or $length -gt {transfer_wire.MAX_FRAME_BYTES}) {{ exit 19 }}
    $packet = $reader.ReadBytes($length)
    if ($packet.Length -ne $length) {{ exit 19 }}
    $incoming = [IO.MemoryStream]::new($packet)
}}
"""
    incoming_setup = "    $incoming = [Console]::OpenStandardInput()\n" if transfer_in_core else ""
    literal = _compact_literal if compact_literals else _literal
    script = f"""$ErrorActionPreference = 'Stop'
if ($env:SSH_ORIGINAL_COMMAND -cnotin @({allowed})) {{ exit 19 }}
{binary_input}$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = {literal(sys.executable)}
$start.Arguments = {literal(subprocess.list2cmdline(arguments))}
$start.EnvironmentVariables['LOCALAPPDATA'] = {literal(str(jobs.ROOT.parent))}
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
if ([Console]::InputEncoding.GetPreamble().Length) {{
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
}}
$process = [Diagnostics.Process]::Start($start)
try {{
    $stdout = $process.StandardOutput.BaseStream.CopyToAsync([Console]::OpenStandardOutput())
    $stderr = $process.StandardError.BaseStream.CopyToAsync([Console]::OpenStandardError())
{incoming_setup}    $destination = $process.StandardInput.BaseStream
    $buffer = [byte[]]::new(65536)
    $read = $incoming.ReadAsync($buffer, 0, $buffer.Length)
    while (-not $process.WaitForExit(10)) {{
        if ($null -eq $read -or -not $read.IsCompleted) {{ continue }}
        $count = $read.GetAwaiter().GetResult()
        if ($count -eq 0) {{
            $process.StandardInput.Close()
            $read = $null
        }} else {{
            $destination.Write($buffer, 0, $count)
            $destination.Flush()
            $read = $incoming.ReadAsync($buffer, 0, $buffer.Length)
        }}
    }}
    [void]$stdout.GetAwaiter().GetResult()
    [void]$stderr.GetAwaiter().GetResult()
    exit $process.ExitCode
}} finally {{ $process.Dispose() }}
"""
    if compact_literals:
        script = "\n".join(line.strip() for line in script.splitlines())
    return _encode(shell, script)


def _framed_command(catalog, state_id, binding=None, *, binary=True):
    """Render the earlier launcher verbatim for existing Windows key entries."""
    shell, arguments = _launch_arguments(catalog, state_id, binding)
    guard = f"$env:SSH_ORIGINAL_COMMAND -cne '{node_ssh.CORE_RPC_COMMAND}'"
    if binding:
        guard = (f"$env:SSH_ORIGINAL_COMMAND -cnotin @('{node_ssh.CORE_RPC_COMMAND}',"
                 f"'{node_ssh.CORE_WITHDRAW_COMMAND}')")
    frame_limit = wire_framing.MAX_WIRE_BYTES - wire_framing.HEADER_BYTES
    bounds = str(frame_limit)
    binary_setup = ""
    input_offset = "0"
    if binary:
        guard = f"({guard}) -and $env:SSH_ORIGINAL_COMMAND -cne '{node_ssh.CORE_TRANSFER_COMMAND}'"
        binary_setup = f"""$limit = {frame_limit}
$offset = 0
if ($env:SSH_ORIGINAL_COMMAND -ceq '{node_ssh.CORE_TRANSFER_COMMAND}') {{
    $limit = {transfer_wire.MAX_FRAME_BYTES}
    $offset = {wire_framing.HEADER_BYTES}
}}
"""
        bounds = "$limit"
        input_offset = "$offset"
    input_count = "$packet.Length" if not binary else "($packet.Length - $offset)"
    arguments = subprocess.list2cmdline(arguments)

    script = f"""$ErrorActionPreference = 'Stop'
if ({guard}) {{ exit 19 }}
{binary_setup}function Read-Fully($stream, [byte[]]$buffer, [int]$offset, [int]$count) {{
    while ($count -gt 0) {{
        $size = $stream.Read($buffer, $offset, $count)
        if ($size -le 0) {{ throw 'Incomplete Core frame' }}
        $offset += $size
        $count -= $size
    }}
}}
$incoming = [Console]::OpenStandardInput()
$header = [byte[]]::new({wire_framing.HEADER_BYTES})
Read-Fully $incoming $header 0 $header.Length
$text = [Text.Encoding]::ASCII.GetString($header)
if ($text -cnotmatch '\\A[0-9a-f]{{8}}\\n\\z') {{ throw 'Invalid Core frame' }}
$length = [Convert]::ToInt64($text.Substring(0, 8), 16)
if ($length -gt {bounds}) {{ throw 'Oversized Core frame' }}
$packet = [byte[]]::new($header.Length + [int]$length)
[Array]::Copy($header, $packet, $header.Length)
Read-Fully $incoming $packet $header.Length $length
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = {_literal(sys.executable)}
$start.Arguments = {_literal(arguments)}
$start.EnvironmentVariables['LOCALAPPDATA'] = {_literal(str(jobs.ROOT.parent))}
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
if ([Console]::InputEncoding.GetPreamble().Length) {{
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
}}
$process = [Diagnostics.Process]::Start($start)
try {{
    $stdout = $process.StandardOutput.BaseStream.CopyToAsync([Console]::OpenStandardOutput())
    $stderr = $process.StandardError.BaseStream.CopyToAsync([Console]::OpenStandardError())
    $process.StandardInput.BaseStream.Write($packet, {input_offset}, {input_count})
    $process.StandardInput.Close()
    $process.WaitForExit()
    [void]$stdout.GetAwaiter().GetResult()
    [void]$stderr.GetAwaiter().GetResult()
    exit $process.ExitCode
}} finally {{ $process.Dispose() }}
"""
    return _encode(shell, script)


def observe_installation(catalog, release, pin):
    """Match the owner-private installed helpers and state to the approved Core."""
    professional.verify_runtime_artifact(release, pin)
    raw = professional._manifest_bytes(release)
    professional.require(sha256(raw).hexdigest() == pin, "The approved Core manifest changed.")
    manifest = json.loads(raw, object_pairs_hook=professional._unique_manifest_keys)
    info = jobs._core_node_info(catalog)
    runtime = node_owner.runtime_for(jobs.ROOT)
    node_access._paths(runtime, catalog, info["node_id"])
    for name in jobs.HELPERS:
        expected = manifest["files"][f"agent/{name}"]["sha256"]
        installed = jobs.ROOT / name
        node_access._protected(runtime, installed)
        with transfer_storage._open(installed, private=True) as stream:
            data = stream.read(1024 * 1024 + 1)
        professional.require(len(data) <= 1024 * 1024 and sha256(data).hexdigest() == expected,
                             f"The installed Windows Core helper differs from the approved release: {name}")
    return info
