# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only OS observations. Call outside SQLite transactions; failures stay unknown."""
import csv
import ctypes
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryFile
import time
from uuid import UUID


def linux_memory():
    values = {}
    for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
        name, _, value = line.partition(":")
        if name in {"MemTotal", "MemAvailable"}:
            fields = value.split()
            if len(fields) != 2 or fields[1] != "kB":
                raise ValueError("Unknown memory units.")
            values[name] = int(fields[0]) * 1024
    return values["MemTotal"], values["MemAvailable"]


def windows_memory():
    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32),
                    *[(name, ctypes.c_uint64) for name in (
                        "total", "available", "total_page", "available_page", "total_virtual",
                        "available_virtual", "extended")]]
    info = MemoryStatus()
    info.length = ctypes.sizeof(info)
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MemoryStatus)]
    api.GlobalMemoryStatusEx.restype = ctypes.c_int
    if not api.GlobalMemoryStatusEx(ctypes.byref(info)):
        raise OSError("Memory observation unavailable.")
    return info.total, info.available


def nvidia_observation(raw):
    if not isinstance(raw, bytes) or len(raw) > 65536:
        raise ValueError("GPU observation is not bounded.")
    devices = []
    for row in csv.reader(raw.decode("ascii").splitlines()):
        if len(row) != 3:
            raise ValueError("Unknown GPU observation fields.")
        identity, total, available = (value.strip() for value in row)
        if not identity.startswith(("GPU-", "MIG-")) or str(UUID(identity[4:])) != identity[4:]:
            raise ValueError("Stable GPU UUID unavailable.")
        total, available = int(total) * 1048576, int(available) * 1048576
        if not 0 <= available <= total:
            raise ValueError("Unknown GPU memory.")
        devices.append({"id": identity, "vram_total_bytes": total, "vram_available_bytes": available})
    if len(devices) > 128 or len({gpu["id"] for gpu in devices}) != len(devices):
        raise ValueError("Ambiguous GPU inventory.")
    return sorted(devices, key=lambda gpu: gpu["id"])


def nvidia_devices():
    executable = shutil.which("nvidia-smi")
    if executable is None:
        return None
    # Files avoid inherited-pipe EOF hangs on Windows. This fixed read-only tool
    # is bounded in time, and only its bounded public hardware metadata is read.
    with TemporaryFile() as output:
        subprocess.run([executable, "--query-gpu=uuid,memory.total,memory.free", "--format=csv,noheader,nounits"],
                       stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                       timeout=2, check=True,
                       creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
        output.seek(0)
        return nvidia_observation(output.read(65537))


def cpu_times():
    if sys.platform == "win32":
        idle, kernel, user = ctypes.c_uint64(), ctypes.c_uint64(), ctypes.c_uint64()
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.GetSystemTimes.argtypes = [ctypes.POINTER(ctypes.c_uint64)] * 3
        api.GetSystemTimes.restype = ctypes.c_int
        if not api.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            raise OSError("CPU observation unavailable.")
        return kernel.value + user.value, idle.value
    with Path("/proc/stat").open(encoding="ascii") as stream:
        values = [int(value) for value in stream.readline().split()[1:9]]
    return sum(values), values[3] + values[4]


def cpu_percent():
    total_before, idle_before = cpu_times()
    time.sleep(0.05)
    total_after, idle_after = cpu_times()
    total, idle = total_after - total_before, idle_after - idle_before
    return round(100 * (total - idle) / total, 2) if total > 0 and 0 <= idle <= total else None


def observe():
    """Unknown metrics are None; no guessed GPU IDs or zero-valued failures."""
    observed_at = time.time()
    total = available = None
    try:
        total, available = windows_memory() if sys.platform == "win32" else linux_memory()
        if not (type(total) is int and type(available) is int and 0 <= available <= total):
            total = available = None
    except (OSError, ValueError, KeyError):
        total = available = None
    try:
        load = cpu_percent()
    except (OSError, ValueError, IndexError):
        load = None
    try:
        gpus = nvidia_devices()
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        gpus = None
    count = os.cpu_count()
    return {"observed_at": observed_at, "cpu_millis": count * 1000 if count else None, "cpu_percent": load,
            "memory_total_bytes": total, "memory_available_bytes": available, "gpus": gpus}


NETWORK_FIELDS = ("rx_bytes", "tx_bytes", "rx_errors", "tx_errors")


def linux_network_interfaces():
    root = Path("/sys/class/net")
    for line in Path("/proc/net/dev").read_text(encoding="ascii").splitlines()[2:]:
        name, _, values = line.partition(":")
        interface = root / name.strip()
        if not (interface / "device").exists() or (interface / "operstate").read_text().strip() != "up":
            continue
        fields = values.split()
        index = (interface / "ifindex").read_text().strip()
        yield index, tuple(int(fields[column]) for column in (0, 8, 2, 10))


def windows_network_interfaces():
    # MIB_IF_ROW2 uses native alignment, including padding before 64-bit counters.
    u8, u16, u32, u64 = ctypes.c_uint8, ctypes.c_uint16, ctypes.c_uint32, ctypes.c_uint64

    class Row(ctypes.Structure):
        _fields_ = [
            ("luid", u64), ("index", u32), ("interface_guid", u32 * 4),
            ("alias", u16 * 257), ("description", u16 * 257),
            ("address_length", u32), ("address", u8 * 32), ("permanent_address", u8 * 32),
            *[(name, u32) for name in ("mtu", "type", "tunnel", "media", "physical_media", "access", "direction")],
            ("flags", u8), ("state", u32), ("admin_state", u32), ("media_state", u32),
            ("network_guid", u32 * 4), ("connection_type", u32),
            *[(name, u64) for name in (
                "tx_speed", "rx_speed", "rx_bytes", "rx_unicast", "rx_non_unicast", "rx_discard", "rx_errors",
                "rx_unknown", "rx_unicast_bytes", "rx_multicast_bytes", "rx_broadcast_bytes",
                "tx_bytes", "tx_unicast", "tx_non_unicast", "tx_discard", "tx_errors",
                "tx_unicast_bytes", "tx_multicast_bytes", "tx_broadcast_bytes", "queue_length")],
        ]

    class Table(ctypes.Structure):
        _fields_ = [("count", u32), ("first", Row * 1)]

    api = ctypes.WinDLL("iphlpapi", use_last_error=True)
    table = ctypes.POINTER(Table)()
    api.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.POINTER(Table))]
    api.GetIfTable2.restype = u32
    api.FreeMibTable.argtypes = [ctypes.c_void_p]
    api.FreeMibTable.restype = None
    if api.GetIfTable2(ctypes.byref(table)) != 0:
        raise OSError("Network interface counters unavailable.")
    try:
        if not table or table.contents.count > 4096:
            raise ValueError("Invalid network interface table.")
        base = ctypes.addressof(table.contents) + Table.first.offset
        for index in range(table.contents.count):
            row = Row.from_address(base + index * ctypes.sizeof(Row))
            if row.state == 1 and row.flags & 1 and not row.flags & 2 and row.type != 24:
                yield str(row.luid), tuple(getattr(row, field) for field in NETWORK_FIELDS)
    finally:
        api.FreeMibTable(table)


def network_counters():
    try:
        read_interfaces = windows_network_interfaces if sys.platform == "win32" else linux_network_interfaces
        interfaces = dict(read_interfaces())
        if not interfaces or any(value < 0 for counters in interfaces.values() for value in counters):
            return None
        scope = sha256(",".join(sorted(interfaces)).encode("ascii")).hexdigest()
        totals = map(sum, zip(*interfaces.values(), strict=True))
        return {"interface_set": scope, **dict(zip(NETWORK_FIELDS, totals, strict=True))}
    except (OSError, ValueError, IndexError, AttributeError):
        return None
