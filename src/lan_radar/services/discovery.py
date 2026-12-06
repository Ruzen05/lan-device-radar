"""Cross-platform ARP correlation and concurrent async LAN subnet scanner."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import platform
import re
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path

from lan_radar.config import DEFAULT_PORTS
from lan_radar.services.oui import lookup_vendor, normalize_mac

MAX_HOSTS = 256

_WINDOWS_ARP_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)",
)
_LINUX_PROC_ARP_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(0x[0-9a-fA-F]+)\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+\S+\s+(\S+)",
)
_IP_NEIGH_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(\S+)",
)
_BSD_ARP_RE = re.compile(
    r"^\S+\s+\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\s+on\s+(\S+)",
)

_INVALID_MACS = {"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}


@dataclass(slots=True)
class ArpEntry:
    """Single IP-to-MAC mapping parsed from the OS ARP / neighbor cache."""

    ip_address: str
    mac_address: str
    interface: str | None = None
    state: str | None = None


@dataclass(slots=True)
class DiscoveredHost:
    """A host observed online during a subnet discovery pass."""

    ip_address: str
    mac_address: str
    hostname: str | None
    vendor: str
    open_ports: list[int]


def _is_valid_unicast_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ipaddress.AddressValueError:
        return False
    return not (addr.is_multicast or addr.is_unspecified or ip_str.endswith(".255"))


def _pad_bsd_mac(raw_mac: str) -> str:
    parts = [part.zfill(2) for part in raw_mac.split(":")]
    return normalize_mac(":".join(parts))


def _synthetic_mac_for_ip(ip_str: str) -> str:
    """Generate a deterministic locally-administered MAC for L3/loopback hosts lacking ARP."""
    octets = ipaddress.IPv4Address(ip_str).packed
    return f"02:00:{octets[0]:02X}:{octets[1]:02X}:{octets[2]:02X}:{octets[3]:02X}"


def parse_arp_output(output: str) -> list[ArpEntry]:
    """Parse Windows `arp -a`, Linux `/proc/net/arp`, Linux `ip neigh`, or BSD `arp -a` output."""
    entries_by_ip: dict[str, ArpEntry] = {}
    current_interface: str | None = None

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if line.lower().startswith("interface:"):
            parts = line.split()
            current_interface = parts[1] if len(parts) > 1 else None
            continue

        if match := _WINDOWS_ARP_RE.match(line):
            ip_addr, raw_mac, entry_type = match.groups()
            mac = normalize_mac(raw_mac)
            if mac in _INVALID_MACS or not _is_valid_unicast_ipv4(ip_addr):
                continue
            entries_by_ip[ip_addr] = ArpEntry(
                ip_address=ip_addr,
                mac_address=mac,
                interface=current_interface,
                state=entry_type.lower(),
            )
            continue

        if match := _LINUX_PROC_ARP_RE.match(line):
            ip_addr, flags, raw_mac, dev = match.groups()
            if flags.lower() == "0x0":
                continue
            mac = normalize_mac(raw_mac)
            if mac in _INVALID_MACS or not _is_valid_unicast_ipv4(ip_addr):
                continue
            entries_by_ip[ip_addr] = ArpEntry(
                ip_address=ip_addr,
                mac_address=mac,
                interface=dev,
                state=flags,
            )
            continue

        if match := _IP_NEIGH_RE.match(line):
            ip_addr, dev, raw_mac, state = match.groups()
            if state.upper() == "FAILED":
                continue
            mac = normalize_mac(raw_mac)
            if mac in _INVALID_MACS or not _is_valid_unicast_ipv4(ip_addr):
                continue
            entries_by_ip[ip_addr] = ArpEntry(
                ip_address=ip_addr,
                mac_address=mac,
                interface=dev,
                state=state.lower(),
            )
            continue

        if match := _BSD_ARP_RE.match(line):
            ip_addr, raw_mac, dev = match.groups()
            mac = _pad_bsd_mac(raw_mac)
            if mac in _INVALID_MACS or not _is_valid_unicast_ipv4(ip_addr):
                continue
            entries_by_ip[ip_addr] = ArpEntry(
                ip_address=ip_addr,
                mac_address=mac,
                interface=dev,
                state="arp",
            )

    return list(entries_by_ip.values())


def read_arp_table() -> list[ArpEntry]:
    """Safely read the local OS ARP / neighbor table without invoking a shell."""
    system = platform.system().lower()
    if system == "linux":
        proc_arp = Path("/proc/net/arp")
        if proc_arp.is_file():
            try:
                content = proc_arp.read_text(encoding="utf-8", errors="replace")
                parsed = parse_arp_output(content)
                if parsed:
                    return parsed
            except OSError:
                pass
        for cmd in (["ip", "neigh"], ["arp", "-a"]):
            try:
                proc = subprocess.run(
                    cmd,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout:
                    parsed = parse_arp_output(proc.stdout)
                    if parsed:
                        return parsed
            except (OSError, subprocess.SubprocessError):
                continue

    try:
        proc = subprocess.run(
            ["arp", "-a"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.stdout:
            return parse_arp_output(proc.stdout)
    except (OSError, subprocess.SubprocessError):
        return []
    return []


def detect_default_cidr() -> str:
    """Best-effort detection of the local `/24` IPv4 subnet."""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("192.0.2.1", 80))
        local_ip = sock.getsockname()[0]
        network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
        return str(network)
    except OSError:
        return "192.168.1.0/24"
    finally:
        if sock is not None:
            sock.close()


async def probe_tcp_port(ip: str, port: int, timeout: float = 0.6) -> bool:
    """Attempt an async TCP handshake to `(ip, port)` and return True if open."""
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        return True
    except (OSError, TimeoutError):
        return False
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()


async def resolve_hostname(ip: str, timeout: float = 0.5) -> str | None:
    """Perform non-blocking reverse DNS lookup with a short timeout."""
    loop = asyncio.get_running_loop()
    try:
        hostname, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip),
            timeout=timeout,
        )
        return hostname
    except (OSError, TimeoutError, socket.herror, socket.gaierror):
        return None


def _target_hosts_for_cidr(cidr: str) -> tuple[ipaddress.IPv4Network, list[str]]:
    network = ipaddress.ip_network(cidr, strict=False)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError(f"Only IPv4 subnets are currently supported: {cidr}")
    if network.num_addresses == 1:
        return network, [str(network.network_address)]
    hosts = [str(host) for host in list(network.hosts())[:MAX_HOSTS]]
    return network, hosts


async def scan_subnet(
    cidr: str,
    ports: list[int] | None = None,
    *,
    timeout: float = 0.6,
    max_concurrency: int = 128,
    resolve_hostnames: bool = True,
    arp_entries: list[ArpEntry] | None = None,
) -> tuple[list[DiscoveredHost], int]:
    """Concurrently probe hosts in `cidr` (capped at `MAX_HOSTS=256`) and correlate ARP.

    Returns `(discovered_hosts, hosts_scanned_count)`.
    """
    target_ports = list(ports) if ports is not None else list(DEFAULT_PORTS)
    network, target_ips = _target_hosts_for_cidr(cidr)
    semaphore = asyncio.Semaphore(max(1, max_concurrency))

    async def probe_host(ip_str: str) -> tuple[str, list[int]]:
        open_ports: list[int] = []

        async def _probe_single(port: int) -> int | None:
            async with semaphore:
                is_open = await probe_tcp_port(ip_str, port, timeout=timeout)
                return port if is_open else None

        results = await asyncio.gather(*(_probe_single(p) for p in target_ports))
        open_ports = sorted(p for p in results if p is not None)
        return ip_str, open_ports

    probe_results = await asyncio.gather(*(probe_host(ip) for ip in target_ips))
    ports_by_ip: dict[str, list[int]] = dict(probe_results)

    # Read ARP after active probing so OS neighbor cache includes newly contacted hosts.
    if arp_entries is None:
        arp_entries = await asyncio.to_thread(read_arp_table)

    arp_by_ip: dict[str, ArpEntry] = {}
    for entry in arp_entries:
        try:
            addr = ipaddress.IPv4Address(entry.ip_address)
        except ipaddress.AddressValueError:
            continue
        if addr in network:
            arp_by_ip[entry.ip_address] = entry

    online_ips: list[str] = []
    seen_ip_set: set[str] = set()
    for ip in target_ips:
        if ip in arp_by_ip or ports_by_ip.get(ip):
            online_ips.append(ip)
            seen_ip_set.add(ip)

    # Also include any ARP entries within the subnet even if beyond MAX_HOSTS cap
    for ip in arp_by_ip:
        if ip not in seen_ip_set:
            online_ips.append(ip)
            seen_ip_set.add(ip)

    hostnames: dict[str, str | None] = {}
    if resolve_hostnames and online_ips:

        async def _resolve(ip: str) -> tuple[str, str | None]:
            async with semaphore:
                return ip, await resolve_hostname(ip)

        resolved = await asyncio.gather(*(_resolve(ip) for ip in online_ips))
        hostnames = dict(resolved)

    discovered: list[DiscoveredHost] = []
    for ip in sorted(online_ips, key=lambda item: ipaddress.IPv4Address(item)):
        arp = arp_by_ip.get(ip)
        mac = arp.mac_address if arp is not None else _synthetic_mac_for_ip(ip)
        vendor = lookup_vendor(mac)
        discovered.append(
            DiscoveredHost(
                ip_address=ip,
                mac_address=mac,
                hostname=hostnames.get(ip),
                vendor=vendor,
                open_ports=ports_by_ip.get(ip, []),
            )
        )

    return discovered, len(target_ips)
