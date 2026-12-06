"""IEEE OUI MAC address normalization and vendor identification."""

from __future__ import annotations

import re

UNKNOWN_VENDOR = "Unknown Vendor"

_HEX_STRIP_RE = re.compile(r"[:\-.]")
_HEX_12_RE = re.compile(r"^[0-9A-Fa-f]{12}$")

# Built-in IEEE OUI prefix table (uppercase colon-separated 24-bit prefixes).
OUI_DATABASE: dict[str, str] = {
    # Raspberry Pi
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading Ltd",
    "E4:5F:01": "Raspberry Pi Trading Ltd",
    "2C:CF:67": "Raspberry Pi Ltd",
    "D8:3A:DD": "Raspberry Pi Trading Ltd",
    # Espressif / IoT Microcontrollers
    "24:0A:C4": "Espressif Inc.",
    "30:AE:A4": "Espressif Inc.",
    "7C:9E:BD": "Espressif Inc.",
    "A4:CF:12": "Espressif Inc.",
    "EC:FA:BC": "Espressif Inc.",
    "08:3A:F2": "Espressif Inc.",
    "00:1E:C0": "Microchip Technology Inc.",
    "04:A3:16": "Microchip Technology Inc.",
    # Virtualization & Hypervisors
    "00:50:56": "VMware, Inc.",
    "00:0C:29": "VMware, Inc.",
    "00:05:69": "VMware, Inc.",
    "00:1C:14": "VMware, Inc.",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU / KVM",
    "00:15:5D": "Microsoft Hyper-V",
    "00:1C:42": "Parallels, Inc.",
    "BC:24:11": "Proxmox Server Solutions",
    # Apple
    "00:1B:63": "Apple, Inc.",
    "3C:15:C2": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "D4:61:9D": "Apple, Inc.",
    "78:7B:8A": "Apple, Inc.",
    # Samsung
    "00:12:FB": "Samsung Electronics",
    "28:39:5E": "Samsung Electronics",
    "8C:77:12": "Samsung Electronics",
    "CC:07:AB": "Samsung Electronics",
    # Google & Smart Home
    "F4:F5:D8": "Google, Inc.",
    "54:60:09": "Google, Inc.",
    "3C:5A:B4": "Google, Inc.",
    "D8:6C:63": "Google, Inc.",
    "44:65:0D": "Amazon Technologies Inc.",
    "74:C2:46": "Amazon Technologies Inc.",
    "F0:27:2D": "Amazon Technologies Inc.",
    "AC:63:BE": "Amazon Technologies Inc.",
    "00:17:88": "Philips Lighting (Signify)",
    "EC:B5:FA": "Philips Lighting (Signify)",
    "00:0E:58": "Sonos, Inc.",
    "54:2A:1B": "Sonos, Inc.",
    "78:28:CA": "Sonos, Inc.",
    "94:9F:3E": "Sonos, Inc.",
    "B0:CE:18": "Ring LLC",
    "00:04:20": "Roku, Inc.",
    "B8:3E:59": "Roku, Inc.",
    "DC:3A:5E": "Roku, Inc.",
    # Routers & Networking Gear
    "50:C7:BF": "TP-Link Technologies",
    "AC:84:C6": "TP-Link Technologies",
    "B0:BE:76": "TP-Link Technologies",
    "E8:48:B8": "TP-Link Technologies",
    "18:D6:C7": "TP-Link Technologies",
    "28:C6:8E": "NETGEAR",
    "C0:3F:0E": "NETGEAR",
    "A0:40:A0": "NETGEAR",
    "E4:F4:C6": "NETGEAR",
    "04:D9:F5": "ASUSTek Computer",
    "2C:FD:A1": "ASUSTek Computer",
    "AC:9E:17": "ASUSTek Computer",
    "B0:6E:BF": "ASUSTek Computer",
    "00:27:22": "Ubiquiti Inc.",
    "18:E8:29": "Ubiquiti Inc.",
    "74:83:C2": "Ubiquiti Inc.",
    "80:2A:A8": "Ubiquiti Inc.",
    "FC:EC:DA": "Ubiquiti Inc.",
    "00:1A:2B": "Cisco Systems",
    "00:40:96": "Cisco Systems",
    "00:1B:D5": "Cisco Systems",
    "F4:CF:E2": "Cisco Systems",
    "48:A9:8A": "MikroTik",
    "CC:2D:E0": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "E4:8D:8C": "MikroTik",
    "00:17:9A": "D-Link Corporation",
    "1C:7E:E5": "D-Link Corporation",
    "00:1D:6B": "Belkin / Linksys",
    "C0:56:27": "Belkin / Linksys",
    # NAS & Storage
    "00:11:32": "Synology Inc.",
    "90:09:D0": "Synology Inc.",
    "00:08:9B": "QNAP Systems",
    "24:5E:BE": "QNAP Systems",
    # PC, Server & Chipset Vendors
    "00:1B:21": "Intel Corporate",
    "3C:97:0E": "Intel Corporate",
    "8C:8D:28": "Intel Corporate",
    "A0:36:9F": "Intel Corporate",
    "D4:3D:7E": "Intel Corporate",
    "00:E0:4C": "Realtek Semiconductor",
    "80:FA:5B": "Realtek Semiconductor",
    "98:FA:9B": "Realtek Semiconductor",
    "00:14:22": "Dell Inc.",
    "18:03:73": "Dell Inc.",
    "D4:BE:D9": "Dell Inc.",
    "F8:B1:56": "Dell Inc.",
    "3C:D9:2B": "Hewlett Packard",
    "9C:B6:54": "Hewlett Packard",
    "B4:B5:2F": "Hewlett Packard",
    "28:D2:44": "Lenovo",
    "50:7B:9D": "Lenovo",
    "98:EE:CB": "Lenovo",
    "00:04:4B": "NVIDIA Corporation",
    "48:B0:2D": "NVIDIA Corporation",
    # Mobile & Consumer Electronics
    "64:CC:2E": "Xiaomi Communications",
    "78:11:DC": "Xiaomi Communications",
    "F0:B4:29": "Xiaomi Communications",
    "00:18:82": "Huawei Technologies",
    "48:46:FB": "Huawei Technologies",
    "00:D9:D1": "Sony Interactive Entertainment",
    "FC:0F:E6": "Sony Interactive Entertainment",
    "00:1F:32": "Nintendo Co., Ltd.",
    "98:B6:E9": "Nintendo Co., Ltd.",
    # Printers & Peripherals
    "00:1B:A9": "Brother Industries",
    "30:05:5C": "Brother Industries",
    "00:1E:8F": "Canon Inc.",
    "18:0C:AC": "Canon Inc.",
    "00:26:AB": "Seiko Epson Corporation",
    "AC:18:26": "Seiko Epson Corporation",
    "00:24:E4": "Withings",
}


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to uppercase colon-separated `AA:BB:CC:DD:EE:FF`.

    Supports `AA:BB:CC:DD:EE:FF`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff`, and `aabbccddeeff`.
    Raises `ValueError` for malformed MAC addresses.
    """
    if not isinstance(mac, str):
        raise ValueError("MAC address must be a string.")
    cleaned = _HEX_STRIP_RE.sub("", mac.strip())
    if not _HEX_12_RE.match(cleaned):
        raise ValueError(f"Invalid MAC address format: {mac!r}")
    upper = cleaned.upper()
    return ":".join(upper[i : i + 2] for i in range(0, 12, 2))


def is_locally_administered(mac: str) -> bool:
    """Return True if the MAC address has the IEEE locally-administered bit (U/L) set."""
    normalized = normalize_mac(mac)
    first_octet = int(normalized[:2], 16)
    return bool(first_octet & 0x02)


def lookup_vendor(mac: str) -> str:
    """Resolve hardware vendor from a MAC address using the built-in IEEE OUI table."""
    try:
        normalized = normalize_mac(mac)
    except ValueError:
        return UNKNOWN_VENDOR
    prefix = normalized[:8]
    if prefix in OUI_DATABASE:
        return OUI_DATABASE[prefix]
    if is_locally_administered(normalized):
        return "Randomized / Local MAC"
    return UNKNOWN_VENDOR
