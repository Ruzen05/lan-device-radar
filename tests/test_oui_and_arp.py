"""Tests for IEEE OUI vendor lookups and cross-platform ARP table parsing."""

from __future__ import annotations

import pytest

from lan_radar.services.discovery import parse_arp_output
from lan_radar.services.oui import UNKNOWN_VENDOR, lookup_vendor, normalize_mac


@pytest.mark.parametrize(
    ("raw_mac", "expected"),
    [
        ("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF"),
        ("aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF"),
        ("b827.eb11.2233", "B8:27:EB:11:22:33"),
        ("dca632445566", "DC:A6:32:44:55:66"),
    ],
)
def test_normalize_mac_valid_formats(raw_mac: str, expected: str) -> None:
    assert normalize_mac(raw_mac) == expected


@pytest.mark.parametrize("bad_mac", ["", "not-a-mac", "AA:BB:CC:DD:EE", "GG:HH:II:JJ:KK:LL"])
def test_normalize_mac_invalid_raises(bad_mac: str) -> None:
    with pytest.raises(ValueError):
        normalize_mac(bad_mac)


def test_lookup_vendor_known_and_unknown() -> None:
    assert lookup_vendor("b8-27-eb-12-34-56") == "Raspberry Pi Foundation"
    assert lookup_vendor("24:0A:C4:AA:BB:CC") == "Espressif Inc."
    assert lookup_vendor("00:50:56:11:22:33") == "VMware, Inc."
    assert lookup_vendor("50:c7:bf:01:02:03") == "TP-Link Technologies"
    # Unassigned universal OUI (U/L bit = 0) falls back to Unknown Vendor
    assert lookup_vendor("00:00:5E:00:53:01") == UNKNOWN_VENDOR


def test_parse_windows_arp_output() -> None:
    sample = """
Interface: 192.168.1.50 --- 0xc
  Internet Address      Physical Address      Type
  192.168.1.1           50-c7-bf-aa-bb-cc     dynamic
  192.168.1.25          b8-27-eb-11-22-33     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
    entries = parse_arp_output(sample)
    assert len(entries) == 2
    assert entries[0].ip_address == "192.168.1.1"
    assert entries[0].mac_address == "50:C7:BF:AA:BB:CC"
    assert entries[0].interface == "192.168.1.50"
    assert entries[1].ip_address == "192.168.1.25"
    assert entries[1].mac_address == "B8:27:EB:11:22:33"


def test_parse_linux_proc_net_arp() -> None:
    sample = """
IP address       HW type     Flags       HW address            Mask     Device
10.0.0.1         0x1         0x2         00:27:22:12:34:56     *        eth0
10.0.0.99        0x1         0x0         00:00:00:00:00:00     *        eth0
10.0.0.42        0x1         0x2         24:0a:c4:77:88:99     *        wlan0
"""
    entries = parse_arp_output(sample)
    assert len(entries) == 2
    assert entries[0].ip_address == "10.0.0.1"
    assert entries[0].mac_address == "00:27:22:12:34:56"
    assert entries[0].interface == "eth0"
    assert entries[1].ip_address == "10.0.0.42"
    assert entries[1].interface == "wlan0"


def test_parse_linux_ip_neigh() -> None:
    sample = """
192.168.10.1 dev enp3s0 lladdr 18:e8:29:aa:11:22 REACHABLE
192.168.10.5 dev enp3s0 lladdr dc:a6:32:bb:33:44 STALE
192.168.10.99 dev enp3s0  FAILED
"""
    entries = parse_arp_output(sample)
    assert len(entries) == 2
    assert entries[0].mac_address == "18:E8:29:AA:11:22"
    assert entries[0].state == "reachable"
    assert entries[1].mac_address == "DC:A6:32:BB:33:44"
    assert entries[1].state == "stale"
