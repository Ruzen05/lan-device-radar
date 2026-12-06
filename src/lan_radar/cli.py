"""Typer + Rich CLI for LAN Device Radar."""

from __future__ import annotations

import asyncio
from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from lan_radar import __version__
from lan_radar.config import Settings
from lan_radar.db import Database, DeviceRecord, InventorySummary
from lan_radar.services.monitor import MonitorService, ScanSummary

app = typer.Typer(
    name="lan-radar",
    help="Cross-platform async LAN device radar, inventory monitor, and alert dashboard.",
    no_args_is_help=True,
)
console = Console()


def _load_settings(db_path: Path | None = None) -> Settings:
    settings = Settings.from_env()
    if db_path is not None:
        settings.db_path = db_path
    return settings


def _render_devices_table(devices: list[DeviceRecord], title: str = "LAN Devices") -> Table:
    table = Table(title=title, show_lines=False, header_style="bold cyan")
    table.add_column("ID", justify="right", style="dim")
    table.add_column("Status")
    table.add_column("IP Address", style="bold")
    table.add_column("MAC Address", style="magenta")
    table.add_column("Hostname / Label")
    table.add_column("Vendor", style="cyan")
    table.add_column("Open Ports")
    table.add_column("Trust")

    for dev in devices:
        status_badge = (
            "[green]online[/green]" if dev.last_status == "online" else "[dim]offline[/dim]"
        )
        trust_badge = (
            "[bold green]trusted[/bold green]"
            if dev.is_trusted
            else "[bold yellow]unknown[/bold yellow]"
        )
        identity = dev.custom_label or dev.hostname or "-"
        if dev.custom_label and dev.hostname and dev.custom_label != dev.hostname:
            identity = f"{dev.custom_label} ({dev.hostname})"
        ports_str = ", ".join(str(p) for p in dev.open_ports) if dev.open_ports else "-"
        table.add_row(
            str(dev.id),
            status_badge,
            dev.ip_address,
            dev.mac_address,
            identity,
            dev.vendor,
            ports_str,
            trust_badge,
        )
    return table


def _render_scan_summary(summary: ScanSummary) -> None:
    panel_text = (
        f"[bold]Subnet:[/bold] {summary.cidr}   "
        f"[bold]Hosts Probed:[/bold] {summary.hosts_scanned}   "
        f"[bold]Online:[/bold] [green]{summary.devices_online}[/green]   "
        f"[bold]New:[/bold] [yellow]{summary.new_devices_found}[/yellow]   "
        f"[bold]IP Changes:[/bold] [red]{summary.ip_changes_detected}[/red]   "
        f"[bold]Alerts:[/bold] [bold red]{summary.alerts_triggered}[/bold red]"
    )
    console.print(Panel(panel_text, title=f"Scan Run #{summary.scan_run_id}", border_style="cyan"))
    if summary.devices:
        console.print(_render_devices_table(summary.devices, title="Discovered Online Devices"))
    else:
        console.print("[yellow]No active devices discovered in this pass.[/yellow]")

    if summary.alerts:
        console.print("\n[bold red]Triggered Alerts:[/bold red]")
        for alert in summary.alerts:
            console.print(f"  • [{alert.alert_type}] {alert.detail}")


async def _run_single_scan(settings: Settings, cidr: str | None) -> ScanSummary:
    db = Database(settings.db_path)
    await db.initialize()
    try:
        monitor = MonitorService(db, settings)
        return await monitor.run_scan(cidr=cidr)
    finally:
        await db.close()


async def _fetch_devices(
    settings: Settings, unknown_only: bool
) -> tuple[list[DeviceRecord], InventorySummary]:
    db = Database(settings.db_path)
    await db.initialize()
    try:
        devices = await db.list_devices(unknown_only=unknown_only)
        summary = await db.get_summary()
        return devices, summary
    finally:
        await db.close()


async def _update_trust(
    settings: Settings,
    identifier: str,
    *,
    trusted: bool,
    label: str | None = None,
) -> DeviceRecord | None:
    db = Database(settings.db_path)
    await db.initialize()
    try:
        return await db.set_device_trust(identifier, trusted=trusted, custom_label=label)
    finally:
        await db.close()


async def _watch_loop(settings: Settings, cidr: str | None, interval: int) -> None:
    db = Database(settings.db_path)
    await db.initialize()
    monitor = MonitorService(db, settings)
    cycle = 0
    try:
        while True:
            cycle += 1
            console.print(f"\n[bold cyan]Watch cycle #{cycle}[/bold cyan]")
            summary = await monitor.run_scan(cidr=cidr)
            _render_scan_summary(summary)
            console.print(f"[dim]Next scan in {interval}s (Ctrl+C to stop)...[/dim]")
            await asyncio.sleep(interval)
    finally:
        await db.close()


@app.command()
def scan(
    cidr: str | None = typer.Option(
        None, "--cidr", "-c", help="Target IPv4 CIDR (auto-detected if omitted)."
    ),
    db_path: Path | None = typer.Option(None, "--db", help="Path to SQLite database file."),
) -> None:
    """Run an active subnet scan and reconcile devices against SQLite inventory."""
    settings = _load_settings(db_path)
    summary = asyncio.run(_run_single_scan(settings, cidr))
    _render_scan_summary(summary)


@app.command()
def devices(
    unknown_only: bool = typer.Option(
        False, "--unknown-only", "-u", help="Show only untrusted/unknown devices."
    ),
    db_path: Path | None = typer.Option(None, "--db", help="Path to SQLite database file."),
) -> None:
    """List tracked LAN devices from the SQLite inventory."""
    settings = _load_settings(db_path)
    records, summary = asyncio.run(_fetch_devices(settings, unknown_only))
    console.print(
        f"[bold]Inventory:[/bold] {summary.total_devices} total | "
        f"[green]{summary.online_devices} online[/green] | "
        f"[cyan]{summary.trusted_devices} trusted[/cyan] | "
        f"[yellow]{summary.unknown_devices} unknown[/yellow] | "
        f"[red]{summary.unacknowledged_alerts} unacked alerts[/red]"
    )
    if records:
        title = "Unknown / Untrusted Devices" if unknown_only else "Tracked LAN Devices"
        console.print(_render_devices_table(records, title=title))
    else:
        console.print("[dim]No matching devices recorded yet. Run `lan-radar scan` first.[/dim]")


@app.command()
def trust(
    mac_or_id: str = typer.Argument(..., help="Device numeric ID or MAC address."),
    label: str | None = typer.Option(None, "--label", "-l", help="Optional friendly device label."),
    db_path: Path | None = typer.Option(None, "--db", help="Path to SQLite database file."),
) -> None:
    """Mark a device as trusted and optionally assign a custom label."""
    settings = _load_settings(db_path)
    updated = asyncio.run(_update_trust(settings, mac_or_id, trusted=True, label=label))
    if updated is None:
        console.print(f"[red]Device not found:[/red] {mac_or_id}")
        raise typer.Exit(code=1)
    label_note = f" ({updated.custom_label})" if updated.custom_label else ""
    console.print(
        f"[green]Trusted device #{updated.id}:[/green] {updated.mac_address} "
        f"at {updated.ip_address}{label_note}"
    )


@app.command()
def untrust(
    mac_or_id: str = typer.Argument(..., help="Device numeric ID or MAC address."),
    db_path: Path | None = typer.Option(None, "--db", help="Path to SQLite database file."),
) -> None:
    """Mark a previously trusted device as untrusted/unknown."""
    settings = _load_settings(db_path)
    updated = asyncio.run(_update_trust(settings, mac_or_id, trusted=False))
    if updated is None:
        console.print(f"[red]Device not found:[/red] {mac_or_id}")
        raise typer.Exit(code=1)
    console.print(
        f"[yellow]Untrusted device #{updated.id}:[/yellow] {updated.mac_address} "
        f"at {updated.ip_address}"
    )


@app.command()
def watch(
    interval: int = typer.Option(60, "--interval", "-i", min=5, help="Scan interval in seconds."),
    cidr: str | None = typer.Option(None, "--cidr", "-c", help="Target IPv4 CIDR."),
    db_path: Path | None = typer.Option(None, "--db", help="Path to SQLite database file."),
) -> None:
    """Continuously scan the LAN at a fixed interval and emit alerts."""
    settings = _load_settings(db_path)
    try:
        asyncio.run(_watch_loop(settings, cidr, interval))
    except KeyboardInterrupt:
        console.print("\n[dim]Watch loop stopped.[/dim]")


@app.command()
def serve(
    host: str | None = typer.Option(None, "--host", help="Bind address for web dashboard."),
    port: int | None = typer.Option(None, "--port", help="Port for web dashboard."),
) -> None:
    """Start the FastAPI dark-mode LAN Discovery Dashboard."""
    settings = _load_settings()
    bind_host = host or settings.web_host
    bind_port = port or settings.web_port
    console.print(
        f"[bold cyan]LAN Device Radar v{__version__}[/bold cyan] serving at "
        f"[link=http://{bind_host}:{bind_port}]http://{bind_host}:{bind_port}[/link]"
    )
    uvicorn.run("lan_radar.web:app", host=bind_host, port=bind_port, reload=False)
