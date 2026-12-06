"""FastAPI web API and dark-mode LAN Discovery Dashboard."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from lan_radar import __version__
from lan_radar.config import Settings
from lan_radar.db import Database
from lan_radar.services.monitor import MonitorService

MonitorFactory = Callable[[Database, Settings], MonitorService]


class ScanRequest(BaseModel):
    """Optional parameters for triggering an on-demand subnet scan."""

    cidr: str | None = Field(default=None, description="Target IPv4 CIDR to scan.")


class TrustRequest(BaseModel):
    """Payload for updating device trust status and optional friendly label."""

    trusted: bool = True
    custom_label: str | None = None


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>LAN Device Radar</title>
  <style>
    :root {
      --bg: #070d19;
      --surface: #0f172a;
      --surface-2: #162036;
      --border: #1e293b;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --cyan: #38bdf8;
      --emerald: #34d399;
      --amber: #fbbf24;
      --rose: #fb7185;
      --indigo: #818cf8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: radial-gradient(circle at top right, #0f1f3d 0%, var(--bg) 55%);
      color: var(--text);
      min-height: 100vh;
    }
    .container { max-width: 1320px; margin: 0 auto; padding: 24px 20px 48px; }
    header {
      display: flex; flex-wrap: wrap; gap: 16px;
      align-items: center; justify-content: space-between;
      margin-bottom: 24px; padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .radar-dot {
      width: 14px; height: 14px; border-radius: 9999px;
      background: var(--emerald);
      box-shadow: 0 0 0 6px rgba(52, 211, 153, 0.18);
    }
    h1 { margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; }
    .subtitle { color: var(--muted); font-size: 0.88rem; margin-top: 2px; }
    .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    input[type="text"] {
      background: var(--surface); border: 1px solid var(--border);
      color: var(--text); border-radius: 8px; padding: 9px 12px;
      font-size: 0.9rem; outline: none;
    }
    input[type="text"]:focus { border-color: var(--cyan); }
    button {
      border: 1px solid var(--border); background: var(--surface-2);
      color: var(--text); border-radius: 8px; padding: 9px 14px;
      font-size: 0.86rem; font-weight: 600; cursor: pointer;
      transition: all 0.15s ease;
    }
    button:hover { border-color: var(--cyan); color: #fff; }
    button.primary {
      background: linear-gradient(135deg, #0284c7, #2563eb);
      border-color: transparent; color: #fff;
    }
    button.primary:disabled { opacity: 0.6; cursor: wait; }
    .stats {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 14px; margin-bottom: 22px;
    }
    .stat-card {
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid var(--border);
      border-radius: 12px; padding: 16px 18px;
    }
    .stat-label {
      color: var(--muted); font-size: 0.78rem;
      text-transform: uppercase; letter-spacing: 0.06em;
    }
    .stat-value { font-size: 1.9rem; font-weight: 700; margin-top: 6px; }
    .c-cyan { color: var(--cyan); }
    .c-emerald { color: var(--emerald); }
    .c-amber { color: var(--amber); }
    .c-rose { color: var(--rose); }
    .grid {
      display: grid; grid-template-columns: minmax(0, 2fr) minmax(300px, 1fr);
      gap: 18px; align-items: start;
    }
    @media (max-width: 1024px) { .grid { grid-template-columns: 1fr; } }
    .panel {
      background: rgba(15, 23, 42, 0.92);
      border: 1px solid var(--border);
      border-radius: 14px; overflow: hidden;
    }
    .panel-header {
      display: flex; flex-wrap: wrap; gap: 10px;
      align-items: center; justify-content: space-between;
      padding: 14px 18px; border-bottom: 1px solid var(--border);
      background: rgba(22, 32, 54, 0.65);
    }
    .panel-title { font-weight: 600; font-size: 0.98rem; }
    .tabs { display: flex; gap: 6px; }
    .tab.active { background: #1d4ed8; border-color: #2563eb; color: #fff; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { padding: 11px 14px; text-align: left; border-bottom: 1px solid var(--border); }
    th {
      color: var(--muted); font-weight: 600; font-size: 0.76rem;
      text-transform: uppercase; letter-spacing: 0.05em;
    }
    tr:hover td { background: rgba(30, 41, 59, 0.35); }
    .badge {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 3px 9px; border-radius: 9999px; font-size: 0.75rem; font-weight: 600;
    }
    .badge-online { background: rgba(52, 211, 153, 0.14); color: var(--emerald); }
    .badge-offline { background: rgba(148, 163, 184, 0.14); color: var(--muted); }
    .badge-trusted { background: rgba(56, 189, 248, 0.14); color: var(--cyan); }
    .badge-unknown { background: rgba(251, 191, 36, 0.15); color: var(--amber); }
    .badge-vendor {
      background: rgba(129, 140, 248, 0.15); color: #c7d2fe;
      border: 1px solid rgba(129, 140, 248, 0.25);
    }
    .port-chip {
      display: inline-block; padding: 2px 6px; margin: 1px 3px 1px 0;
      border-radius: 6px; background: #1e293b; color: var(--cyan);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.74rem;
    }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; }
    .alerts-list {
      padding: 12px 14px; display: flex; flex-direction: column;
      gap: 10px; max-height: 620px; overflow-y: auto;
    }
    .alert-item {
      border: 1px solid var(--border); border-radius: 10px;
      padding: 12px; background: rgba(22, 32, 54, 0.55);
    }
    .alert-item.unacked { border-left: 3px solid var(--rose); }
    .alert-top {
      display: flex; justify-content: space-between;
      align-items: center; gap: 8px; margin-bottom: 6px;
    }
    .alert-type {
      font-size: 0.75rem; font-weight: 700;
      text-transform: uppercase; letter-spacing: 0.04em;
    }
    .type-unknown { color: var(--rose); }
    .type-ip { color: var(--amber); }
    .alert-detail { font-size: 0.84rem; color: var(--text); line-height: 1.4; }
    .alert-meta {
      margin-top: 8px; display: flex; justify-content: space-between;
      align-items: center; color: var(--muted); font-size: 0.75rem;
    }
    .empty { padding: 28px; text-align: center; color: var(--muted); font-size: 0.9rem; }
    .status-toast { font-size: 0.82rem; color: var(--emerald); }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <div class="radar-dot"></div>
        <div>
          <h1>LAN Device Radar</h1>
          <div class="subtitle">
            Real-time ARP &amp; TCP subnet inventory, OUI identification &amp; anomaly alerts
          </div>
        </div>
      </div>
      <div class="controls">
        <span id="scanStatus" class="status-toast"></span>
        <input
          id="cidrInput"
          type="text"
          placeholder="Auto-detect CIDR (e.g. 192.168.1.0/24)"
          size="28"
        />
        <button id="scanBtn" class="primary" onclick="triggerScan()">Scan Now</button>
      </div>
    </header>

    <section class="stats">
      <div class="stat-card">
        <div class="stat-label">Online Devices</div>
        <div id="statOnline" class="stat-value c-emerald">0</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Trusted Devices</div>
        <div id="statTrusted" class="stat-value c-cyan">0</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Unknown Devices</div>
        <div id="statUnknown" class="stat-value c-amber">0</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Active Alerts</div>
        <div id="statAlerts" class="stat-value c-rose">0</div>
      </div>
    </section>

    <main class="grid">
      <section class="panel">
        <div class="panel-header">
          <div class="panel-title">Network Inventory</div>
          <div class="tabs">
            <button id="tabAll" class="tab active" onclick="setFilter('all')">All</button>
            <button id="tabOnline" class="tab" onclick="setFilter('online')">Online</button>
            <button id="tabUnknown" class="tab" onclick="setFilter('unknown')">Unknown Only</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Status</th>
                <th>IP / Hostname</th>
                <th>MAC Address</th>
                <th>Vendor</th>
                <th>Open Ports</th>
                <th>Trust</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody id="devicesBody">
              <tr><td colspan="7" class="empty">Loading inventory...</td></tr>
            </tbody>
          </table>
        </div>
      </section>

      <aside class="panel">
        <div class="panel-header">
          <div class="panel-title">Alert Feed</div>
          <button onclick="refreshAll()">Refresh</button>
        </div>
        <div id="alertsList" class="alerts-list">
          <div class="empty">Loading alerts...</div>
        </div>
      </aside>
    </main>
  </div>

  <script>
    let currentFilter = 'all';

    function escapeHtml(value) {
      return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    function setFilter(filter) {
      currentFilter = filter;
      document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
      const map = { all: 'tabAll', online: 'tabOnline', unknown: 'tabUnknown' };
      document.getElementById(map[filter]).classList.add('active');
      loadDevices();
    }

    async function loadDevices() {
      const url = currentFilter === 'unknown' ? '/api/devices?unknown_only=true' : '/api/devices';
      const resp = await fetch(url);
      const data = await resp.json();
      const s = data.summary || {};
      document.getElementById('statOnline').textContent = s.online_devices ?? 0;
      document.getElementById('statTrusted').textContent = s.trusted_devices ?? 0;
      document.getElementById('statUnknown').textContent = s.unknown_devices ?? 0;
      document.getElementById('statAlerts').textContent = s.unacknowledged_alerts ?? 0;

      let devices = data.devices || [];
      if (currentFilter === 'online') {
        devices = devices.filter(d => d.last_status === 'online');
      }

      const tbody = document.getElementById('devicesBody');
      if (!devices.length) {
        tbody.innerHTML =
          '<tr><td colspan="7" class="empty">' +
          'No devices match this filter. Click "Scan Now" to discover devices.' +
          '</td></tr>';
        return;
      }

      tbody.innerHTML = devices.map(d => {
        const statusCls = d.last_status === 'online' ? 'badge-online' : 'badge-offline';
        const trustCls = d.is_trusted ? 'badge-trusted' : 'badge-unknown';
        const trustText = d.is_trusted ? 'Trusted' : 'Unknown';
        const identity = d.custom_label || d.hostname || '—';
        const ports = (d.open_ports || []).length
          ? d.open_ports.map(p => `<span class="port-chip">${p}</span>`).join('')
          : '<span style="color:var(--muted)">—</span>';
        const nextTrust = !d.is_trusted;
        const btnLabel = nextTrust ? 'Trust' : 'Untrust';
        return `
          <tr>
            <td><span class="badge ${statusCls}">${escapeHtml(d.last_status)}</span></td>
            <td>
              <div class="mono"><strong>${escapeHtml(d.ip_address)}</strong></div>
              <div style="color:var(--muted);font-size:0.78rem">${escapeHtml(identity)}</div>
            </td>
            <td class="mono">${escapeHtml(d.mac_address)}</td>
            <td><span class="badge badge-vendor">${escapeHtml(d.vendor)}</span></td>
            <td>${ports}</td>
            <td><span class="badge ${trustCls}">${trustText}</span></td>
            <td>
              <button onclick="toggleTrust(${d.id}, ${nextTrust})">${btnLabel}</button>
            </td>
          </tr>
        `;
      }).join('');
    }

    async function loadAlerts() {
      const resp = await fetch('/api/alerts?limit=50');
      const data = await resp.json();
      const alerts = data.alerts || [];
      const container = document.getElementById('alertsList');
      if (!alerts.length) {
        container.innerHTML = '<div class="empty">No security or IP change alerts recorded.</div>';
        return;
      }
      container.innerHTML = alerts.map(a => {
        const typeCls = a.alert_type === 'unknown_device' ? 'type-unknown' : 'type-ip';
        const label = a.alert_type === 'unknown_device' ? 'Unknown Device' : 'IP Changed';
        const ackBtn = a.acknowledged
          ? '<span style="color:var(--emerald)">Acknowledged</span>'
          : `<button onclick="ackAlert(${a.id})">Acknowledge</button>`;
        return `
          <div class="alert-item ${a.acknowledged ? '' : 'unacked'}">
            <div class="alert-top">
              <span class="alert-type ${typeCls}">${label}</span>
              <span class="mono" style="color:var(--muted);font-size:0.74rem">
                ${escapeHtml(a.mac_address || '')}
              </span>
            </div>
            <div class="alert-detail">${escapeHtml(a.detail)}</div>
            <div class="alert-meta">
              <span>${escapeHtml(a.created_at)}</span>
              ${ackBtn}
            </div>
          </div>
        `;
      }).join('');
    }

    async function triggerScan() {
      const btn = document.getElementById('scanBtn');
      const status = document.getElementById('scanStatus');
      const cidr = document.getElementById('cidrInput').value.trim();
      btn.disabled = true;
      btn.textContent = 'Scanning...';
      status.textContent = '';
      try {
        const resp = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(cidr ? { cidr } : {})
        });
        const data = await resp.json();
        if (!resp.ok) {
          status.textContent = data.detail || 'Scan failed';
        } else {
          status.textContent =
            `Scanned ${data.hosts_scanned} hosts · ${data.devices_online} online`;
        }
        await refreshAll();
      } finally {
        btn.disabled = false;
        btn.textContent = 'Scan Now';
      }
    }

    async function toggleTrust(deviceId, trusted) {
      let customLabel = null;
      if (trusted) {
        const entered = window.prompt(
          'Optional friendly label for this device (leave blank to skip):',
          ''
        );
        if (entered !== null && entered.trim() !== '') {
          customLabel = entered.trim();
        }
      }
      await fetch(`/api/devices/${deviceId}/trust`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ trusted, custom_label: customLabel })
      });
      await refreshAll();
    }

    async function ackAlert(alertId) {
      await fetch(`/api/alerts/${alertId}/ack`, { method: 'POST' });
      await refreshAll();
    }

    async function refreshAll() {
      await Promise.all([loadDevices(), loadAlerts()]);
    }

    refreshAll();
    setInterval(refreshAll, 15000);
  </script>
</body>
</html>
"""


def create_app(
    settings: Settings | None = None,
    *,
    monitor_factory: MonitorFactory | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved_settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        db = Database(resolved_settings.db_path)
        await db.initialize()
        monitor = (
            monitor_factory(db, resolved_settings)
            if monitor_factory is not None
            else MonitorService(db, resolved_settings)
        )
        application.state.settings = resolved_settings
        application.state.db = db
        application.state.monitor = monitor
        try:
            yield
        finally:
            await db.close()

    application = FastAPI(
        title="LAN Device Radar",
        version=__version__,
        description="Async LAN device discovery, OUI identification, and alert dashboard.",
        lifespan=lifespan,
    )

    def _get_db(request: Request) -> Database:
        return request.app.state.db  # type: ignore[no-any-return]

    def _get_monitor(request: Request) -> MonitorService:
        return request.app.state.monitor  # type: ignore[no-any-return]

    @application.get("/", response_class=HTMLResponse)
    async def dashboard() -> HTMLResponse:
        """Serve the dark-mode LAN Discovery Dashboard."""
        return HTMLResponse(content=DASHBOARD_HTML)

    @application.get("/health")
    async def health(request: Request) -> dict[str, Any]:
        """Return service and SQLite readiness status."""
        db = _get_db(request)
        return {
            "status": "ok",
            "db_ready": db.is_connected,
            "version": __version__,
        }

    @application.post("/api/scan")
    async def api_scan(
        request: Request,
        payload: ScanRequest | None = Body(default=None),
    ) -> dict[str, Any]:
        """Run a subnet scan and return the reconciled summary."""
        monitor = _get_monitor(request)
        cidr = payload.cidr if payload else None
        try:
            summary = await monitor.run_scan(cidr=cidr)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return summary.to_dict()

    @application.get("/api/devices")
    async def api_devices(
        request: Request,
        unknown_only: bool = Query(default=False),
    ) -> dict[str, Any]:
        """List discovered devices along with aggregate inventory counts."""
        db = _get_db(request)
        devices = await db.list_devices(unknown_only=unknown_only)
        summary = await db.get_summary()
        return {
            "summary": summary.to_dict(),
            "devices": [d.to_dict() for d in devices],
        }

    @application.post("/api/devices/{device_id}/trust")
    async def api_trust_device(
        request: Request,
        device_id: int,
        payload: TrustRequest | None = Body(default=None),
    ) -> dict[str, Any]:
        """Mark a device as trusted or untrusted, optionally setting a custom label."""
        db = _get_db(request)
        trusted = payload.trusted if payload else True
        custom_label = payload.custom_label if payload else None
        updated = await db.set_device_trust(device_id, trusted=trusted, custom_label=custom_label)
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Device {device_id} not found.")
        return updated.to_dict()

    @application.get("/api/alerts")
    async def api_alerts(
        request: Request,
        unacknowledged_only: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        """List device alerts ordered newest-first."""
        db = _get_db(request)
        alerts = await db.list_alerts(unacknowledged_only=unacknowledged_only, limit=limit)
        return {"alerts": [a.to_dict() for a in alerts]}

    @application.post("/api/alerts/{alert_id}/ack")
    async def api_ack_alert(request: Request, alert_id: int) -> dict[str, Any]:
        """Acknowledge an alert by ID."""
        db = _get_db(request)
        updated = await db.acknowledge_alert(alert_id)
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
        return updated.to_dict()

    return application


app = create_app()
