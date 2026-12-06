"""Webhook alert dispatching for Discord and Telegram."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from lan_radar.db import AlertRecord

logger = logging.getLogger(__name__)


def format_discord_payload(alert: AlertRecord) -> dict[str, Any]:
    """Build a structured Discord webhook message payload for a device alert."""
    is_unknown = alert.alert_type == "unknown_device"
    title = "Unknown LAN Device Detected" if is_unknown else "Device IP Address Changed"
    color = 0xEF4444 if is_unknown else 0xF59E0B
    identity = alert.custom_label or alert.hostname or alert.mac_address or "Unknown"

    return {
        "content": f"**[LAN Radar]** {title}: `{identity}`",
        "embeds": [
            {
                "title": title,
                "description": alert.detail,
                "color": color,
                "fields": [
                    {"name": "IP Address", "value": alert.ip_address or "N/A", "inline": True},
                    {"name": "MAC Address", "value": alert.mac_address or "N/A", "inline": True},
                    {"name": "Vendor", "value": alert.vendor or "Unknown Vendor", "inline": True},
                ],
                "timestamp": alert.created_at,
            }
        ],
    }


def format_telegram_payload(alert: AlertRecord, chat_id: str) -> dict[str, Any]:
    """Build a Telegram Bot `sendMessage` payload for a device alert."""
    title = (
        "🚨 Unknown LAN Device Detected"
        if alert.alert_type == "unknown_device"
        else "⚠️ Device IP Changed"
    )
    text = (
        f"<b>{title}</b>\n"
        f"<b>IP:</b> <code>{alert.ip_address or 'N/A'}</code>\n"
        f"<b>MAC:</b> <code>{alert.mac_address or 'N/A'}</code>\n"
        f"<b>Vendor:</b> {alert.vendor or 'Unknown Vendor'}\n"
        f"<b>Detail:</b> {alert.detail}"
    )
    return {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }


class AlertDispatcher:
    """Dispatches device alert notifications to configured webhook providers."""

    def __init__(
        self,
        *,
        discord_webhook_url: str | None = None,
        telegram_bot_token: str | None = None,
        telegram_chat_id: str | None = None,
        client: httpx.AsyncClient | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.discord_webhook_url = discord_webhook_url
        self.telegram_bot_token = telegram_bot_token
        self.telegram_chat_id = telegram_chat_id
        self._external_client = client
        self._timeout = timeout

    @property
    def has_channels(self) -> bool:
        """Return True if at least one notification destination is configured."""
        return bool(self.discord_webhook_url or (self.telegram_bot_token and self.telegram_chat_id))

    async def send_alert(self, alert: AlertRecord) -> dict[str, bool]:
        """Deliver an alert to all configured channels, returning delivery status per channel."""
        results: dict[str, bool] = {}
        if not self.has_channels:
            return results

        if self._external_client is not None:
            return await self._deliver(self._external_client, alert)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            return await self._deliver(client, alert)

    async def _deliver(self, client: httpx.AsyncClient, alert: AlertRecord) -> dict[str, bool]:
        results: dict[str, bool] = {}

        if self.discord_webhook_url:
            try:
                resp = await client.post(
                    self.discord_webhook_url,
                    json=format_discord_payload(alert),
                )
                resp.raise_for_status()
                results["discord"] = True
            except httpx.HTTPError as exc:
                logger.warning("Discord webhook delivery failed: %s", exc)
                results["discord"] = False

        if self.telegram_bot_token and self.telegram_chat_id:
            url = f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage"
            try:
                resp = await client.post(
                    url,
                    json=format_telegram_payload(alert, self.telegram_chat_id),
                )
                resp.raise_for_status()
                results["telegram"] = True
            except httpx.HTTPError as exc:
                logger.warning("Telegram notification delivery failed: %s", exc)
                results["telegram"] = False

        return results
