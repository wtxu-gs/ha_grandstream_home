"""Grandstream Home Webhook receivers."""

from datetime import UTC, datetime
import json
import logging
from typing import Any

from aiohttp import web
from grandstream_home_api import (
    BIZ_TYPE_DI_STATE,
    FIELD_BIZ_TYPE,
    FIELD_DI_INPUT_ID,
    FIELD_DI_MODE,
    as_int,
    parse_di_report,
    parse_notification,
    process_status,
)
from requests.exceptions import RequestException

from homeassistant.components import webhook
from homeassistant.core import HomeAssistant
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .const import DEVICE_TYPE_GDS, SIGNAL_NOTIFICATION
from .coordinator import GrandstreamCoordinator

_LOGGER = logging.getLogger(__name__)

__all__ = ["GsWebhookCommandReceiver", "GsWebhookStatusReceiver"]


async def _parse_request_data(request: web.Request) -> dict[str, Any]:
    """Parse request data from either JSON or form data."""
    try:
        if request.headers.get("Content-Type", "").startswith("application/json"):
            if not request.content_length:
                return {}
            json_data = await request.json()
            if isinstance(json_data, dict):
                return json_data
            _LOGGER.warning(
                "JSON data is not a dictionary, got type: %s", type(json_data)
            )
            return {}
        data = await request.post()
        return {k: str(v) for k, v in data.items()}
    except json.JSONDecodeError as e:
        _LOGGER.warning("JSON parsing error: %s", e)
        return {}
    except (ValueError, KeyError, RequestException) as e:
        _LOGGER.error("Error parsing request data: %s", e)
        return {}


async def _handle_status_data(
    coordinator: DataUpdateCoordinator, data: dict[str, Any]
) -> dict[str, Any]:
    """Handle a pushed status update."""
    try:
        device_type = data.get("type", DEVICE_TYPE_GDS.lower())
        _LOGGER.info("Received status update (device type: %s): %s", device_type, data)

        status = data.get("status") or data.get("state") or data.get("value")
        if not status:
            return {
                "success": False,
                "error": "No status data found in request",
                "code": 400,
            }

        formatted_status = {
            "type": device_type,
            "status": process_status(status),
            "data": data,  # Save complete data for subsequent processing
        }

        if hasattr(coordinator, "handle_push_data"):
            coordinator.handle_push_data(formatted_status)
        else:
            coordinator.async_set_updated_data(formatted_status)

        result_success = {
            "success": True,
            "message": "Status update successful",
            "code": 200,
            "data": formatted_status,
        }

    except (ValueError, KeyError, json.JSONDecodeError, RequestException) as e:
        _LOGGER.error("Status update error: %s", e)
        return {"success": False, "error": str(e), "code": 500}

    return result_success


def _cache_di_state(
    coordinator: GrandstreamCoordinator | None, event: dict[str, Any]
) -> None:
    """Cache a reported digital input state so binary sensors can reflect it."""
    if coordinator is None or str(event.get(FIELD_BIZ_TYPE)) != BIZ_TYPE_DI_STATE:
        return

    port = event.get(FIELD_DI_INPUT_ID)
    mode = as_int(event.get(FIELD_DI_MODE))
    if port is None or mode is None:
        _LOGGER.warning("Ignoring incomplete digital input event: %s", event)
        return

    parsed = parse_di_report(event)
    if parsed is None:
        _LOGGER.warning(
            "Ignoring digital input event without usable diEventState: %s", event
        )
        return

    trigger_mode, level = parsed
    changed_at = datetime.fromtimestamp(event["timestamp"] / 1000, tz=UTC)
    coordinator.update_di_state(port, mode, level, changed_at, trigger_mode)


async def _handle_command_data(
    hass: HomeAssistant,
    coordinator: GrandstreamCoordinator | None,
    data: dict[str, Any],
) -> dict[str, Any]:
    """Parse a notification and hand it to the entities of this config entry."""
    try:
        _LOGGER.info("Command received: %s", data)

        if not isinstance(data, dict):
            _LOGGER.error("Invalid data type received: %s (expected dict)", type(data))
            return {
                "success": False,
                "error": f"Invalid data type: expected dict, got {type(data).__name__}",
                "code": 400,
            }

        events = parse_notification(data)
        if not events:
            return {
                "success": False,
                "error": "Invalid event format: missing 'type' or 'eventDetails'",
                "code": 400,
            }

        signal = f"{SIGNAL_NOTIFICATION}_{coordinator.entry_id if coordinator else ''}"
        for kind, event in events:
            _cache_di_state(coordinator, event)
            async_dispatcher_send(hass, signal, kind, event)

        return {
            "success": True,
            "message": f"Processed {len(events)} event(s)",
            "code": 200,
            "data": {"processed": len(events)},
        }

    except (ValueError, KeyError, json.JSONDecodeError, RequestException) as e:
        _LOGGER.error("Command error: %s", e)
        return {"success": False, "error": str(e), "code": 500}


class GsWebhookStatusReceiver:
    """Handle Webhook status updates."""

    def __init__(
        self, hass: HomeAssistant, coordinator: DataUpdateCoordinator, webhook_id: str
    ) -> None:
        """Initialize the webhook status receiver."""
        self.hass = hass
        self.coordinator = coordinator
        self.webhook_id = webhook_id

    async def async_setup(self) -> None:
        """Set up Webhook."""
        try:
            webhook.async_register(
                self.hass,
                "grandstream_home",
                "Grandstream Status",
                self.webhook_id,
                self.handle_webhook,
                local_only=True,  # Restrict to local access only
            )
            _LOGGER.info("Registered status Webhook: %s", self.webhook_id)
        except ValueError as e:
            if "Handler is already defined" in str(e):
                _LOGGER.debug(
                    "Status webhook %s already registered, skipping", self.webhook_id
                )
            else:
                raise

    async def handle_webhook(
        self, _hass: HomeAssistant, _webhook_id: str, request: web.Request
    ) -> web.Response:
        """Handle a status Webhook request."""
        try:
            data = await _parse_request_data(request) or dict(request.query)

            if not data:
                return web.json_response(
                    {
                        "success": False,
                        "error": "No data provided in request",
                        "code": 400,
                    },
                    status=400,
                )

            result = await _handle_status_data(self.coordinator, data)
            return web.json_response(result, status=result["code"])

        except (ValueError, KeyError, json.JSONDecodeError, RequestException) as e:
            _LOGGER.error("Webhook status update error: %s", e)
            return web.json_response(
                {"success": False, "error": str(e), "code": 500}, status=500
            )


class GsWebhookCommandReceiver:
    """Handle Webhook event notifications."""

    def __init__(
        self,
        hass: HomeAssistant,
        coordinator: GrandstreamCoordinator | None,
        webhook_id: str,
    ) -> None:
        """Initialize the webhook command receiver."""
        self.hass = hass
        self.coordinator = coordinator
        self.webhook_id = webhook_id

    async def async_setup(self) -> None:
        """Set up Webhook."""
        try:
            webhook.async_register(
                self.hass,
                "grandstream_home",
                "Grandstream Command",
                self.webhook_id,
                self.handle_webhook,
                local_only=True,  # Restrict to local access only
            )
            _LOGGER.info("Registered command Webhook: %s", self.webhook_id)
        except ValueError as e:
            if "Handler is already defined" in str(e):
                _LOGGER.debug(
                    "Command webhook %s already registered, skipping", self.webhook_id
                )
            else:
                raise

    async def handle_webhook(
        self, _hass: HomeAssistant, _webhook_id: str, request: web.Request
    ) -> web.Response:
        """Handle an event Webhook request."""
        try:
            data = await _parse_request_data(request) or dict(request.query)

            if not data:
                return web.json_response(
                    {
                        "success": False,
                        "error": "No data provided in request body or query parameters",
                        "code": 400,
                    },
                    status=400,
                )

            result = await _handle_command_data(self.hass, self.coordinator, data)
            return web.json_response(result, status=result["code"])

        except (ValueError, KeyError, json.JSONDecodeError, RequestException) as e:
            _LOGGER.error("Webhook command error: %s", e)
            return web.json_response(
                {"success": False, "error": str(e), "code": 500}, status=500
            )
