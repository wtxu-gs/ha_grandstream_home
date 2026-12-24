"""Data update coordinator for Grandstream devices."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import logging
from typing import Any

from grandstream_home_api import (
    DI_TRIGGER_MODE_NORMALLY_OPEN,
    fetch_sip_accounts,
    process_push_data,
    process_status,
    resolve_device_features,
)

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .const import (
    CONF_DEVICE_MODEL,
    CONF_PRODUCT_MODEL,
    COORDINATOR_ERROR_THRESHOLD,
    COORDINATOR_UPDATE_INTERVAL,
    DEVICE_TYPE_GNS_NAS,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class GrandstreamDIState:
    """Last reported state of a digital input port."""

    mode: int
    level: int
    changed_at: datetime
    # Wiring the port was reported with, kept for diagnostics; level is already
    # the logical one, inverted for normally closed ports
    trigger_mode: int = DI_TRIGGER_MODE_NORMALLY_OPEN


class GrandstreamCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Class to manage fetching data from Grandstream device."""

    last_update_method: str | None = None

    def __init__(
        self,
        hass: HomeAssistant,
        device_type: str,
        entry: ConfigEntry,
    ) -> None:
        """Initialize the coordinator.

        Args:
            hass: Home Assistant instance
            device_type: Type of the device
            entry: Configuration entry

        """
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=DOMAIN,
            update_interval=timedelta(seconds=COORDINATOR_UPDATE_INTERVAL),
        )
        self.device_type = device_type
        self.entry_id = entry.entry_id
        self._error_count = 0
        self._max_errors = COORDINATOR_ERROR_THRESHOLD
        # Some door stations have no SIP accounts at all, polling them is wasted
        features = resolve_device_features(
            entry.data.get(CONF_DEVICE_MODEL, device_type),
            entry.data.get(CONF_PRODUCT_MODEL),
        )
        self.supports_sip = bool(features.get("has_sip_call", True))
        # Digital input states only arrive through biz events, so they are kept
        # outside of data, which polling replaces on every update
        self.di_states: dict[str, GrandstreamDIState] = {}

    def update_di_state(
        self,
        port: int | str,
        mode: int,
        level: int,
        changed_at: datetime,
        trigger_mode: int = DI_TRIGGER_MODE_NORMALLY_OPEN,
    ) -> None:
        """Record a digital input state reported by a biz event and notify entities."""
        self.di_states[str(port)] = GrandstreamDIState(
            mode=mode,
            level=level,
            changed_at=changed_at,
            trigger_mode=trigger_mode,
        )
        self.async_update_listeners()

    def _get_api(self):
        """Get API instance from runtime_data or hass.data.

        Returns:
            API instance or None

        """
        # Try to get API from runtime_data first
        config_entry = None
        for entry in self.hass.config_entries.async_entries(DOMAIN):
            if entry.entry_id == self.entry_id:
                config_entry = entry
                break

        api = None
        if (
            config_entry
            and hasattr(config_entry, "runtime_data")
            and config_entry.runtime_data
        ):
            api = config_entry.runtime_data.get("api")

        # Fallback to hass.data if runtime_data not available
        if not api:
            api = self.hass.data[DOMAIN][self.entry_id].get("api")

        return api

    def _handle_error(self, error_type: str) -> dict[str, Any]:
        """Handle error and return appropriate status.

        Args:
            error_type: Type of status key ("phone_status" or "device_status")

        Returns:
            Status dictionary

        """
        self._error_count += 1
        if self._error_count >= self._max_errors:
            return {error_type: "unavailable"}
        return {error_type: "unknown"}

    async def _fetch_gns_metrics(self, api) -> dict[str, Any]:
        """Fetch GNS NAS metrics.

        Args:
            api: API instance

        Returns:
            Device metrics data

        """
        result = await self.hass.async_add_executor_job(api.get_system_metrics)
        if not isinstance(result, dict):
            _LOGGER.error("API call failed (GNS metrics): %s", result)
            return self._handle_error("device_status")

        self._error_count = 0
        self.last_update_method = "poll"
        result.setdefault("device_status", "online")

        # Update device firmware version if available
        device = self.hass.data[DOMAIN][self.entry_id].get("device")
        if device and result.get("product_version"):
            device.set_firmware_version(result["product_version"])

        return result

    async def _fetch_sip_accounts(self, api) -> list[dict[str, Any]]:
        """Fetch SIP account status.

        Args:
            api: API instance

        Returns:
            List of SIP account data

        """
        if not self.supports_sip:
            return []
        return await self.hass.async_add_executor_job(fetch_sip_accounts, api)

    async def _async_update_data(self) -> dict[str, Any]:
        """Fetch data from API endpoint (polling).

        Returns:
            dict: Updated device data

        """
        try:
            # Get API instance
            api = self._get_api()
            if not api:
                _LOGGER.error("API not available")
                return self._handle_error("phone_status")

            # Check if HA control is disabled on device side
            if hasattr(api, "is_ha_control_disabled") and api.is_ha_control_disabled:
                _LOGGER.warning("HA control is disabled on device")
                return self._handle_error("phone_status")

            # GNS NAS metrics branch
            if self.device_type == DEVICE_TYPE_GNS_NAS and hasattr(
                api, "get_system_metrics"
            ):
                return await self._fetch_gns_metrics(api)

            # Default phone status branch
            result = await self.hass.async_add_executor_job(api.get_phone_status)
            if not isinstance(result, dict) or result.get("response") != "success":
                error_msg = (
                    result.get("body") if isinstance(result, dict) else str(result)
                )
                _LOGGER.error("API call failed: %s", error_msg)
                return self._handle_error("phone_status")

            self._error_count = 0
            status = result.get("body", "unknown")
            processed_status = process_status(status) + " "
            _LOGGER.info("Device status updated: %s", processed_status)
            self.last_update_method = "poll"

            # Get SIP account status
            sip_accounts = await self._fetch_sip_accounts(api)

            # Update device firmware version if available
            device = self.hass.data[DOMAIN][self.entry_id].get("device")
            if device and api.version:
                device.set_firmware_version(api.version)

        except (RuntimeError, ValueError, OSError, KeyError) as e:
            _LOGGER.error("Error getting device status: %s", e)
            error_result = self._handle_error("phone_status")
            error_result["sip_accounts"] = []
            return error_result
        return {"phone_status": processed_status, "sip_accounts": sip_accounts}

    async def async_handle_push_data(self, data: dict[str, Any]) -> None:
        """Handle pushed data.

        Args:
            data: Pushed data from device

        """
        try:
            _LOGGER.debug("Received push data: %s", data)
            data = process_push_data(data)
            self.last_update_method = "push"
            self.async_set_updated_data(data)
        except Exception as e:
            _LOGGER.error("Error processing push data: %s", e)
            raise

    def handle_push_data(self, data: dict[str, Any]) -> None:
        """Handle push data synchronously.

        Args:
            data: Pushed data from device

        """
        try:
            _LOGGER.debug("Processing sync push data: %s", data)
            data = process_push_data(data)
            self.last_update_method = "push"
            self.async_set_updated_data(data)
        except Exception as e:
            _LOGGER.error("Error processing sync push data: %s", e)
            raise
