"""Config flow for iAlarm-MK Integration 2 integration."""

from __future__ import annotations

import datetime
import logging
from typing import Any

import probatio
import voluptuous as vol
from homeassistant import data_entry_flow
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import (
    CONF_HOST,
    CONF_PASSWORD,
    CONF_PORT,
    CONF_SCAN_INTERVAL,
    CONF_USERNAME,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.data_entry_flow import section
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import selector
from homeassistant.util import dt as dt_util

from . import IAlarmMkHub
from . import libpyialarmmk as ipyialarmmk
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

CONF_PUSH_PORT = "push_port"
CONF_IDENTITY_ID = "identity_id"
CONF_PEM = "pem"
CONF_LANG_CODE = "lang_code"

DEFAULT_VALUES: dict[str, Any] = {
    CONF_HOST: ipyialarmmk.iAlarmMkInterface.IALARMMK_P2P_DEFAULT_HOST,
    CONF_PORT: ipyialarmmk.iAlarmMkInterface.IALARMMK_P2P_DEFAULT_PORT,
    CONF_PUSH_PORT: ipyialarmmk.iAlarmMkInterface.IALARMMK_P2P_DEFAULT_PUSH_PORT,
    CONF_USERNAME: "email@example.com|THOxxxxxxxxx",
    CONF_PASSWORD: "",
    CONF_SCAN_INTERVAL: 60,
    CONF_IDENTITY_ID: "",
    CONF_PEM: 142,
    CONF_LANG_CODE: 2057,
}


def _build_user_schema(defaults: dict[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required(CONF_HOST, default=defaults[CONF_HOST]): str,
            vol.Required(CONF_PORT, default=defaults[CONF_PORT]): int,
            vol.Optional(CONF_PUSH_PORT, default=defaults[CONF_PUSH_PORT]): int,
            vol.Required(CONF_USERNAME, default=defaults[CONF_USERNAME]): str,
            vol.Required(CONF_PASSWORD, default=defaults[CONF_PASSWORD]): str,
            vol.Required(CONF_SCAN_INTERVAL, default=defaults[CONF_SCAN_INTERVAL]): int,
            vol.Optional(CONF_IDENTITY_ID, default=defaults[CONF_IDENTITY_ID]): str,
            vol.Optional(CONF_PEM, default=defaults[CONF_PEM]): int,
            vol.Optional(CONF_LANG_CODE, default=defaults[CONF_LANG_CODE]): int,
        }
    )


def _build_reconfigure_schema(defaults: dict[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required(CONF_HOST, default=defaults[CONF_HOST]): str,
            vol.Required(CONF_PORT, default=defaults[CONF_PORT]): int,
            vol.Optional(CONF_PUSH_PORT, default=defaults[CONF_PUSH_PORT]): int,
            vol.Required(CONF_USERNAME, default=defaults[CONF_USERNAME]): str,
            vol.Required(CONF_PASSWORD, default=defaults[CONF_PASSWORD]): str,
            vol.Required(CONF_SCAN_INTERVAL, default=defaults[CONF_SCAN_INTERVAL]): int,
            vol.Optional(CONF_IDENTITY_ID, default=defaults[CONF_IDENTITY_ID]): str,
            vol.Optional(CONF_PEM, default=defaults[CONF_PEM]): int,
            vol.Optional(CONF_LANG_CODE, default=defaults[CONF_LANG_CODE]): int,
        }
    )


async def validate_input(hass: HomeAssistant, data: dict[str, Any]) -> dict[str, Any]:
    """Validate the user input allows us to connect."""
    try:
        hub = IAlarmMkHub(
            hass,
            data[CONF_HOST],
            data[CONF_PORT],
            data[CONF_USERNAME],
            data[CONF_PASSWORD],
            data[CONF_SCAN_INTERVAL],
            push_port=data.get(CONF_PUSH_PORT),
            identity_id=data.get(CONF_IDENTITY_ID, ""),
            pem=data.get(CONF_PEM, 142),
            lang_code=data.get(CONF_LANG_CODE, 2057),
        )
    except TypeError:
        # Fallback if IAlarmMkHub.__init__ does not yet accept optional kwargs.
        hub = IAlarmMkHub(
            hass,
            data[CONF_HOST],
            data[CONF_PORT],
            data[CONF_USERNAME],
            data[CONF_PASSWORD],
            data[CONF_SCAN_INTERVAL],
        )

    if not await hub.validate():
        raise CannotConnect

    return {"title": data[CONF_USERNAME]}


class MyConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for iAlarm-MK Integration 2."""

    VERSION = 2

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}
        defaults = dict(DEFAULT_VALUES)

        if user_input is not None:
            defaults.update(user_input)
            try:
                info = await validate_input(self.hass, user_input)

                await self.async_set_unique_id(info["title"])
                self._abort_if_unique_id_configured()
            except data_entry_flow.AbortFlow:
                return self.async_abort(reason="already_configured")
            except CannotConnect:
                errors["base"] = "cannot_connect"
            except InvalidAuth:
                errors["base"] = "invalid_auth"
            except Exception:
                _LOGGER.exception("Unexpected exception")
                errors["base"] = "unknown"
            else:
                return self.async_create_entry(title=info["title"], data=user_input)

        return self.async_show_form(
            step_id="user",
            data_schema=_build_user_schema(defaults),
            errors=errors,
        )

    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None):
        """Handle the reconfigure step."""
        errors: dict[str, str] = {}
        defaults = dict(DEFAULT_VALUES)

        existing_entry = self.context.get("entry")
        if not existing_entry:
            entries = self.hass.config_entries.async_entries(DOMAIN)
            existing_entry = entries[0] if entries else None

        if existing_entry:
            defaults.update(existing_entry.data)

        if user_input is not None:
            full_data = dict(defaults)
            full_data.update(user_input)
            try:
                await validate_input(self.hass, full_data)
            except CannotConnect:
                errors["base"] = "cannot_connect"
            except InvalidAuth:
                errors["base"] = "invalid_auth"
            except Exception:
                _LOGGER.exception("Unexpected exception")
                errors["base"] = "unknown"
            else:
                if existing_entry:
                    self.hass.config_entries.async_update_entry(
                        existing_entry,
                        title=full_data[CONF_USERNAME],
                        data=full_data,
                    )
                return self.async_abort(reason="reconfigured")

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=_build_reconfigure_schema(defaults),
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: ConfigEntry,
    ) -> MyOptionsFlowHandler:
        """Create the options flow."""
        return MyOptionsFlowHandler()


class MyOptionsFlowHandler(OptionsFlow):
    """Options Flow per configurare dettagli per i sensori."""

    async def async_step_init(self, user_input=None):
        """Gestisce il form delle opzioni."""
        _LOGGER.debug("Options flow invoked with user_input=%r", user_input)

        coordinator = self.hass.data[DOMAIN][self.config_entry.entry_id]
        sensors = coordinator.data.sensors_data
        errors: dict[str, str] = {}

        if user_input is not None:
            _LOGGER.debug("Starting validation loop")
            clean_data = {}

            for sensor in sensors:
                section_key = f"{sensor.zone_name} (zone {sensor.index + 1})"
                label = "battery_replacement_date"
                clear_key = "disable_battery_estimate"
                key = f"last_battery_change_{sensor.unique_id}"

                zone_input = user_input.get(section_key, {})
                clear_selected = zone_input.get(clear_key, False)

                _LOGGER.debug(
                    "Checking sensor %s (%s), checkbox=%r",
                    sensor.unique_id,
                    sensor.zone_name,
                    clear_selected,
                )

                if clear_selected:
                    clean_data[key] = ""
                    continue

                raw_value = zone_input.get(label)

                if not raw_value:
                    clean_data[key] = ""
                    continue

                try:
                    parsed_date = datetime.date.fromisoformat(str(raw_value))

                    if parsed_date > dt_util.now().date():
                        errors[label] = "future_date"
                    else:
                        clean_data[key] = parsed_date.isoformat()

                except (ValueError, TypeError):
                    errors[label] = "data_invalid"

            if not errors:
                _LOGGER.debug(
                    "Saving battery replacement dates: %s",
                    clean_data,
                )
                return self.async_create_entry(title="", data=clean_data)

        schema_dict = {}

        for sensor in sensors:
            section_key = f"{sensor.zone_name} (zone {sensor.index + 1})"
            label = "battery_replacement_date"
            clear_key = "disable_battery_estimate"
            key = f"last_battery_change_{sensor.unique_id}"

            saved_date = self.config_entry.options.get(key, "")

            zone_input = (
                user_input.get(section_key, {}) if user_input is not None else {}
            )

            if label in zone_input:
                current_date = zone_input[label]
            else:
                current_date = saved_date

            if clear_key in zone_input:
                default_clear = zone_input[clear_key]
            else:
                default_clear = not bool(saved_date)

            date_marker = probatio.Optional(label)

            if current_date:
                date_marker = probatio.Optional(
                    label,
                    description={
                        "suggested_value": str(current_date),
                    },
                )

            section_schema = {
                date_marker: selector.DateSelector(selector.DateSelectorConfig()),
                probatio.Optional(
                    clear_key,
                    default=default_clear,
                ): selector.BooleanSelector(selector.BooleanSelectorConfig()),
            }

            schema_dict[probatio.Required(section_key)] = section(
                probatio.Schema(section_schema),
                {"collapsed": True},
            )

        _LOGGER.debug(
            "Options form schema keys: %s",
            list(schema_dict.keys()),
        )

        return self.async_show_form(
            step_id="init",
            data_schema=probatio.Schema(schema_dict),
            errors=errors,
        )


class CannotConnect(HomeAssistantError):
    """Error to indicate we cannot connect."""


class InvalidAuth(HomeAssistantError):
    """Error to indicate there is invalid auth."""
