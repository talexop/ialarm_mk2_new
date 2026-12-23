"""Coordinator."""

import asyncio
import copy
import logging
import random
import time
from asyncio.timeouts import timeout
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.core import callback as ha_callback
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import DOMAIN, IALARMMK_P2P_PREFIX_TASK_NAME
from .hub import IAlarmMkHub
from .util import get_active_tasks

_LOGGER = logging.getLogger(__name__)


@dataclass
class SensorData:
    """Struttura dati dei sensori."""

    index: int
    unique_id: str
    zone_name: str
    zone_type: int
    state: int
    last_fetch_time: datetime | None
    last_battery_change_date: date | None


@dataclass
class AlarmData:
    """Struttura dati dell'allarme."""

    state: int | None = None
    temporary_state: str | None = None
    last_keeplive_ts: float = 0.0


@dataclass
class CoordinatorData:
    """Struttura dati compessiva per gesione del coordinator.data ."""

    alarm_data: AlarmData
    sensors_data: list[SensorData]
    diagnostics: dict = field(default_factory=dict)


class iAlarmMk2Coordinator(DataUpdateCoordinator):
    """Class to manage fetching iAlarm-MK data."""

    def __init__(
        self,
        hass: HomeAssistant,
        hub: IAlarmMkHub,
        entry: ConfigEntry,
    ) -> None:
        """Initialize global a data updater."""
        _LOGGER.info("Initialize global a data updater...")
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            config_entry=entry,
            update_interval=timedelta(seconds=hub.scan_interval),
        )
        self.hub: IAlarmMkHub = hub
        self.hub.ialarmmk.set_callback(self.callback, self.callback_only_status)
        self._subscription_task = None
        self._shutdown_done = False
        self._last_keepalive_ts = 0.0
        self._keepalive_timer = None

        self.hub.ialarmmk.set_keepalive_callback(self._handle_keepalive)

        alarm_data = AlarmData()
        sensors_data: list[SensorData] = []
        self.data = CoordinatorData(alarm_data=alarm_data, sensors_data=sensors_data)

        self._transition_timeout = 15
        self._transition_started = None
        self._transition_expired = False

        self.num_read_ok: int = 0
        self.num_read_ko: int = 0

    def _setup_fetch_sensors_and_zones(self) -> tuple[list, list]:
        """Run blocking setup socket calls inside the executor thread."""
        client = self.hub.ialarmmk.ialarmmkClient
        client.login()
        _LOGGER.debug("Login OK.")
        ids_sensors = client.GetSensor()
        _LOGGER.debug("Retrieve sensors list OK. Sensors: %s", ids_sensors)
        zones = client.GetZone()
        _LOGGER.debug("Retrieve zones list OK. Zones: %s", zones)
        client.logout()
        _LOGGER.debug("Logout OK.")
        return ids_sensors, zones

    async def _async_setup(self):
        _LOGGER.info("Setup data updater...")

        try:
            task_prefix = f"{IALARMMK_P2P_PREFIX_TASK_NAME}SUBS_{self.config_entry.entry_id[:8]}"
            tasks = get_active_tasks(task_prefix)
            _LOGGER.debug(
                "Check if exist threads for '%s': %s",
                task_prefix,
                len(tasks),
            )
            if len(tasks) < 1:
                task_name = f"{task_prefix}_{random.randint(100, 999)}"
                self._subscription_task = asyncio.create_task(
                    self.hub.ialarmmk.subscribe(task_name), name=task_name
                )
                _LOGGER.debug("New Subscription Task: %s", self._subscription_task)
            else:
                _LOGGER.warning(
                    "Existing Subscription Task: %s", self._subscription_task
                )

            idsSensors = None
            zones = None
            for attempt in range(3):
                try:
                    idsSensors, zones = await self.hass.async_add_executor_job(
                        self._setup_fetch_sensors_and_zones
                    )
                    break
                except Exception as err:
                    _LOGGER.warning(
                        "Setup attempt %d/3 failed (%s). Retrying...",
                        attempt + 1,
                        err,
                    )
                    await self.hass.async_add_executor_job(
                        self.hub.ialarmmk.ialarmmkClient.logout
                    )
                    if attempt == 2:
                        raise
                    await asyncio.sleep(1)

            alarm_data = AlarmData(
                state=0,
                last_keeplive_ts=self._last_keepalive_ts,
            )
            sensors_data: list[SensorData] = []

            added_indices = set()
            for index, id_sensor in enumerate(idsSensors):
                if id_sensor:
                    zone = zones[index] if index < len(zones) else {}
                    zone_name = zone.get("Name") or f"Sensor {index}"
                    zone_type = int(zone.get("Type", 0))
                    sensor = SensorData(
                        index,
                        id_sensor,
                        zone_name,
                        zone_type,
                        0,
                        None,
                        self.config_entry.options.get(
                            f"last_battery_change_{id_sensor}", None
                        ),
                    )
                    sensors_data.append(sensor)
                    added_indices.add(index)

            for index, zone in enumerate(zones):
                if index in added_indices:
                    continue
                zone_name = (zone.get("Name") or "").strip()
                zone_type = int(zone.get("Type", 0))
                if zone_name or zone_type in (1, 2):
                    unique_id = f"{self.config_entry.entry_id}_zone_{index}"
                    sensor = SensorData(
                        index,
                        unique_id,
                        zone_name or f"Zone {index}",
                        zone_type,
                        0,
                        None,
                        self.config_entry.options.get(
                            f"last_battery_change_{unique_id}", None
                        ),
                    )
                    sensors_data.append(sensor)
            _LOGGER.debug("Sensors sensors_data: %s", sensors_data)
            self.data = CoordinatorData(alarm_data, sensors_data)

            try:
                diagnostics = await self.hass.async_add_executor_job(
                    self.hub.ialarmmk.get_diagnostics
                )

                if isinstance(diagnostics, dict):
                    self.data.diagnostics = diagnostics
                    _LOGGER.info("Panel diagnostics successfully loaded.")
                else:
                    _LOGGER.warning("Panel diagnostics returned an invalid response.")

            except Exception:
                _LOGGER.exception("Unable to load panel diagnostics.")

        except Exception:
            _LOGGER.exception("Error in setup entities.")
            await self.hass.async_add_executor_job(
                self.hub.ialarmmk.ialarmmkClient.logout
            )
            _LOGGER.error("Logout OK.")
            raise

    def callback(self, event_data: dict) -> None:
        """Handle status updates from iAlarm-MK."""
        _LOGGER.debug("Manage event from server, data: %s", event_data)

        _LOGGER.debug(
            "Old state: %s(%s)",
            self.hub.ialarmmk.status_dict.get(self.data.alarm_data.state),
            self.data.alarm_data.state,
        )
        status = event_data.get("Status")
        if status is not None:
            self.data.alarm_data.state = status
        _LOGGER.debug(
            "New state: %s(%s)",
            self.hub.ialarmmk.status_dict.get(self.data.alarm_data.state),
            self.data.alarm_data.state,
        )

        lastRealUpdateStatus = event_data.get("LastRealUpdateStatus")
        if lastRealUpdateStatus is not None:
            self.hub.lastRealUpdateStatus = lastRealUpdateStatus

        self.hass.bus.async_fire("ialarm_mk2_new_event", event_data)
        self.hass.async_create_task(self.async_update_data())

    def callback_only_status(self, data_in: dict) -> None:
        """Handle status updates from alarm panel."""
        _LOGGER.debug("Manage manual update (only status), data: %s", data_in)

        _LOGGER.debug(
            "Old state: %s(%s)",
            self.hub.ialarmmk.status_dict.get(self.data.alarm_data.state),
            self.data.alarm_data.state,
        )
        status = data_in.get("Status")
        if status is not None:
            self.data.alarm_data.state = status
        _LOGGER.debug(
            "New state: %s(%s)", self.hub.ialarmmk.status_dict.get(status), status
        )

        lastRealUpdateStatus = data_in.get("LastRealUpdateStatus")
        if lastRealUpdateStatus is not None:
            self.hub.lastRealUpdateStatus = lastRealUpdateStatus

        user_id = data_in.get("user_id")
        self.hub.changed_by = user_id
        _LOGGER.debug("user_id: %s", user_id)

        self.hass.async_create_task(self.async_update_data())

    async def get_user_name(self, user_id):
        """get_user_name."""
        user = await self.hass.auth.async_get_user(user_id)
        if user:
            return user.name
        return None

    async def async_update_data(self) -> None:
        """Update the data and notify about the new state."""
        _LOGGER.debug(
            "Update the data status: %s(%s)",
            self.hub.ialarmmk.status_dict.get(self.data.alarm_data.state),
            self.data.alarm_data.state,
        )
        return_data: CoordinatorData = self.data
        return_data.alarm_data.state = self.data.alarm_data.state
        _LOGGER.debug("return_data: %s", return_data)
        self.async_set_updated_data(return_data)

    async def _async_update_data(self) -> CoordinatorData:
        """Fetch data from iAlarm-MK 2."""
        _LOGGER.info("Fetching data...")

        if not self.last_update_success:
            _LOGGER.warning("Last update was not successful, waiting 10 seconds.")
            await asyncio.sleep(10)

        try:
            async with timeout(30):
                result = await self.hass.async_add_executor_job(self._fetch_device_data)
                result.alarm_data.last_keeplive_ts = self._last_keepalive_ts
                return result
        except Exception as error:
            _LOGGER.exception("Error during fetch data.")
            raise UpdateFailed(error) from error

    def _fetch_device_data(self) -> CoordinatorData:
        """Fetch data from iAlarm-MK via synchronous functions."""

        _LOGGER.debug("Coordinator data: %s", self.data)

        return_data = copy.deepcopy(self.data)
        log = ""

        try:
            status: int = self.hub.ialarmmk.get_status()
            current_state = self.data.alarm_data.state
            now = time.monotonic()

            transition_states = (
                self.hub.ialarmmk.ALARM_ARMING,
                self.hub.ialarmmk.ALARM_DISARMING,
            )

            if current_state not in transition_states:
                self._transition_started = None
                self._transition_expired = False

            elif not self._transition_expired:
                if self._transition_started is None:
                    self._transition_started = now

                if now - self._transition_started < self._transition_timeout:
                    status = current_state
                else:
                    _LOGGER.warning(
                        "Transition timeout expired after %s seconds. "
                        "Releasing temporary state %s; accepting library state %s(%s).",
                        self._transition_timeout,
                        self.hub.ialarmmk.status_dict.get(current_state),
                        self.hub.ialarmmk.status_dict.get(status),
                        status,
                    )
                    self._transition_expired = True
                    self._transition_started = None

            return_data.alarm_data.state = status
            _LOGGER.debug(
                "Updating internal state: %s(%s)",
                self.hub.ialarmmk.status_dict.get(status),
                status,
            )

            tz = ZoneInfo(self.hass.config.time_zone)
            attempts = 0
            max_attempts = 3

            while attempts < max_attempts:
                dev_status_ok = False
                try:
                    with self.hub.ialarmmk.ialarmmkClient._lock:
                        if self.num_read_ok >= 1000:
                            _LOGGER.debug("Reset connection token.")
                            self.hub.ialarmmk.ialarmmkClient.logout()
                            self.num_read_ok = 0
                            self.num_read_ko = 0
                        self.hub.ialarmmk.ialarmmkClient.login()
                        _LOGGER.debug("Login ok.")

                        try:
                            alarm_resp = self.hub.ialarmmk.ialarmmkClient.GetAlarmStatus()
                            if (
                                isinstance(alarm_resp, dict)
                                and alarm_resp.get("DevStatus") is not None
                            ):
                                dev_status_ok = True
                                polled_status = alarm_resp.get("DevStatus")
                                self.hub.ialarmmk.status = polled_status
                                if (
                                    current_state not in transition_states
                                    or self._transition_expired
                                ):
                                    return_data.alarm_data.state = polled_status
                                    self.data.alarm_data.state = polled_status
                                    if polled_status != current_state:
                                        self.hass.loop.call_soon_threadsafe(
                                            self.async_set_updated_data,
                                            copy.deepcopy(return_data),
                                        )
                                _LOGGER.debug(
                                    "Polled DevStatus: %s(%s)",
                                    self.hub.ialarmmk.status_dict.get(polled_status),
                                    polled_status,
                                )
                        except Exception as err:
                            _LOGGER.warning("Failed to poll DevStatus: %s", err)

                        if self.hub.ialarmmk.ialarmmkClient.sock is None:
                            _LOGGER.debug(
                                "Socket is closed after GetAlarmStatus, re-logging in."
                            )
                            self.hub.ialarmmk.ialarmmkClient.login()

                        try:
                            status = self.hub.ialarmmk.ialarmmkClient.GetByWay()
                        except Exception as err:
                            if dev_status_ok:
                                _LOGGER.warning(
                                    "GetByWay timed out/failed (%s); keeping previous sensor states for this cycle.",
                                    err,
                                )
                                self.hub.ialarmmk.ialarmmkClient.logout()
                                self.num_read_ko += 1
                                break
                            raise

                        _LOGGER.debug("Retrieve last sensors status.")
                        _LOGGER.debug("Status: %s", status)
                        self.num_read_ok += 1

                        log = ""
                        for _idx, sensor in enumerate(return_data.sensors_data):
                            sensor: SensorData
                            sensor_idx = int(sensor.index)
                            if sensor_idx < len(status):
                                state: int = status[sensor_idx]
                                sensor.state = state
                                sensor.last_fetch_time = datetime.now(tz)
                                log += f"\n- {sensor.zone_name}, state:{state}"
                        break
                except Exception as e:
                    self.num_read_ko += 1
                    _LOGGER.exception(
                        "Error during fetch data (attempt %d/%d)",
                        attempts + 1,
                        max_attempts,
                    )
                    self.hub.ialarmmk.ialarmmkClient.logout()
                    _LOGGER.info("After error, logout ok.")
                    attempts += 1
                    if attempts >= max_attempts:
                        _LOGGER.error("Failed after %d attempts", max_attempts)
                        raise UpdateFailed(e) from e
                    _LOGGER.info(
                        "Retrying... Attempt %d of %d in 2 seconds.",
                        attempts + 1,
                        max_attempts,
                    )
                    time.sleep(2)
                finally:
                    _LOGGER.debug(
                        "Numbers of update ok: %s, ko: %s",
                        self.num_read_ok,
                        self.num_read_ko,
                    )

        except ConnectionError as e:
            _LOGGER.error("Error fetching data: %s", e)
            raise UpdateFailed("Connection error") from e

        _LOGGER.debug(log)
        _LOGGER.debug("return_data: %s", return_data)

        return return_data

    async def async_shutdown(self):
        """Close resources during unload or shutdown."""

        if self._shutdown_done:
            return

        self._shutdown_done = True
        _LOGGER.info("Shutting down iAlarm MK2 coordinator...")

        try:
            self.hub.ialarmmk.set_keepalive_callback(None)
            if self._keepalive_timer is not None:
                self._keepalive_timer.cancel()
                self._keepalive_timer = None

            self.hub.ialarmmk.set_callback(None, None)
            self.hub.ialarmmk.cancel_subscription()

            if self._subscription_task is not None:
                task = self._subscription_task
                task.cancel()

                with suppress(asyncio.CancelledError):
                    await task

                self._subscription_task = None

            await self.hass.async_add_executor_job(
                self.hub.ialarmmk.ialarmmkClient.logout
            )

        finally:
            await super().async_shutdown()
            _LOGGER.info("iAlarm MK2 coordinator shutdown completed.")

    @ha_callback
    def _handle_keepalive(self, timestamp: float) -> None:
        """Update connectivity from received push keepalive."""

        if self._shutdown_done:
            return

        self._last_keepalive_ts = timestamp
        self.data.alarm_data.last_keeplive_ts = timestamp

        self.async_update_listeners()

        if self._keepalive_timer is not None:
            self._keepalive_timer.cancel()

        self._keepalive_timer = asyncio.get_running_loop().call_later(
            121,
            self._expire_keepalive,
            timestamp,
        )

        _LOGGER.debug(
            "Push keepalive received, timestamp=%s",
            timestamp,
        )

    @ha_callback
    def _expire_keepalive(self, expected_timestamp: float) -> None:
        """Notify entities when keepalive becomes stale."""

        self._keepalive_timer = None

        if self._shutdown_done:
            return

        if self._last_keepalive_ts != expected_timestamp:
            return

        _LOGGER.warning("No push keepalive received for over 120 seconds.")
        self.async_update_listeners()
