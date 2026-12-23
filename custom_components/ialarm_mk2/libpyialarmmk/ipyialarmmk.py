"""Copyright (C) 2022, ServiceA3.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.
"""

import asyncio
import json
import logging
import time
import uuid
from collections import OrderedDict
from datetime import datetime
from zoneinfo import ZoneInfo

from homeassistant.core import HomeAssistant

from .pyialarmmk import iAlarmMkClient, iAlarmMkPushClient

_LOGGER = logging.getLogger(__name__)


class AlarmCommandError(Exception):
    """An alarm command was rejected or its outcome could not be confirmed."""


class AlarmCommandUpdateError(AlarmCommandError):
    """The panel accepted a command but the local notification failed."""


class iAlarmMkInterface:
    """Interface with pyialarmmk library."""

    ARMED_AWAY = 0
    DISARMED = 1
    ARMED_STAY = 2
    CANCEL = 3
    TRIGGERED = 4
    ALARM_ARMING = 5
    ALARM_DISARMING = 9
    UNAVAILABLE = 6
    ARMED_PARTIAL = 8

    status_dict = {
        ARMED_AWAY: "ARMED_AWAY",
        DISARMED: "DISARMED",
        ARMED_STAY: "ARMED_STAY",
        CANCEL: "CANCEL",
        TRIGGERED: "TRIGGERED",
        ALARM_ARMING: "ALARM_ARMING",
        ALARM_DISARMING: "ALARM_DISARMING",
        UNAVAILABLE: "UNAVAILABLE",
        ARMED_PARTIAL: "ARMED_PARTIAL",
    }

    ZONE_NOT_USED = 0
    ZONE_IN_USE = 1 << 0
    ZONE_ALARM = 1 << 1
    ZONE_BYPASS = 1 << 2
    ZONE_FAULT = 1 << 3
    ZONE_LOW_BATTERY = 1 << 4
    ZONE_LOSS = 1 << 5

    IALARMMK_P2P_DEFAULT_PORT = 8811
    IALARMMK_P2P_DEFAULT_PUSH_PORT = 8821
    IALARMMK_P2P_DEFAULT_HOST = "47.91.79.147"

    def __init__(
        self,
        uid: str,
        pwd: str,
        host: str,
        port: int,
        hass: HomeAssistant = None,
        logger=None,
        identity_id: str = "",
        pem: int = 0,
        lang_code: int = 0,
        push_port: int | None = None,
    ):
        """Impostazione."""
        self.host = host
        self.port = int(port)
        if push_port is not None:
            self.push_port = int(push_port)
        elif self.port in (
            self.IALARMMK_P2P_DEFAULT_PORT,
            self.IALARMMK_P2P_DEFAULT_PUSH_PORT,
        ):
            self.push_port = self.IALARMMK_P2P_DEFAULT_PUSH_PORT
        else:
            self.push_port = self.port
        self.uid = uid
        self.pwd = pwd
        self.identity_id = (identity_id or "").strip() or str(uuid.uuid4())
        self.pem = pem
        self.lang_code = lang_code

        self.ialarmmkClient: iAlarmMkClient = iAlarmMkClient(
            self.host, self.port, self.uid, self.pwd
        )
        # Attach optional Meian Push login attributes expected by login_updated()
        self.ialarmmkClient.identity_id = self.identity_id
        self.ialarmmkClient.pem = self.pem
        self.ialarmmkClient.lang_code = self.lang_code

        if (
            self.push_port
            in (
                self.IALARMMK_P2P_DEFAULT_PORT,
                self.IALARMMK_P2P_DEFAULT_PUSH_PORT,
            )
            and self.ialarmmkClient.account == self.ialarmmkClient.dev_id
        ):
            _LOGGER.warning(
                "PAT uid %r is not formatted as 'email|dev_id'; push events for "
                "all panels on the account will not be filtered by DevId.",
                self.uid,
            )

        self.status = None
        self.callback = None
        self.callback_only_status = None
        self.hass: HomeAssistant = hass

        self.push_client: iAlarmMkPushClient | None = None
        self.keepalive_callback = None
        self._seen_alarm_ids: OrderedDict[tuple[str, str], None] = OrderedDict()

        self._cancelled = False

        self._get_status()

    def set_callback(self, callback, callback_only_status):
        """set_callback."""
        self.callback = callback
        self.callback_only_status = callback_only_status

    def set_keepalive_callback(self, callback):
        """Register callback for received keepalive messages."""
        self.keepalive_callback = callback

        if self.push_client is not None:
            self.push_client.keepalive_callback = callback

    async def subscribe(self, task_name: str):
        """Manage push subscription and reconnection."""

        retry_delay = 2
        connect_timeout = 15

        _LOGGER.info(
            "[%s] Push subscription started (%s:%s).",
            task_name,
            self.host,
            self.push_port,
        )

        try:
            while not self._cancelled:
                loop = asyncio.get_running_loop()
                on_con_lost = loop.create_future()
                client = None

                try:
                    client = iAlarmMkPushClient(
                        self.host,
                        self.push_port,
                        self.uid,
                        self.set_status,
                        loop,
                        on_con_lost,
                        keepalive_callback=self.keepalive_callback,
                        pwd=self.pwd,
                    )
                    # Set before create_connection() triggers connection_made()/handle_write().
                    client.identity_id = self.identity_id
                    client.pem = self.pem
                    client.lang_code = self.lang_code

                    self.push_client = client

                    transport, _ = await asyncio.wait_for(
                        loop.create_connection(
                            lambda: client,
                            self.host,
                            self.push_port,
                        ),
                        timeout=connect_timeout,
                    )

                    client.transport = transport

                    _LOGGER.info(
                        "[%s] Push connection established (%s:%s).",
                        task_name,
                        self.host,
                        self.push_port,
                    )

                    await on_con_lost

                    if client.last_keeplive_ts:
                        retry_delay = 2

                    _LOGGER.warning(
                        "[%s] Push connection lost (%s:%s).",
                        task_name,
                        self.host,
                        self.push_port,
                    )

                except asyncio.CancelledError:
                    _LOGGER.debug(
                        "[%s] Subscription cancelled.",
                        task_name,
                    )
                    raise

                except (OSError, ConnectionError, TimeoutError) as err:
                    _LOGGER.warning(
                        "[%s] Push connection error (%s:%s): %s",
                        task_name,
                        self.host,
                        self.push_port,
                        err,
                    )

                except Exception:
                    _LOGGER.exception(
                        "[%s] Unexpected push connection error.",
                        task_name,
                    )

                finally:
                    if client is not None:
                        client.handle_stop_connect()

                    if self.push_client is client:
                        self.push_client = None

                    if not on_con_lost.done():
                        on_con_lost.cancel()

                if not self._cancelled:
                    _LOGGER.info(
                        "[%s] Reconnecting push in %s seconds.",
                        task_name,
                        retry_delay,
                    )
                    await asyncio.sleep(retry_delay)
                    retry_delay = min(retry_delay * 2, 30)

        except asyncio.CancelledError:
            _LOGGER.debug(
                "[%s] Subscription task stopped.",
                task_name,
            )
            raise

        finally:
            _LOGGER.info(
                "[%s] Push subscription terminated.",
                task_name,
            )

    def cancel_subscription(self):
        """Stop push subscription and keepalive."""
        self._cancelled = True

        if self.push_client is not None:
            self.push_client.handle_stop_connect()
            self.push_client = None

        _LOGGER.debug("Push subscription cancellation requested.")

    def get_last_keeplive_ts(self):
        """Metodo per prendere l'ultimo timestamp ricevuto per il messaggio di keeplive."""
        if self.push_client is None:
            return None
        return self.push_client.last_keeplive_ts

    def _get_status(self):
        _LOGGER.debug("Retrieving DevStatus...")
        with self.ialarmmkClient._lock:
            try:
                self.ialarmmkClient.login()
                resp = self.ialarmmkClient.GetAlarmStatus()
                _LOGGER.debug("Initial GetAlarmStatus response: %s", resp)
                if isinstance(resp, dict) and resp.get("DevStatus") is not None:
                    self.status = resp.get("DevStatus")
                    _LOGGER.debug(
                        "DevStatus: %s(%s)", self.status_dict.get(self.status), self.status
                    )
                else:
                    self.status = self.UNAVAILABLE
            except Exception as err:
                _LOGGER.warning("Failed to retrieve initial DevStatus: %s", err)
                self.status = self.UNAVAILABLE
            finally:
                try:
                    self.ialarmmkClient.logout()
                except Exception:
                    pass

    def get_status(self):
        """Return value local variable."""
        return self.status

    def set_status(self, data_event_received):
        """Recupera i dati dell'evento ed imposta lo stato dell'allarme."""
        event_dev_id = str(data_event_received.get("DevId") or "").strip()
        expected_dev_id = str(self.ialarmmkClient.dev_id or "").strip()
        expected_account = str(self.ialarmmkClient.account or "").strip()
        if (
            event_dev_id
            and expected_dev_id
            and expected_dev_id != expected_account
            and event_dev_id.casefold() != expected_dev_id.casefold()
        ):
            _LOGGER.debug(
                "Ignoring push event for DevId %s (this entry handles %s)",
                event_dev_id,
                expected_dev_id,
            )
            return

        alarm_id = str(data_event_received.get("AlarmId") or "").strip()
        if alarm_id:
            dedup_key = (event_dev_id.casefold(), alarm_id)
            if dedup_key in self._seen_alarm_ids:
                _LOGGER.debug(
                    "Ignoring duplicate push event AlarmId=%s for DevId=%s",
                    alarm_id,
                    event_dev_id,
                )
                return
            self._seen_alarm_ids[dedup_key] = None
            while len(self._seen_alarm_ids) > 256:
                self._seen_alarm_ids.popitem(last=False)

        _LOGGER.info("Push event received: %s", data_event_received)
        raw_cid = data_event_received.get("Cid")
        try:
            cid = int(raw_cid)
        except (TypeError, ValueError):
            _LOGGER.warning("Invalid Cid in push event: %s", raw_cid)
            cid = 0

        status_map = {
            1401: 1,
            1406: 1,
            3401: 0,
            3441: 2,
            1100: 4,
            1101: 4,
            1120: 4,
            1131: 4,
            1132: 4,
            1133: 4,
            1134: 4,
            1137: 4,
            3456: 8,
        }

        self.status = status_map.get(
            cid, data_event_received.get("status", self.status)
        )
        _LOGGER.debug(
            "Real status received is: %s(%s)",
            self.status_dict.get(self.status),
            self.status,
        )

        tz = ZoneInfo(self.hass.config.time_zone)
        current_time = datetime.now(tz)

        event_data = {
            "Name": data_event_received.get("Name"),
            "DevId": event_dev_id,
            "Aid": data_event_received.get("Aid"),
            "Cid": cid,
            "Status": self.status,
            "LastRealUpdateStatus": current_time,
            "Content": data_event_received.get("Content"),
            "ZoneName": data_event_received.get("ZoneName"),
            "Zone": data_event_received.get("Zone"),
            "Err": data_event_received.get("Err"),
            "Json": json.dumps(data_event_received, default=str),
        }

        if self.callback:
            self.callback(event_data)
        else:
            _LOGGER.debug("Callback is None.")

    def get_diagnostics(self) -> dict:
        """Read selected panel diagnostics without changing settings."""
        results = {}

        commands = {
            "network": (
                self.ialarmmkClient.GetNet,
                ("Mac", "Name", "Dhcp", "Ip", "Gate", "Subnet", "Dns1", "Dns2", "Err"),
            ),
            "mobile": (
                self.ialarmmkClient.GetGprs,
                ("Apn", "Err"),
            ),
            "system": (
                self.ialarmmkClient.GetSys,
                (
                    "InDelay",
                    "OutDelay",
                    "AlarmTime",
                    "WlLoss",
                    "AcLoss",
                    "ComLoss",
                    "ArmVoice",
                    "ArmReport",
                    "ForceArm",
                    "DoorCheck",
                    "BreakCheck",
                    "AlarmLimit",
                    "Err",
                ),
            ),
        }

        with self.ialarmmkClient._lock:
            try:
                for name, (command, allowed_fields) in commands.items():
                    try:
                        self.ialarmmkClient.login()
                        response = command()

                        if not isinstance(response, dict):
                            _LOGGER.warning(
                                "Invalid %s diagnostics response: %s",
                                name,
                                type(response).__name__,
                            )
                            results[name] = None
                            continue

                        results[name] = {
                            key: response[key] for key in allowed_fields if key in response
                        }

                    except Exception as err:
                        _LOGGER.warning(
                            "Failed to read %s diagnostics: %s",
                            name,
                            type(err).__name__,
                        )
                        results[name] = None
                    finally:
                        time.sleep(0.15)

            finally:
                self.ialarmmkClient.logout()

        return results

    def set_zone_bypass(self, zone_index: int, enabled: bool) -> dict | None:
        """Set the bypass state for a specific zone."""
        with self.ialarmmkClient._lock:
            try:
                self.ialarmmkClient.login()

                _LOGGER.info(
                    "Setting zone %s bypass to %s.",
                    zone_index,
                    enabled,
                )

                response = self.ialarmmkClient.SetByWay(
                    zone_index,
                    enabled,
                )

                _LOGGER.debug(
                    "SetByWay response for zone %s: %s",
                    zone_index,
                    response,
                )

                if isinstance(response, dict):
                    err_val = response.get("Err")
                    if err_val not in (None, 0, "0", "00"):
                        raise RuntimeError(
                            f"Bypass command rejected for zone {zone_index} (error {err_val!r})"
                        )

                return response

            except Exception as err:
                _LOGGER.error(
                    "Failed to set bypass for zone %s: %s",
                    zone_index,
                    err,
                )
                raise

            finally:
                self.ialarmmkClient.logout()

    def reboot(self):
        """Send reboot command to iAlarm-MK panel."""
        _LOGGER.info("Sending reboot command to iAlarm-MK.")

        with self.ialarmmkClient._lock:
            try:
                self.ialarmmkClient.login()
                response = self.ialarmmkClient.Reset(True)

                _LOGGER.info(
                    "iAlarm-MK reboot command response: %s",
                    response,
                )

                if response is None:
                    _LOGGER.warning(
                        "Reboot response missing; command may have been executed."
                    )
                elif isinstance(response, dict) and response.get("Err"):
                    raise RuntimeError(f"Reboot rejected: {response['Err']}")

            finally:
                self.ialarmmkClient.logout()

    def cancel_alarm(self, user_id: str | None) -> None:
        """Command for cancel alarm."""
        with self.ialarmmkClient._lock:
            try:
                self.ialarmmkClient.login()
                self.ialarmmkClient.SetAlarmStatus(self.CANCEL)
                self._set_status(self.DISARMED, user_id)
                self.ialarmmkClient.logout()
            except Exception as e:
                _LOGGER.error("Error canceling alarm: %s", e)

    def arm_stay(self, user_id: str | None) -> None:
        """Command for arm alarm."""
        self._execute_alarm_command(self.ARMED_STAY, self.ARMED_STAY, user_id)

    def disarm(self, user_id: str | None) -> None:
        """Command for disarm alarm."""
        self._execute_alarm_command(self.DISARMED, self.ALARM_DISARMING, user_id)

    def arm_away(self, user_id: str | None) -> None:
        """Command for arm alarm."""
        self._execute_alarm_command(self.ARMED_AWAY, self.ALARM_ARMING, user_id)

    def arm_partial(self, user_id: str | None) -> None:
        """Command for arm partial alarm."""
        self._execute_alarm_command(self.ARMED_PARTIAL, self.ALARM_ARMING, user_id)

    def _execute_alarm_command(
        self, command: int, local_status: int, user_id: str | None
    ) -> None:
        """Validate the acknowledgement without retrying or changing state policy."""
        with self.ialarmmkClient._lock:
            try:
                try:
                    self.ialarmmkClient.login()
                except Exception:
                    raise AlarmCommandError(
                        "Unable to establish the alarm session; command not sent."
                    ) from None

                try:
                    response = self.ialarmmkClient.SetAlarmStatus(command)
                    _LOGGER.debug(
                        "SetAlarmStatus(%s) response: %s", command, response
                    )
                except Exception as err:
                    _LOGGER.error("SetAlarmStatus(%s) failed: %s", command, err)
                    raise AlarmCommandError(
                        "Alarm command outcome is not confirmed: no valid response was "
                        "received. The command may have been executed; check the panel "
                        "before repeating it."
                    ) from None

                if not isinstance(response, dict):
                    raise AlarmCommandError(
                        f"Alarm command outcome is not confirmed: invalid response {response!r}."
                    )

                err_val = response.get("Err")
                if err_val not in (None, 0, "0", "00"):
                    raise AlarmCommandError(
                        f"The panel rejected the alarm command (error {err_val!r})."
                    )

                confirmed_status = response.get("DevStatus", local_status)
                if confirmed_status is None:
                    confirmed_status = local_status

                try:
                    self._set_status(confirmed_status, user_id, raise_on_error=True)
                except Exception:
                    raise AlarmCommandUpdateError(
                        "The panel accepted the alarm command, but the local state "
                        "notification failed. Check the panel before repeating the command."
                    ) from None
            finally:
                try:
                    self.ialarmmkClient.logout()
                except Exception:
                    _LOGGER.warning("Unable to close the alarm command session.")

    def _set_status(
        self, status, user_id: str | None, *, raise_on_error: bool = False
    ) -> None:
        if self.hass is not None:
            try:
                asyncio.run_coroutine_threadsafe(
                    self.async_set_status(status, user_id), self.hass.loop
                ).result()
                _LOGGER.debug("Status updated successfully: %s", status)
            except Exception as e:
                if raise_on_error:
                    raise
                _LOGGER.error("Error updating status: %s", e)

    async def async_set_status(self, status, user_id: str | None) -> None:
        """Set internal data and call callback for update status."""
        tz = ZoneInfo(self.hass.config.time_zone)
        current_time = datetime.now(tz)
        data = {
            "Status": status,
            "LastRealUpdateStatus": current_time,
            "user_id": user_id,
        }
        self.callback_only_status(data)

    def get_mac(self) -> dict:
        """For retrieve MAC address."""
        with self.ialarmmkClient._lock:
            self.ialarmmkClient.login()
            network_info = self.ialarmmkClient.GetNet()
            self.ialarmmkClient.logout()
        if network_info is not None:
            mac = network_info.get("Mac", "")
            name = network_info.get("Name", "iAlarm-MK")
            return_data = {"Mac": mac, "Name": name}
            if mac:
                return return_data
        raise ConnectionError(
            "An error occurred trying to connect to the alarm "
            "system or received an unexpected reply"
        )
