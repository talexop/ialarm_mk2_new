# Copyright (C) 2022, ServiceA3
# Copyright (C) 2018, Andrea Tuccia
# Licensed under the GNU General Public License, version 3 or later.
# See <http://gnu.org/licenses/>.

import asyncio
import contextlib
import errno
import logging
import random
import re
import socket
import threading
import time
import uuid
from collections import OrderedDict as OD
from datetime import datetime, timezone

import xmltodict
from lxml import etree

from ..const import IALARMMK_P2P_PREFIX_TASK_NAME

_LOGGER = logging.getLogger(__name__)

_MAX_PAT_PAYLOAD = 10 * 1024 * 1024  # 10 MiB safety cap


class ConnectionError(Exception):
    pass


class PushClientError(Exception):
    pass


class ClientError(Exception):
    pass


class LoginError(Exception):
    pass


class ResponseError(Exception):
    pass


def _split_uid(uid: str) -> tuple[str, str]:
    uid_str = str(uid)
    return tuple(uid_str.split("|", 1)) if "|" in uid_str else (uid_str, uid_str)


def _parse_pat_alarm_time_utc(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return (
            datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
            .replace(tzinfo=timezone.utc)
            .isoformat()
        )
    except ValueError:
        return ""


def _merge_interval(
    intervals: list[tuple[int, int]], start: int, end: int
) -> list[tuple[int, int]]:
    intervals.append((start, end))
    intervals.sort()
    merged: list[tuple[int, int]] = []
    for s, e in intervals:
        if not merged or s > merged[-1][1]:
            merged.append((s, e))
        elif e > merged[-1][1]:
            merged[-1] = (merged[-1][0], e)
    return merged


def _pat_reassemble_chunk(
    reassembly: dict[tuple[bytes, int], tuple[int, bytearray, list[tuple[int, int]]]],
    key: tuple[bytes, int],
    total: int,
    offset: int,
    chunk: bytes,
) -> bytes | None:
    chunk_len = len(chunk)
    if total < 0 or offset < 0 or total > _MAX_PAT_PAYLOAD or offset + chunk_len > total:
        raise ValueError(
            f"Invalid PAT chunk bounds: total={total}, offset={offset}, len={chunk_len}"
        )
    if total == 0:
        reassembly.pop(key, None)
        return b""
    entry = reassembly.get(key)
    if entry is None or entry[0] != total:
        if entry is None and len(reassembly) >= 64:
            reassembly.pop(next(iter(reassembly)))
        entry = (total, bytearray(total), [])
        reassembly[key] = entry
    _, buf, intervals = entry
    if chunk_len:
        buf[offset:offset + chunk_len] = chunk
        intervals[:] = _merge_interval(intervals, offset, offset + chunk_len)
    if intervals == [(0, total)]:
        reassembly.pop(key, None)
        return bytes(buf)
    return None


def _build_pat_login_xml(
    account: str,
    pwd: str,
    ident: str | None = None,
    push_en: bool = False,
    pem: int = 142,
    lang_code: int = 2057,
) -> bytes:
    ident = (ident or "").strip() or str(uuid.uuid4())
    pem_val = int(pem or 142)
    lang_val = int(lang_code or 2057)
    from xml.sax.saxutils import escape

    push_val = "T" if push_en else "F"
    return (
        "<Root><Pat><Login>"
        f"<Account>STR,{len(account.encode('utf-8'))}|{escape(account)}</Account>"
        "<Uuid>STR,0|</Uuid>"
        f"<Psw>PWD,{len(pwd.encode('utf-8'))}|{escape(pwd)}</Psw>"
        "<RegType>STR,7|android</RegType>"
        "<Version/><Mode/><Ip/><Port/>"
        f"<IdentityId>STR,{len(ident.encode('utf-8'))}|{escape(ident)}</IdentityId>"
        f"<Pem>S32,{pem_val},{pem_val}|{pem_val}</Pem>"
        f"<PushEn>BOL|{push_val}</PushEn>"
        f"<LangCode>S32,{lang_val},{lang_val}|{lang_val}</LangCode><Err/>"
        "</Login></Pat></Root>"
    ).encode("utf-8")


def _build_pat_frame(tag: bytes, seq: int, xml_bytes: bytes) -> bytes:
    n = len(xml_bytes)
    return b"!paT%sXMLD%04d0000%08d00000000%04d" % (tag, seq, n, n) + xml_bytes + b"%04d" % n


class iAlarmMkClient:
    seq = 0
    timeout = 8
    _last_credentials: dict[str, tuple[str, str]] = {}

    def __init__(self, host, port, uid, pwd):
        self.sock = None
        self._lock = threading.RLock()
        self.host = host
        self.port = int(port)
        self.uid = str(uid)
        self.account, self.dev_id = _split_uid(self.uid)
        self.pwd = str(pwd)
        self.token = None
        self.client = {}
        self.seq = 0
        self.identity_id = ""
        self.pem = 0
        self.lang_code = 0

    def __del__(self):
        with contextlib.suppress(Exception):
            self.logout()

    def _use_pat_protocol(self) -> bool:
        return self.port in (8811, 8821)

    def _reinit_socket(self):
        self.close_socket()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)

    def is_socket_connected(self) -> bool:
        if self.sock is None:
            return False
        try:
            self.sock.getpeername()
            if self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                self._reinit_socket()
                return False
        except OSError:
            self._reinit_socket()
            return False
        return True

    def login(self):
        with self._lock:
            if self.sock is None or self.sock.fileno() == -1:
                self._reinit_socket()
            if self.is_socket_connected():
                return
            self.sock.settimeout(self.timeout)
            try:
                self.sock.connect((self.host, self.port))
                if self._use_pat_protocol():
                    self.seq = 0
                    self.token = (getattr(self, "identity_id", "") or "").strip() or str(uuid.uuid4())
                    login_xml = _build_pat_login_xml(
                        self.account,
                        self.pwd,
                        ident=self.token,
                        push_en=False,
                        pem=getattr(self, "pem", 0),
                        lang_code=getattr(self, "lang_code", 0),
                    )
                    self.sock.sendall(_build_pat_frame(b"1000", 0, login_xml))
                    resp = self._receive_pat(expected_seq=0, expected_tag=b"1000")
                    self.client = self._select(resp, "/Root/Pat/Login") or {}
                    err = self.client.get("Err")
                    if err in (6, "6", "06"):
                        _LOGGER.warning(
                            "PAT command login returned Err=%r (commands may still work, "
                            "but cloud push on 8821 requires the app email account and password).",
                            err,
                        )
                    elif err not in (None, 0, "0", "00"):
                        raise ClientError(f"Login error: {err}")
                    return
                cmd = OD()
                cmd["Id"] = STR(self.uid)
                cmd["Pwd"] = PWD(self.pwd)
                cmd["Type"] = "TYP,ANDROID|0"
                self.token = uuid.uuid4()
                cmd["Token"] = STR(str(self.token))
                cmd["Action"] = "TYP,IN|0"
                cmd["PemNum"] = "STR,5|26"
                cmd["DevVersion"] = None
                cmd["DevType"] = None
                cmd["Err"] = None
                self.client = self._("/Root/Pair/Client", cmd)
                if not isinstance(self.client, dict) or self.client.get("Err"):
                    raise ClientError("Login error")
            except (TimeoutError, ConnectionRefusedError, OSError) as exc:
                self.close_socket()
                raise ConnectionError("Connection error during login") from exc
            except Exception:
                self.close_socket()
                raise

    def close_socket(self):
        with self._lock:
            sock, self.sock = self.sock, None
            if sock is None:
                return
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError as exc:
                if exc.errno not in (errno.ENOTCONN, errno.EBADF):
                    _LOGGER.debug("Socket shutdown failed: %s", exc)
            finally:
                sock.close()
                self.token = None

    def logout(self):
        self.close_socket()

    def _print(self, data, exception: Exception | None = None):
        if exception is not None:
            _LOGGER.error("%s: %s", data, exception, exc_info=(type(exception), exception, exception.__traceback__))
        else:
            _LOGGER.debug("%s", data)

    def _(self, xpath, cmd, is_list=False, offset=0, l=None):
        with self._lock:
            if self.sock is None:
                raise ConnectionError("Socket is not connected")
            if offset > 0:
                cmd["Offset"] = S32(offset)
            root = self._create(xpath, cmd)
            if self._use_pat_protocol():
                dev_id_str = str(self.dev_id or "")
                root["Root"]["DevId"] = f"STR,{len(dev_id_str.encode('utf-8'))}|{dev_id_str}"
                xml_bytes = etree.tostring(self._convert_dict_to_xml(root), pretty_print=False)
                self.seq = (self.seq + 1) % 10000 or 1
                try:
                    self.sock.sendall(_build_pat_frame(b"a106", self.seq, xml_bytes))
                except (TimeoutError, OSError) as exc:
                    self.safe_shutdown()
                    raise ConnectionError("Connection error while sending data") from exc
                resp = self._receive_pat(expected_seq=self.seq, expected_tag=b"a106")
            else:
                self._send(root)
                resp = self._receive()
            if not is_list:
                return self._select(resp, xpath)
            if l is None:
                l = []
            total = int(self._select(resp, f"{xpath}/Total") or 0)
            ln = int(self._select(resp, f"{xpath}/Ln") or 0)
            for i in range(ln):
                l.append(self._select(resp, f"{xpath}/L{i}"))
            offset += ln
            if total > offset and ln > 0:
                return self._(xpath, cmd, is_list, offset, l)
            return l

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            if self.sock is None:
                raise ConnectionError("Socket is not connected")
            try:
                chunk = self.sock.recv(n - len(buf))
            except (TimeoutError, OSError) as exc:
                self.safe_shutdown()
                raise ConnectionError("Connection error while receiving data") from exc
            if not chunk:
                self.safe_shutdown()
                raise ConnectionError("Connection closed by remote host")
            buf.extend(chunk)
        return bytes(buf)

    def _receive_pat(
        self, expected_seq: int | None = None, expected_tag: bytes | None = None
    ) -> dict:
        reassembly: dict[tuple[bytes, int], tuple[int, bytearray, list[tuple[int, int]]]] = {}
        while True:
            head4 = self._recv_exact(4)
            if head4 == b"%maI":
                with contextlib.suppress(OSError):
                    self.sock.sendall(b"%maI")
                continue
            if head4 != b"!paT":
                self.safe_shutdown()
                raise ConnectionError(f"Unexpected header prefix: {head4!r}")
            hdr = head4 + self._recv_exact(36)
            tag = hdr[4:8]
            fmt = hdr[8:12]
            try:
                seq = int(hdr[12:16])
                total = int(hdr[20:28])
                offset = int(hdr[28:36])
                chunk_len = int(hdr[36:40])
            except ValueError as exc:
                self.safe_shutdown()
                raise ConnectionError(f"Malformed PAT header: {hdr!r}") from exc
            if chunk_len < 0 or chunk_len > _MAX_PAT_PAYLOAD:
                self.safe_shutdown()
                raise ConnectionError(f"Invalid PAT chunk length: {chunk_len}")
            chunk = self._recv_exact(chunk_len)
            self._recv_exact(4)  # length trailer

            try:
                raw_payload = _pat_reassemble_chunk(
                    reassembly, (tag, seq), total, offset, chunk
                )
            except ValueError as exc:
                self.safe_shutdown()
                raise ConnectionError(str(exc)) from exc
            if raw_payload is None:
                continue

            if fmt != b"XMLD":
                _LOGGER.debug(
                    "Ignoring non-XML PAT frame tag=%s fmt=%s seq=%d", tag, fmt, seq
                )
                continue
            if expected_seq is not None and seq != expected_seq:
                _LOGGER.debug(
                    "Skipping out-of-order PAT frame seq=%d (expected %d)",
                    seq,
                    expected_seq,
                )
                continue
            if expected_tag is not None and tag != expected_tag:
                _LOGGER.debug(
                    "Skipping unexpected PAT tag=%s (expected %s)",
                    tag,
                    expected_tag,
                )
                continue
            if not raw_payload.strip():
                return {}

            return xmltodict.parse(
                raw_payload.decode("utf-8", errors="replace"),
                xml_attribs=False,
                dict_constructor=dict,
                postprocessor=self._xmlread,
            )

    def _send(self, root):
        xml = etree.tostring(self._convert_dict_to_xml(root), pretty_print=False)
        self.seq += 1
        mesg = b"@ieM%04d%04d0000%s%04d" % (len(xml), self.seq, self._xor(xml), self.seq)
        try:
            self.sock.sendall(mesg)
        except (TimeoutError, OSError) as exc:
            self.safe_shutdown()
            raise ConnectionError("Connection error while sending data") from exc

    def safe_shutdown(self):
        self.close_socket()

    def _receive(self):
        try:
            data = self.sock.recv(1024)
        except (TimeoutError, OSError) as exc:
            self.safe_shutdown()
            raise ConnectionError("Connection error while receiving data") from exc
        if not data:
            self.safe_shutdown()
            raise ConnectionError("Connection closed by remote host")
        return xmltodict.parse(self._xor(data[16:-4]).decode(), xml_attribs=False, dict_constructor=dict, postprocessor=self._xmlread)

    def _xor(self, input):
        sz = bytearray.fromhex("0c384e4e62382d620e384e4e44382d300f382b382b0c5a6234384e304e4c372b10535a0c20432d171142444e58422c421157322a204036172056446262382b5f0c384e4e62382d620e385858082e232c0f382b382b0c5a62343830304e2e362b10545a0c3e432e1711384e625824371c1157324220402c17204c444e624c2e12")
        buf = bytearray(input)
        for i in range(len(buf)):
            buf[i] ^= sz[i & 0x7F]
        return buf

    def _create(self, path, mydict=None):
        root = {}
        elem = root
        parts = path.strip("/").split("/")
        for i, key in enumerate(parts):
            elem[key] = mydict if i == len(parts) - 1 else {}
            elem = elem[key]
        return root

    def _select(self, mydict, path):
        elem = mydict
        try:
            for part in path.strip("/").split("/"):
                if isinstance(elem, list):
                    elem = elem[int(part)]
                else:
                    elem = elem.get(part)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            return None
        return elem

    def _xmlread(self, path, key, value):
        if not isinstance(value, str):
            return key, value
        try:
            prefix, sep, raw = value.partition("|")
            if not sep:
                return key, value
            kind = prefix.split(",", 1)[0]
            if kind == "BOL":
                value = raw == "T" if raw in ("T", "F") else value
            elif kind == "DTA":
                value = time.strptime(raw, "%Y.%m.%d.%H.%M.%S")
            elif kind == "ERR":
                value = int(raw)
            elif kind == "GBA":
                value = bytearray.fromhex(raw).decode()
            elif kind == "HMA":
                value = time.strptime(raw, "%H:%M")
            elif kind in ("IPA", "MAC", "NEA", "NUM", "PWD", "STR"):
                value = raw
            elif kind in ("S32", "U32", "S64", "U64", "TYP"):
                value = int(raw or 0)
        except (ValueError, TypeError):
            pass
        return key, value

    @staticmethod
    def _convert_dict_to_xml_recurse(parent: etree.Element, dictitem: dict) -> None:
        if isinstance(dictitem, dict):
            for tag, child in dictitem.items():
                if isinstance(child, list):
                    for list_child in child:
                        elem = etree.SubElement(parent, tag)
                        iAlarmMkClient._convert_dict_to_xml_recurse(elem, list_child)
                else:
                    elem = etree.SubElement(parent, tag)
                    iAlarmMkClient._convert_dict_to_xml_recurse(elem, child)
        elif dictitem is not None:
            parent.text = str(dictitem)

    @staticmethod
    def _convert_dict_to_xml(xmldict: dict):
        root_tag = next(iter(xmldict))
        root = etree.Element(root_tag)
        iAlarmMkClient._convert_dict_to_xml_recurse(root, xmldict[root_tag])
        return root

    def GetAlarmStatus(self):
        cmd = OD()
        cmd["DevStatus"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetAlarmStatus", cmd)

    def GetByWay(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetByWay", cmd, True)

    def GetDefense(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetDefense", cmd, True)

    def GetEmail(self):
        cmd = OD()
        cmd["Ip"] = None
        cmd["Port"] = None
        cmd["User"] = None
        cmd["Pwd"] = None
        cmd["EmailSend"] = None
        cmd["EmailRecv"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetEmail", cmd)

    def GetEvents(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetEvents", cmd, True)

    def GetGprs(self):
        cmd = OD()
        cmd["Apn"] = None
        cmd["User"] = None
        cmd["Pwd"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetGprs", cmd)

    def GetLog(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetLog", cmd, True)

    def GetNet(self):
        cmd = OD()
        cmd["Mac"] = None
        cmd["Name"] = None
        cmd["Dhcp"] = None
        cmd["Ip"] = None
        cmd["Gate"] = None
        cmd["Subnet"] = None
        cmd["Dns1"] = None
        cmd["Dns2"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetNet", cmd)

    def GetOverlapZone(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetOverlapZone", cmd, True)

    def GetPairServ(self):
        cmd = OD()
        cmd["Ip"] = None
        cmd["Port"] = None
        cmd["Id"] = None
        cmd["Pwd"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetPairServ", cmd)

    def GetPhone(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["RepeatCnt"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetPhone", cmd, True)

    def GetRemote(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetRemote", cmd, True)

    def GetRfid(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetRfid", cmd, True)

    def GetRfidType(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetRfidType", cmd, True)

    def GetSendby(self, cid):
        cmd = OD()
        cmd["Cid"] = STR(cid)
        cmd["Tel"] = None
        cmd["Voice"] = None
        cmd["Sms"] = None
        cmd["Email"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetSendby", cmd)

    def GetSensor(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetSensor", cmd, True)

    def GetServ(self):
        cmd = OD()
        cmd["En"] = None
        cmd["Ip"] = None
        cmd["Port"] = None
        cmd["Name"] = None
        cmd["Pwd"] = None
        cmd["Cnt"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetServ", cmd)

    def GetSwitch(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetSwitch", cmd, True)

    def GetSwitchInfo(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetSwitchInfo", cmd, True)

    def GetSys(self):
        cmd = OD()
        cmd["InDelay"] = None
        cmd["OutDelay"] = None
        cmd["AlarmTime"] = None
        cmd["WlLoss"] = None
        cmd["AcLoss"] = None
        cmd["ComLoss"] = None
        cmd["ArmVoice"] = None
        cmd["ArmReport"] = None
        cmd["ForceArm"] = None
        cmd["DoorCheck"] = None
        cmd["BreakCheck"] = None
        cmd["AlarmLimit"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetSys", cmd)

    def GetTel(self):
        cmd = OD()
        cmd["En"] = None
        cmd["Code"] = None
        cmd["Cnt"] = None
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetTel", cmd, True)

    def GetTemperature(self):
        cmd = OD()
        cmd["Temperature"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetTemperature", cmd)

    def GetTime(self):
        cmd = OD()
        cmd["En"] = None
        cmd["Name"] = None
        cmd["Type"] = None
        cmd["Time"] = None
        cmd["Dst"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetTime", cmd)

    def GetVoiceType(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetVoiceType", cmd, True)

    def GetZone(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetZone", cmd, True)

    def GetZoneType(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetZoneType", cmd, True)

    def WlsStudy(self):
        cmd = OD()
        cmd["Err"] = None
        return self._("/Root/Host/WlsStudy", cmd)

    def ConfigWlWaring(self):
        cmd = OD()
        cmd["Err"] = None
        return self._("/Root/Host/ConfigWlWaring", cmd)

    def FskStudy(self, en):
        cmd = OD()
        cmd["Study"] = BOL(en)
        cmd["Err"] = None
        return self._("/Root/Host/FskStudy", cmd)

    def GetWlsStatus(self, num):
        cmd = OD()
        cmd["Num"] = S32(num)
        cmd["Bat"] = None
        cmd["Tamp"] = None
        cmd["Status"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetWlsStatus", cmd)

    def DelWlsDev(self, num):
        cmd = OD()
        cmd["Num"] = S32(num)
        cmd["Err"] = None
        return self._("/Root/Host/DelWlsDev", cmd)

    def WlsSave(self, typ, num, code):
        cmd = OD()
        cmd["Type"] = "TYP,NO|%d" % typ
        cmd["Num"] = S32(num, 1)
        cmd["Code"] = STR(code)
        cmd["Err"] = None
        return self._("/Root/Host/WlsSave", cmd)

    def GetWlsList(self):
        cmd = OD()
        cmd["Total"] = None
        cmd["Offset"] = S32(0)
        cmd["Ln"] = None
        cmd["Err"] = None
        return self._("/Root/Host/GetWlsList", cmd, True)

    def SwScan(self):
        cmd = OD()
        cmd["Err"] = None
        return self._("/Root/Host/SwScan", cmd)

    def Reset(self, ret):
        cmd = OD()
        cmd["Ret"] = BOL(ret)
        cmd["Err"] = None
        return self._("/Root/Host/Reset", cmd)

    def OpSwitch(self, pos, en):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["En"] = BOL(en)
        cmd["Err"] = None
        return self._("/Root/Host/OpSwitch", cmd)

    def SetAlarmStatus(self, status):
        cmd = OD()
        cmd["DevStatus"] = TYP(status, ["ARM", "DISARM", "STAY", "CLEAR", "", "", "", "", "PARTIAL"])
        cmd["Err"] = None
        return self._("/Root/Host/SetAlarmStatus", cmd)

    def SetByWay(self, pos, en):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["En"] = BOL(en)
        cmd["Err"] = None
        return self._("/Root/Host/SetByWay", cmd)

    def SetDefense(self, pos, hmdef="00:00", hmundef="00:00"):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["Def"] = STR(hmdef)
        cmd["Undef"] = STR(hmundef)
        cmd["Err"] = None
        return self._("/Root/Host/SetDefense", cmd)

    def SetEmail(self, ip, port, user, pwd, emailsend, emailrecv):
        cmd = OD()
        cmd["Ip"] = STR(ip)
        cmd["Port"] = S32(port)
        cmd["User"] = STR(user)
        cmd["Pwd"] = PWD(pwd)
        cmd["EmailSend"] = STR(emailsend)
        cmd["EmailRecv"] = STR(emailrecv)
        cmd["Err"] = None
        return self._("/Root/Host/SetEmail", cmd)

    def SetGprs(self, apn, user, pwd):
        cmd = OD()
        cmd["Apn"] = STR(apn)
        cmd["User"] = STR(user)
        cmd["Pwd"] = PWD(pwd)
        cmd["Err"] = None
        return self._("/Root/Host/SetGprs", cmd)

    def SetNet(self, mac, name, ip, gate, subnet, dns1, dns2):
        cmd = OD()
        cmd["Mac"] = MAC(mac)
        cmd["Name"] = STR(name)
        cmd["Ip"] = IPA(ip)
        cmd["Gate"] = IPA(gate)
        cmd["Subnet"] = IPA(subnet)
        cmd["Dns1"] = IPA(dns1)
        cmd["Dns2"] = IPA(dns2)
        cmd["Err"] = None
        return self._("/Root/Host/SetNet", cmd)

    def SetOverlapZone(self, pos, zone1, zone2, time):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["Zone1"] = S32(zone1, 1)
        cmd["Zone2"] = S32(zone2, 1)
        cmd["Time"] = S32(time, 1)
        cmd["Err"] = None
        return self._("/Root/Host/SetOverlapZone", cmd)

    def SetPairServ(self, ip, port, uid, pwd):
        cmd = OD()
        cmd["Ip"] = IPA(ip)
        cmd["Port"] = S32(port, 1)
        cmd["Id"] = STR(uid)
        cmd["Pwd"] = PWD(pwd)
        cmd["Err"] = None
        return self._("/Root/Host/SetPairServ", cmd)

    def SetPhone(self, pos, num):
        cmd = OD()
        cmd["Type"] = TYP(1, ["F", "L"])
        cmd["Pos"] = S32(pos, 1)
        cmd["Num"] = STR(num)
        cmd["Err"] = None
        return self._("/Root/Host/SetPhone", cmd)

    def SetRfid(self, pos, code, typ, msg):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["Type"] = TYP(typ, ["NO", "DS", "HS", "DM", "HM", "DC"])
        cmd["Code"] = STR(code)
        cmd["Msg"] = STR(msg)
        cmd["Err"] = None
        return self._("/Root/Host/SetRfid", cmd)

    def SetRemote(self, pos, code):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["Code"] = STR(code)
        cmd["Err"] = None
        return self._("/Root/Host/SetRemote", cmd)

    def SetSendby(self, cid, tel, voice, sms, email):
        cmd = OD()
        cmd["Cid"] = STR(cid)
        cmd["Tel"] = BOL(tel)
        cmd["Voice"] = BOL(voice)
        cmd["Sms"] = BOL(sms)
        cmd["Email"] = BOL(email)
        cmd["Err"] = None
        return self._("/Root/Host/SetSendby", cmd)

    def SetSensor(self, pos, code):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["Code"] = STR(code)
        cmd["Err"] = None
        return self._("/Root/Host/SetSensor", cmd)

    def SetServ(self, en, ip, port, name, pwd, cnt):
        cmd = OD()
        cmd["En"] = BOL(en)
        cmd["Ip"] = STR(ip)
        cmd["Port"] = S32(port, 1)
        cmd["Name"] = STR(name)
        cmd["Pwd"] = PWD(pwd)
        cmd["Cnt"] = S32(cnt, 1)
        cmd["Err"] = None
        return self._("/Root/Host/SetServ", cmd)

    def SetSwitch(self, pos, code):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["Code"] = STR(code)
        cmd["Err"] = None
        return self._("/Root/Host/SetSwitch", cmd)

    def SetSwitchInfo(self, pos, name, hmopen="00:00", hmclose="00:00"):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["Name"] = STR(name[:7].encode("utf-8").hex())
        cmd["Open"] = STR(hmopen)
        cmd["Close"] = STR(hmclose)
        cmd["Err"] = None
        return self._("/Root/Host/SetSwitchInfo", cmd)

    def SetSys(self, indelay, outdelay, alarmtime, wlloss, acloss, comloss, armvoice, armreport, forcearm, doorcheck, breakcheck, alarmlimit):
        cmd = OD()
        cmd["InDelay"] = S32(indelay, 1)
        cmd["OutDelay"] = S32(outdelay, 1)
        cmd["AlarmTime"] = S32(alarmtime, 1)
        cmd["WlLoss"] = S32(wlloss, 1)
        cmd["AcLoss"] = S32(acloss, 1)
        cmd["ComLoss"] = S32(comloss, 1)
        cmd["ArmVoice"] = BOL(armvoice)
        cmd["ArmReport"] = BOL(armreport)
        cmd["ForceArm"] = BOL(forcearm)
        cmd["DoorCheck"] = BOL(doorcheck)
        cmd["BreakCheck"] = BOL(breakcheck)
        cmd["AlarmLimit"] = BOL(alarmlimit)
        cmd["Err"] = None
        return self._("/Root/Host/SetSys", cmd)

    def SetTel(self, en, code, cnt):
        cmd = OD()
        cmd["Typ"] = TYP(0, ["F", "L"])
        cmd["En"] = BOL(en)
        cmd["Code"] = int(code)
        cmd["Cnt"] = S32(cnt, 1)
        cmd["Err"] = None
        return self._("/Root/Host/SetTel", cmd)

    def SetTime(self, en, name, typ, time, dst):
        cmd = OD()
        cmd["En"] = BOL(en)
        cmd["Name"] = STR(name)
        cmd["Type"] = "TYP,0|%d" % typ
        cmd["Time"] = DTA(time)
        cmd["Dst"] = BOL(dst)
        cmd["Err"] = None
        return self._("/Root/Host/SetTime", cmd)

    def SetZone(self, pos, typ, voice, name, bell):
        cmd = OD()
        cmd["Pos"] = S32(pos, 1)
        cmd["Type"] = TYP(typ, ["NO", "DE", "SI", "IN", "FO", "HO24", "FI", "KE", "GAS", "WT"])
        cmd["Voice"] = TYP(voice, ["CX", "MC", "NO"])
        cmd["Name"] = STR(name)
        cmd["Bell"] = BOL(bell)
        cmd["Err"] = None
        return self._("/Root/Host/SetZone", cmd)


class iAlarmMkPushClient(asyncio.Protocol, iAlarmMkClient):
    """Asynchronous alarm push client."""

    daemon = True
    keepalive = 60
    timeout = 10

    def __init__(
        self,
        host,
        port,
        uid,
        handler,
        loop,
        on_con_lost,
        keepalive_callback=None,
        pwd=None,
        identity_id: str = "",
        pem: int = 0,
        lang_code: int = 0,
    ):
        if not callable(handler):
            raise TypeError("handler is not a function")
        self.keepalive_callback = keepalive_callback
        self.host = host
        self.port = int(port)
        self.uid = str(uid)
        self.account, self.dev_id = _split_uid(self.uid)
        self.handler = handler
        self.pwd = pwd
        self.identity_id = identity_id
        self.pem = pem
        self.lang_code = lang_code
        cmd = OD()
        cmd["Id"] = STR(uid)
        cmd["Err"] = None
        self.mesg = self._create("/Root/Pair/Push", cmd)
        self.loop = loop
        self.on_con_lost = on_con_lost
        self.transport: asyncio.transports.Transport | None = None
        self._keepalive_task = None
        self._task_cancelled = False
        self.last_keeplive_ts = 0.0
        self._last_rx = time.monotonic()
        self._pat_buf = bytearray()
        self._pat_reassembly: dict[
            tuple[bytes, int], tuple[int, bytearray, list[tuple[int, int]]]
        ] = {}

    def _use_pat_protocol(self) -> bool:
        return self.port in (8811, 8821)

    def connection_made(self, transport):
        self.transport = transport
        self._last_rx = time.monotonic()
        self.handle_write()
        self.handle_connect()

    def data_received(self, data: bytes):
        self._last_rx = time.monotonic()
        try:
            self.handle_read(data)
        except PushClientError as exc:
            _LOGGER.warning("Push subscription rejected: %s", exc)
            self._close()
        except Exception:
            _LOGGER.exception("Unexpected error while processing push data")
            self._close()

    def connection_lost(self, exc):
        if exc is not None:
            _LOGGER.warning("Push connection lost: %s: %s", type(exc).__name__, exc)
        self.handle_stop_connect()

    def __del__(self):
        with contextlib.suppress(Exception):
            self._close()

    def readable(self):
        return True

    def writable(self):
        return self.mesg is not None

    def start_keepalive(self):
        async def keepalive_loop(task_name):
            try:
                while not self._task_cancelled:
                    await asyncio.sleep(self.keepalive)
                    if self.transport is None or self.transport.is_closing():
                        break
                    if time.monotonic() - self._last_rx > 2.5 * self.keepalive:
                        _LOGGER.warning("Push connection silent, reconnecting.")
                        self._close()
                        break
                    await self._keepalive()
            except asyncio.CancelledError:
                raise

        if self._keepalive_task is not None:
            self._keepalive_task.cancel()
            self._keepalive_task = None
        if not self._task_cancelled:
            task_name = f"{IALARMMK_P2P_PREFIX_TASK_NAME}KEEP{random.randint(100, 999)}"
            self._keepalive_task = self.loop.create_task(keepalive_loop(task_name), name=task_name)

    def handle_connect(self):
        self.start_keepalive()

    def handle_stop_connect(self):
        self._task_cancelled = True
        if self._keepalive_task is not None:
            self._keepalive_task.cancel()
            self._keepalive_task = None
        self._pat_buf.clear()
        self._pat_reassembly.clear()
        self._close()

    def handle_error(self):
        self._close()
        raise ResponseError("Push client error")

    def _record_keepalive(self):
        self.last_keeplive_ts = time.time()
        if self.keepalive_callback is not None:
            try:
                self.keepalive_callback(self.last_keeplive_ts)
            except Exception:
                _LOGGER.exception("Error notifying keepalive callback")

    def _handle_pat_stream(self, data: bytes):
        self._pat_buf.extend(data)
        while len(self._pat_buf) >= 4:
            head = bytes(self._pat_buf[:4])
            if head == b"%maI":
                del self._pat_buf[:4]
                _LOGGER.debug("PAT keepalive RX")
                self._record_keepalive()
                continue
            if head != b"!paT":
                self._pat_buf.clear()
                self._close()
                raise ResponseError(f"Unrecognized header: {head!r}")
            if len(self._pat_buf) < 40:
                break
            hdr = bytes(self._pat_buf[:40])
            tag = hdr[4:8]
            fmt = hdr[8:12]
            try:
                seq = int(hdr[12:16])
                total = int(hdr[20:28])
                offset = int(hdr[28:36])
                chunk_len = int(hdr[36:40])
            except ValueError as exc:
                self._pat_buf.clear()
                self._close()
                raise ResponseError(f"Malformed PAT header: {hdr!r}") from exc
            if (
                chunk_len < 0
                or chunk_len > _MAX_PAT_PAYLOAD
                or total < 0
                or total > _MAX_PAT_PAYLOAD
            ):
                self._pat_buf.clear()
                self._close()
                raise ResponseError(
                    f"Invalid PAT frame sizes: total={total}, chunk_len={chunk_len}"
                )
            frame_len = 40 + chunk_len + 4
            if len(self._pat_buf) < frame_len:
                break
            chunk = bytes(self._pat_buf[40:40 + chunk_len])
            del self._pat_buf[:frame_len]

            try:
                raw_payload = _pat_reassemble_chunk(
                    self._pat_reassembly, (tag, seq), total, offset, chunk
                )
            except ValueError as exc:
                self._pat_buf.clear()
                self._close()
                raise ResponseError(str(exc)) from exc
            if raw_payload is None:
                continue

            if fmt != b"XMLD":
                _LOGGER.debug("Skipping non-XML push frame tag=%s fmt=%s", tag, fmt)
                continue
            if not raw_payload.strip():
                continue

            xml_text = raw_payload.decode("utf-8", errors="replace")
            try:
                resp = xmltodict.parse(
                    xml_text,
                    xml_attribs=False,
                    dict_constructor=dict,
                    postprocessor=self._xmlread,
                )
            except Exception as exc:
                _LOGGER.warning("Skipping malformed push XML frame tag=%s: %s", tag, exc)
                continue

            login_resp = self._select(resp, "/Root/Pat/Login")
            if isinstance(login_resp, dict):
                self.push = login_resp
                err = login_resp.get("Err")
                if err in (6, "6", "06"):
                    self._close()
                    raise PushClientError(
                        f"PAT push login rejected (Err={err!r}): cloud push requires "
                        "the app email account and password (e.g. 'email@example.com|DEV_ID'), "
                        "not a panel serial alone; check credentials."
                    )
                if err not in (None, 0, "0", "00"):
                    self._close()
                    raise PushClientError(f"PAT push login error: {err!r}")
                _LOGGER.info(
                    "PAT push login acknowledged (err=%s, UserDbId=%s, AreaId=%s, Version=%s)",
                    err,
                    login_resp.get("UserDbId"),
                    login_resp.get("AreaId"),
                    login_resp.get("Version"),
                )
                self._record_keepalive()
                continue

            info_push = self._select(resp, "/Root/Pat/InfoPush")
            if isinstance(info_push, dict):
                alarm_time = info_push.get("AlarmTime", "")
                if isinstance(alarm_time, time.struct_time):
                    alarm_time = time.strftime("%Y-%m-%d %H:%M:%S", alarm_time)
                alarm_id = str(info_push.get("AlarmId") or "").strip()
                event = {
                    "Name": info_push.get("Alias", ""),
                    "DevId": info_push.get("DevId", ""),
                    "Aid": info_push.get("AreaId", 0),
                    "Cid": info_push.get("AlarmEvent", 0),
                    "Content": info_push.get("AlarmCodeName", ""),
                    "ZoneName": info_push.get("ZoneName", ""),
                    "Zone": info_push.get("Zone", 0),
                    "AlarmId": alarm_id,
                    "AlarmTime": alarm_time,
                    "AlarmTimeUtc": _parse_pat_alarm_time_utc(alarm_time),
                    "Err": 0,
                }
                self._record_keepalive()
                self.handler(event)

    def handle_read(self, data):
        try:
            if isinstance(data, str):
                data = data.encode()
            if self._use_pat_protocol():
                self._handle_pat_stream(data)
                return
            head = data[:4]
            if head == b"%maI":
                self._record_keepalive()
                self.start_keepalive()
            elif head in (b"@ieM", b"@alA", b"!lmX"):
                raw = data[16:-4] if head == b"!lmX" else self._xor(data[16:-4])
                resp = xmltodict.parse(raw, xml_attribs=False, dict_constructor=dict, postprocessor=self._xmlread)
                if head == b"@ieM":
                    self.push = self._select(resp, "/Root/Pair/Push")
                    if self.push:
                        if self._select(resp, "/Root/Pair/Push/Err"):
                            self._close()
                            raise PushClientError("Push subscription error")
                        self._record_keepalive()
                    else:
                        self.handler(self._select(resp, "/Root/Host/Alarm"))
                else:
                    self.handler(self._select(resp, "/Root/Host/Alarm"))
            else:
                self._close()
                raise ResponseError(f"Unrecognized header: {head!r}")
        except Exception as exc:
            self._print("Push read failed", exc)
            raise

    def handle_write(self):
        if self.transport is None:
            return
        if self._use_pat_protocol():
            if self.pwd is None:
                self._close()
                raise PushClientError("Missing PAT push credentials")
            if self.account == self.dev_id:
                _LOGGER.warning(
                    "PAT push account %r matches DevId (no 'email|dev_id' split); "
                    "cloud push on 8821 requires the app email account.",
                    self.account,
                )
            push_ident = (self.identity_id or "").strip() or str(uuid.uuid4())
            login_xml = _build_pat_login_xml(
                self.account,
                self.pwd,
                ident=push_ident,
                push_en=True,
                pem=self.pem,
                lang_code=self.lang_code,
            )
            self.transport.write(
                _build_pat_frame(
                    b"1000",
                    0,
                    login_xml,
                )
            )
            _LOGGER.info("PAT push login request sent (ident=%s)", push_ident)
            self.mesg = None
            return
        if self.mesg is not None:
            xml = etree.tostring(self._convert_dict_to_xml(self.mesg), pretty_print=False)
            self.transport.write(b"@ieM%04d%04d0000%s%04d" % (len(xml), 0, self._xor(xml), 0))
            self.mesg = None

    def handle_close(self):
        self._close()

    def _close(self):
        if self.transport is not None and not self.transport.is_closing():
            self.transport.close()
        if self.on_con_lost is not None and not self.on_con_lost.done():
            self.on_con_lost.set_result(True)

    async def _keepalive(self):
        if self.transport is not None and not self.transport.is_closing():
            self.transport.write(b"%maI")
            _LOGGER.debug("PAT keepalive TX")
            self.mesg = None

    def _print(self, data, exception: Exception | None = None):
        if exception is not None:
            _LOGGER.error("%s: %s", data, exception, exc_info=(type(exception), exception, exception.__traceback__))
        else:
            _LOGGER.debug("%s", data)


def BOL(en):
    return "BOL|T" if en else "BOL|F"


def DTA(t):
    dta = time.strftime("%Y.%m.%d.%H.%M.%S", t)
    return "DTA,%d|%s" % (len(dta.encode("utf-8")), dta)


def PWD(text):
    text = str(text)
    return "PWD,%d|%s" % (len(text.encode("utf-8")), text)


def S32(val, pos=0):
    return "S32,%d,%d|%d" % (pos, pos, val)


def MAC(mac):
    mac = str(mac)
    return "MAC,%d|%s" % (len(mac.encode("utf-8")), mac)


def IPA(ip):
    ip = str(ip)
    return "IPA,%d|%s" % (len(ip.encode("utf-8")), ip)


def STR(text):
    text = str(text)
    return "STR,%d|%s" % (len(text.encode("utf-8")), text)


def TYP(val, typ=None):
    typ = typ or []
    try:
        return "TYP,%s|%d" % (typ[val], val)
    except (IndexError, TypeError):
        return "TYP,NONE,|%d" % val


Cid = {
    "1100": "Personal ambulance", "1101": "Emergency", "1110": "Fire",
    "1120": "Emergency", "1131": "Perimeter", "1132": "Burglary",
    "1133": "24 hour", "1134": "Delay", "1137": "Dismantled",
    "1301": "System AC fault", "1302": "System battery failure",
    "1306": "Programming changes", "1350": "Communication failure",
    "1351": "Telephone line fault", "1370": "Circuit fault",
    "1381": "Detector lost", "1384": "Low battery detector",
    "1401": "Disarm report", "1406": "Alarm canceled",
    "1455": "Automatic arming failed", "1570": "Bypass Report",
    "1601": "Manual communication test reports",
    "1602": "Communications test reports", "3301": "System AC recovery",
    "3302": "System battery recovery", "3350": "Communication resumes",
    "3351": "Telephone line to restore", "3370": "Loop recovery",
    "3381": "Detector loss recovery", "3384": "Detector low voltage recovery",
    "3401": "Arming Report", "3441": "Staying Report",
    "3570": "Bypass recovery", "3456": "Parzial Report",
}

TZ = {
    0: "GMT-12:00", 1: "GMT-11:00", 2: "GMT-10:00",
    3: "GMT-09:00", 4: "GMT-08:00", 5: "GMT-07:00",
    6: "GMT-06:00", 7: "GMT-05:00", 8: "GMT-04:00",
    9: "GMT-03:30", 10: "GMT-03:00", 11: "GMT-02:00",
    12: "GMT-01:00", 13: "GMT", 14: "GMT+01:00",
    15: "GMT+02:00", 16: "GMT+03:00", 17: "GMT+04:00",
    18: "GMT+05:00", 19: "GMT+05:30", 20: "GMT+05:45",
    21: "GMT+06:00", 22: "GMT+06:30", 23: "GMT+07:00",
    24: "GMT+08:00", 25: "GMT+09:00", 26: "GMT+09:30",
    27: "GMT+10:00", 28: "GMT+11:00", 29: "GMT+12:00",
    30: "GMT+13:00",
}

