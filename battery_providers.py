"""HID battery readers ported from krisgfx9/Wireless-Device-Battery-Monitor.

Supported devices:
  1. Attack Shark / Xenta mice (2.4 GHz dongle or cable, VID 0x1D57)
     - Ported from src/drivers/misc_mice.cpp
     - Models: R1, X6, X11 / X11 SE / X11 Pro, X8 SE / Plus / Pro,
       X3 Max, V3 Pro, V6 (plus IO Nova SE, Press Play Atlas)
     - Dongles: FA60, FA61, FA65 (cables: FA55, 2155, 2015)
     - Push-only 5-byte input report on usage page 0x000A (or FF00:0001 on FA65):
         [0x03, model, event, state, level]
       where event is 0x40 or 0x41.
     - Model 0x10 (Attack Shark X6 / R1) reports level in tens (1..10 -> 10%..100%).
     - State: 0x01 discharging, 0x02 full, 0x03 charging.
     - Requires two consecutive identical frames to filter the false 100% on link-up.

  2. MCHOSE mice (2.4 GHz dongle or cable, VID 0x5253 / 0x3837 / 0x0BDA:0x4762)
     - Ported from src/drivers/mchose.cpp
     - Models: L7 / L7 Pro / L7 Ultra / L7 Ultra+, M7 / M7 Ultra,
       A7 / A7 Ultra, K7 / K7 Ultra, A5 V2 Ultra, A5 Ultra
     - Vendor collection FF01:0001, 65-byte feature report 0x12 (or 0x11)
       with all payload bytes inverted (^ 0xFF).

  3. MCHOSE headsets (2.4 GHz dongle)
     - Primary: 1st-gen V9 / V9 PRO (VID 0x291D, PID 0x385D, BLK protocol)
       Ported from src/drivers/mchose_v9pro.cpp
       Collection FF90:0001, 64-byte reports, report ID 0x55:
         request: [0x55, 0x65, 0x01, 0x00 ...]
         reply:   [0x55, 0x65, level, state, ...]
                  state: 2 discharging, 3 charging, 4 full, 26 (0x1A) asleep/off
                  or [0x55, 0x0A, ...] = headset off
     - Fallback: V9 Pro 2 (VID 0x3837, PID 0x6011, MC protocol)
       Ported from src/drivers/mchose_headset.cpp
     - Fallback: V9 Turbo / Turbo+ (VID 0x3837, PID 0x6009/600A/600D, bare BLK)
       Ported from src/drivers/mchose_v9turbo.cpp
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import sys
import time
from dataclasses import dataclass
from typing import Optional

try:
    import hid
except ImportError as exc:
    hid = None  # type: ignore[assignment]
    _HID_IMPORT_ERROR = exc
else:
    _HID_IMPORT_ERROR = None


# ---- Shared data model -------------------------------------------------------

@dataclass
class BatteryReading:
    device_id: str
    name: str
    status: str  # "ok", "asleep", "disconnected", "error"
    percent: Optional[int] = None  # 0..100 when known
    charging: bool = False
    full: bool = False
    via: str = ""
    detail: str = ""

    def format_short(self) -> str:
        if self.status == "disconnected":
            return "не підключено"
        if self.status == "error":
            return f"помилка ({self.detail})" if self.detail else "помилка"
        if self.status == "asleep":
            if self.percent is not None:
                return f"{self.percent}% (сон / вимк.)"
            return "сон / вимкнено"
        if self.full:
            pct = 100 if self.percent is None else self.percent
            return f"{pct}% (заряджено)"
        if self.charging:
            if self.percent is not None:
                return f"{self.percent}% (заряджається)"
            return "заряджається"
        if self.percent is not None:
            return f"{self.percent}%"
        return "очікування..."


def _ensure_hid() -> None:
    if hid is None:
        raise RuntimeError(
            "Бібліотека hidapi не встановлена. Виконайте: pip install hidapi"
        ) from _HID_IMPORT_ERROR


def _clamp100(value: int) -> int:
    return max(0, min(100, value))


# ---- Windows overlapped HID handle (read-only and read/write) ----------------

class _HIDP_CAPS(ctypes.Structure):
    _fields_ = [
        ("Usage", wintypes.USHORT),
        ("UsagePage", wintypes.USHORT),
        ("InputReportByteLength", wintypes.USHORT),
        ("OutputReportByteLength", wintypes.USHORT),
        ("FeatureReportByteLength", wintypes.USHORT),
        ("Reserved", wintypes.USHORT * 17),
        ("NumberLinkCollectionNodes", wintypes.USHORT),
        ("NumberInputButtonCaps", wintypes.USHORT),
        ("NumberInputValueCaps", wintypes.USHORT),
        ("NumberInputDataIndices", wintypes.USHORT),
        ("NumberOutputButtonCaps", wintypes.USHORT),
        ("NumberOutputValueCaps", wintypes.USHORT),
        ("NumberOutputDataIndices", wintypes.USHORT),
        ("NumberFeatureButtonCaps", wintypes.USHORT),
        ("NumberFeatureValueCaps", wintypes.USHORT),
        ("NumberFeatureDataIndices", wintypes.USHORT),
    ]


class _WinOverlappedHid:
    """Overlapped Win32 HID handle matching src/hid.cpp in the reference repo.

    Supports both read-only (push-only Xenta dongles) and read/write (MCHOSE),
    with strict timeouts on every write/read so polling can never hang.
    """

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3
    FILE_FLAG_OVERLAPPED = 0x40000000
    ERROR_IO_PENDING = 997
    WAIT_OBJECT_0 = 0x00000000
    HIDP_STATUS_SUCCESS = 0x00110000
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    def __init__(self, path: bytes | str, read_only: bool = True, feature_only: bool = False) -> None:
        if sys.platform != "win32":
            raise OSError("Win32 overlapped HID is Windows-only")
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._hid = ctypes.WinDLL("hid", use_last_error=True)
        self._setup_signatures()
        if feature_only:
            access = 0
        elif read_only:
            access = self.GENERIC_READ
        else:
            access = self.GENERIC_READ | self.GENERIC_WRITE
        path_str = path.decode("utf-8", errors="ignore") if isinstance(path, bytes) else path
        handle = self._k32.CreateFileW(
            path_str,
            access,
            self.FILE_SHARE_READ | self.FILE_SHARE_WRITE,
            None,
            self.OPEN_EXISTING,
            self.FILE_FLAG_OVERLAPPED,
            None,
        )
        if not handle or handle == self.INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise OSError(err, f"CreateFileW failed (error {err})")
        self._handle: Optional[int] = handle
        self.in_len, self.out_len, self.feat_len = self._query_caps()

    def _setup_signatures(self) -> None:
        k = self._k32
        k.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateEventW.argtypes = [
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.BOOL,
            wintypes.LPCWSTR,
        ]
        k.CreateEventW.restype = wintypes.HANDLE
        k.ReadFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(self._OVERLAPPED),
        ]
        k.ReadFile.restype = wintypes.BOOL
        k.WriteFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(self._OVERLAPPED),
        ]
        k.WriteFile.restype = wintypes.BOOL
        k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k.WaitForSingleObject.restype = wintypes.DWORD
        k.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(self._OVERLAPPED)]
        k.CancelIoEx.restype = wintypes.BOOL
        k.GetOverlappedResult.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(self._OVERLAPPED),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
        ]
        k.GetOverlappedResult.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL

        h = self._hid
        h.HidD_GetPreparsedData.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
        h.HidD_GetPreparsedData.restype = wintypes.BOOLEAN
        h.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
        h.HidD_FreePreparsedData.restype = wintypes.BOOLEAN
        h.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HIDP_CAPS)]
        h.HidP_GetCaps.restype = ctypes.c_long
        h.HidD_FlushQueue.argtypes = [wintypes.HANDLE]
        h.HidD_FlushQueue.restype = wintypes.BOOLEAN
        h.HidD_SetFeature.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.ULONG]
        h.HidD_SetFeature.restype = wintypes.BOOLEAN
        h.HidD_GetFeature.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.ULONG]
        h.HidD_GetFeature.restype = wintypes.BOOLEAN

    def _query_caps(self) -> tuple[int, int, int]:
        if not self._handle:
            return 0, 0, 0
        pp = ctypes.c_void_p()
        if not self._hid.HidD_GetPreparsedData(self._handle, ctypes.byref(pp)):
            return 0, 0, 0
        try:
            caps = _HIDP_CAPS()
            status = self._hid.HidP_GetCaps(pp, ctypes.byref(caps))
            if status != self.HIDP_STATUS_SUCCESS:
                return 0, 0, 0
            return int(caps.InputReportByteLength), int(caps.OutputReportByteLength), int(caps.FeatureReportByteLength)
        finally:
            self._hid.HidD_FreePreparsedData(pp)

    def flush(self) -> bool:
        if not self._handle:
            return False
        return bool(self._hid.HidD_FlushQueue(self._handle))

    def write(self, data: bytes, timeout_ms: int = 1000) -> tuple[bool, int]:
        """Write a report padded to OutputReportByteLength with strict timeout.

        Returns (succeeded, bytes_written_or_win32_error).
        """
        if not self._handle or not data:
            return False, -1
        target_len = self.out_len if self.out_len > 0 else len(data)
        padded = data[:target_len].ljust(target_len, b"\x00")
        buf = (ctypes.c_ubyte * target_len).from_buffer_copy(padded)
        ov = self._OVERLAPPED()
        event = self._k32.CreateEventW(None, True, False, None)
        if not event:
            return False, ctypes.get_last_error()
        ov.hEvent = event
        written = wintypes.DWORD(0)
        done = False
        err = 0
        try:
            ok = bool(self._k32.WriteFile(self._handle, buf, target_len, None, ctypes.byref(ov)))
            last_err = 0 if ok else ctypes.get_last_error()
            if ok or last_err == self.ERROR_IO_PENDING:
                wait_ms = max(1, int(timeout_ms))
                wait_res = self._k32.WaitForSingleObject(event, wait_ms)
                if wait_res == self.WAIT_OBJECT_0:
                    done = bool(self._k32.GetOverlappedResult(self._handle, ctypes.byref(ov), ctypes.byref(written), False))
                    if not done:
                        err = ctypes.get_last_error()
                else:
                    self._k32.CancelIoEx(self._handle, ctypes.byref(ov))
                    done = bool(self._k32.GetOverlappedResult(self._handle, ctypes.byref(ov), ctypes.byref(written), True))
                    if not done:
                        err = ctypes.get_last_error()
            else:
                err = last_err
            return done, int(written.value) if done else err
        finally:
            self._k32.CloseHandle(event)

    def read(self, length: int, timeout_ms: int = 0) -> list[int]:
        if not self._handle:
            return []
        buf_size = self.in_len if self.in_len > 0 else max(length, 64)
        buf = (ctypes.c_ubyte * buf_size)()
        ov = self._OVERLAPPED()
        event = self._k32.CreateEventW(None, True, False, None)
        if not event:
            return []
        ov.hEvent = event
        got = wintypes.DWORD(0)
        done = False
        try:
            ok = bool(self._k32.ReadFile(self._handle, buf, buf_size, None, ctypes.byref(ov)))
            if ok or ctypes.get_last_error() == self.ERROR_IO_PENDING:
                wait_ms = max(0, int(timeout_ms))
                if wait_ms > 0 and self._k32.WaitForSingleObject(event, wait_ms) == self.WAIT_OBJECT_0:
                    done = bool(self._k32.GetOverlappedResult(self._handle, ctypes.byref(ov), ctypes.byref(got), False))
                else:
                    self._k32.CancelIoEx(self._handle, ctypes.byref(ov))
                    done = bool(self._k32.GetOverlappedResult(self._handle, ctypes.byref(ov), ctypes.byref(got), True))
            if not done or got.value == 0:
                return []
            raw = bytes(buf[: got.value])
            # Match hidapi semantics: strip leading 0x00 when device uses unnumbered reports.
            if raw[0] == 0:
                raw = raw[1:]
            return list(raw)
        finally:
            self._k32.CloseHandle(event)

    def set_feature(self, data: bytes) -> bool:
        if not self._handle or not data:
            return False
        target_len = self.feat_len if self.feat_len > 0 else len(data)
        padded = data[:target_len].ljust(target_len, b"\x00")
        buf = (ctypes.c_ubyte * target_len).from_buffer_copy(padded)
        return bool(self._hid.HidD_SetFeature(self._handle, buf, target_len))

    def get_feature(self, report_id: int, length: int = 0) -> list[int]:
        if not self._handle:
            return []
        buf_size = self.feat_len if self.feat_len > 0 else max(length, 65)
        buf = (ctypes.c_ubyte * buf_size)()
        buf[0] = report_id & 0xFF
        if not self._hid.HidD_GetFeature(self._handle, buf, buf_size):
            return []
        return list(bytes(buf))

    def close(self) -> None:
        if self._handle:
            self._k32.CloseHandle(self._handle)
            self._handle = None


class _HidApiWrapper:
    """Non-blocking wrapper over hid.device so read(len, timeout_ms) never blocks forever."""

    def __init__(self, path: bytes) -> None:
        _ensure_hid()
        dev = hid.device()
        dev.open_path(path)
        dev.set_nonblocking(True)
        self._dev = dev
        self.in_len = 0
        self.out_len = 0
        self.feat_len = 0

    def set_feature(self, data: bytes) -> bool:
        try:
            return self._dev.send_feature_report(data) >= 0
        except (OSError, IOError):
            return False

    def get_feature(self, report_id: int, length: int = 65) -> list[int]:
        try:
            return list(self._dev.get_feature_report(report_id, length))
        except (OSError, IOError):
            return []

    def flush(self) -> bool:
        # Non-blocking drain (safe because set_nonblocking(True) was set above).
        for _ in range(32):
            data = self._dev.read(64)
            if not data:
                break
        return True

    def write(self, data: bytes, timeout_ms: int = 1000) -> tuple[bool, int]:
        written = self._dev.write(data)
        return written >= 0, written

    def read(self, length: int, timeout_ms: int = 0) -> list[int]:
        if timeout_ms <= 0:
            return self._dev.read(length)
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while True:
            data = self._dev.read(length)
            if data:
                return data
            if time.monotonic() >= deadline:
                return []
            time.sleep(0.01)

    def close(self) -> None:
        try:
            self._dev.close()
        except Exception:
            pass


# ---- Attack Shark R1 (Xenta 2.4 GHz receiver, VID 0x1D57) --------------------

XENTA_VID = 0x1D57
XENTA_DONGLE_PIDS = (0xFA60, 0xFA61, 0xFA65)
XENTA_CABLE_PIDS = (0xFA55, 0x2155, 0x2015)
XENTA_ALL_PIDS = XENTA_DONGLE_PIDS + XENTA_CABLE_PIDS

# Known model codes from src/drivers/misc_mice.cpp: (name, reported_in_tens)
XENTA_MODELS: dict[int, tuple[str, bool]] = {
    0x10: ("Attack Shark X6 / R1", True),   # level 1..10 -> 10%..100%
    0x55: ("Attack Shark X11", False),
    0x07: ("Attack Shark X11 SE", False),
    0xBE: ("Attack Shark X11 Pro", False),
    0x02: ("Attack Shark X8 SE", False),
    0x06: ("Attack Shark X8 Plus", False),
    0x08: ("Attack Shark X8 Pro", False),
    0x4E: ("Attack Shark X3 Max", False),
    0xE5: ("Attack Shark V3 Pro", False),
    0x24: ("Attack Shark V6", False),
    0x47: ("IO Nova SE", False),
    0xB3: ("Press Play Atlas", True),
}


def _is_xenta_status_collection(info: dict) -> bool:
    pid = info.get("product_id", 0)
    page = info.get("usage_page", 0)
    usage = info.get("usage", 0)
    if page == 0x000A:
        return True
    return pid == 0xFA65 and page == 0xFF00 and usage == 0x0001


def _parse_xenta_frame(data: list[int]) -> Optional[tuple[int, int, int, int]]:
    """Returns (model, event, state, level) if valid Xenta battery report."""
    if len(data) < 5 or data[0] != 0x03 or data[2] not in (0x40, 0x41):
        return None
    return data[1], data[2], data[3], data[4]


class AttackSharkR1Monitor:
    """Stateful listener for Attack Shark R1 over its 2.4 GHz Xenta dongle.

    Keeps the push-only HID handle open between polls so 5-byte status frames
    queue up in the OS buffer without busy-waiting.
    """

    def __init__(self, display_name: str = "Attack Shark R1") -> None:
        self.display_name = display_name
        self._path: Optional[bytes] = None
        self._pid: int = 0
        self._handle: Optional[_HidApiWrapper | _WinOverlappedHid] = None
        self._prev_frame: Optional[tuple[int, ...]] = None
        self._last_frame: Optional[tuple[int, ...]] = None
        self._last_frame_at: float = 0.0
        self._last_confirmed_pct: Optional[int] = None
        self._last_charging: bool = False
        self._last_full: bool = False

    def _find_collection(self) -> Optional[dict]:
        _ensure_hid()
        candidates = hid.enumerate(XENTA_VID)
        # Prefer known dongle PIDs first, then cables.
        by_priority = sorted(
            [c for c in candidates if c.get("product_id") in XENTA_ALL_PIDS and _is_xenta_status_collection(c)],
            key=lambda c: XENTA_ALL_PIDS.index(c["product_id"]),
        )
        return by_priority[0] if by_priority else None

    def _open(self, coll: dict) -> bool:
        path = coll["path"]
        # Try Win32 read-only first on Windows (does not conflict with vendor app).
        if sys.platform == "win32":
            try:
                self._handle = _WinOverlappedHid(path, read_only=True)
                self._path = path
                self._pid = coll["product_id"]
                return True
            except OSError:
                pass
        try:
            self._handle = _HidApiWrapper(path)
            self._path = path
            self._pid = coll["product_id"]
            return True
        except (OSError, IOError):
            self._handle = None
            return False

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None
        self._path = None
        self._pid = 0
        self._prev_frame = None
        self._last_frame = None

    def poll(self, debug: bool = False) -> BatteryReading:
        _ensure_hid()
        coll = self._find_collection()
        if coll is None:
            self.close()
            return BatteryReading(
                device_id="attack_shark_r1",
                name=self.display_name,
                status="disconnected",
            )

        fresh = False
        if self._handle is None or self._path != coll["path"]:
            self.close()
            if not self._open(coll):
                return BatteryReading(
                    device_id="attack_shark_r1",
                    name=self.display_name,
                    status="error",
                    detail="не вдалося відкрити HID-інтерфейс",
                )
            fresh = True

        # Drain queued reports; on fresh open wait up to ~5s for two agreeing frames (~2s apart).
        assert self._handle is not None
        deadline = time.monotonic() + (5.5 if fresh else 0.0)
        got_count = 0
        while True:
            need_more = fresh and (got_count < 2 or self._prev_frame != self._last_frame)
            if need_more:
                remaining_ms = int((deadline - time.monotonic()) * 1000)
                if remaining_ms <= 0:
                    break
                wait_ms = max(1, remaining_ms)
            else:
                wait_ms = 30
            try:
                raw = self._handle.read(64, wait_ms)
            except (OSError, IOError):
                # Dongle unplugged or handle invalidated.
                self.close()
                return BatteryReading(
                    device_id="attack_shark_r1",
                    name=self.display_name,
                    status="disconnected",
                )
            if len(raw) < 5:
                break
            parsed = _parse_xenta_frame(raw)
            if parsed is None:
                continue
            if debug:
                print(f"[R1 RAW] PID=0x{self._pid:04X} frame={' '.join(f'{b:02X}' for b in raw[:5])}")
            self._prev_frame = self._last_frame
            self._last_frame = tuple(raw[:5])
            self._last_frame_at = time.monotonic()
            got_count += 1

        cable = self._pid in XENTA_CABLE_PIDS
        via = "USB-кабель" if cable else "2.4 ГГц донгл"

        if self._last_frame is None:
            return BatteryReading(
                device_id="attack_shark_r1",
                name=self.display_name,
                status="asleep",
                percent=self._last_confirmed_pct,
                via=via,
            )

        # Receiver stops broadcasting when mouse sleeps (~15s threshold in reference repo).
        if time.monotonic() - self._last_frame_at > 15.0 and not cable:
            return BatteryReading(
                device_id="attack_shark_r1",
                name=self.display_name,
                status="asleep",
                percent=self._last_confirmed_pct,
                via=via,
            )

        parsed = _parse_xenta_frame(list(self._last_frame))
        if parsed is None:
            return BatteryReading(
                device_id="attack_shark_r1",
                name=self.display_name,
                status="asleep",
                percent=self._last_confirmed_pct,
                via=via,
            )

        model_code, _event, state, level = parsed
        model_info = XENTA_MODELS.get(model_code)
        tens = model_info[1] if model_info else (model_code == 0x10)
        # Preserve the configured display_name for Attack Shark R1 (model 0x10);
        # show the detected model name for other Attack Shark / Xenta mice.
        if model_code == 0x10:
            resolved_name = self.display_name
        elif model_info is not None:
            resolved_name = model_info[0]
        else:
            resolved_name = self.display_name
        agreed = self._prev_frame == self._last_frame

        if cable or state in (0x02, 0x03):
            self._last_charging = True
            if state == 0x02 and not cable:
                self._last_full = True
                self._last_confirmed_pct = 100
            else:
                self._last_full = False
                if self._pid == 0x2015 and 1 <= level <= 100:
                    self._last_confirmed_pct = level
            return BatteryReading(
                device_id="attack_shark_r1",
                name=resolved_name,
                status="ok",
                percent=self._last_confirmed_pct,
                charging=self._last_charging,
                full=self._last_full,
                via=via,
            )

        def _decode_pct(frame: Optional[tuple[int, ...]]) -> Optional[int]:
            if frame is None:
                return None
            p = _parse_xenta_frame(list(frame))
            if p is None:
                return None
            m_code, _ev, st, lvl = p
            m_info = XENTA_MODELS.get(m_code)
            is_tens = m_info[1] if m_info else (m_code == 0x10)
            if is_tens and 1 <= lvl <= 10:
                return _clamp100(lvl * 10)
            if st == 0x01 and 1 <= lvl <= 100:
                return _clamp100(lvl)
            return None

        if agreed:
            pct = _decode_pct(self._last_frame)
            if pct is not None:
                self._last_confirmed_pct = pct
                self._last_charging = False
                self._last_full = False
                return BatteryReading(
                    device_id="attack_shark_r1",
                    name=resolved_name,
                    status="ok",
                    percent=self._last_confirmed_pct,
                    charging=False,
                    full=False,
                    via=via,
                )

        # Frames differed (e.g. 08 -> 09) or only one frame arrived during this poll.
        # Keep the mouse as "ok" when actively broadcasting instead of falsely reporting "asleep":
        #   - If we already have a confirmed value, hold it until two frames agree.
        #   - Otherwise (first startup), accept the latest valid frame < 100% (filtering out
        #     the false 100% that Xenta dongles emit right after link-up).
        if self._last_confirmed_pct is not None:
            return BatteryReading(
                device_id="attack_shark_r1",
                name=resolved_name,
                status="ok",
                percent=self._last_confirmed_pct,
                charging=self._last_charging,
                full=self._last_full,
                via=via,
            )

        last_pct = _decode_pct(self._last_frame)
        prev_pct = _decode_pct(self._prev_frame)
        chosen: Optional[int] = None
        if last_pct is not None and last_pct < 100:
            chosen = last_pct
        elif prev_pct is not None and prev_pct < 100:
            chosen = prev_pct

        if chosen is not None:
            self._last_confirmed_pct = chosen
            self._last_charging = False
            self._last_full = False
            return BatteryReading(
                device_id="attack_shark_r1",
                name=resolved_name,
                status="ok",
                percent=chosen,
                charging=False,
                full=False,
                via=via,
            )

        # Only saw an unconfirmed 100% link-up frame so far: wait for the next poll.
        return BatteryReading(
            device_id="attack_shark_r1",
            name=resolved_name,
            status="asleep",
            percent=self._last_confirmed_pct,
            via=via,
        )


# ---- MCHOSE wireless mice (L7 / M7 / A7 / K7 / A5 Ultra, mchose.cpp) ---------

MCHOSE_MOUSE_VID = 0x5253
MCHOSE_REALTEK_VID = 0x3837
# Explicit Realtek ODM dongle PIDs so keyboards and the G3 V2 on 0x3837 are not probed.
MCHOSE_REALTEK_MOUSE_PIDS = (0x100C, 0x100B, 0x100A, 0x1009, 0x1001, 0x1012)
MCHOSE_A5_ULTRA_VID = 0x0BDA
MCHOSE_A5_ULTRA_PID = 0x4762

_MCHOSE_MOUSE_CMD_STATUS = 0x06
_MCHOSE_MOUSE_REPORTS = (0x12, 0x11)


def _open_feature_device(path: bytes, debug: bool = False, tag: str = "MCHOSE MOUSE") -> Optional[_WinOverlappedHid | _HidApiWrapper]:
    """Open HID device for feature reports (dwDesiredAccess=0 on Windows)."""
    if sys.platform == "win32":
        try:
            dev = _WinOverlappedHid(path, feature_only=True)
            if debug:
                print(
                    f"[{tag}] OpenFeature OK (Win32, featLen={dev.feat_len})",
                    flush=True,
                )
            return dev
        except OSError as exc:
            if debug:
                print(f"[{tag}] Win32 feature open failed: {exc}; falling back to hidapi", flush=True)
    try:
        dev_api = _HidApiWrapper(path)
        if debug:
            print(f"[{tag}] OpenFeature OK (hidapi)", flush=True)
        return dev_api
    except (OSError, IOError) as exc:
        if debug:
            print(f"[{tag}] hidapi open failed: {exc}", flush=True)
        return None


def _is_a5_ultra(vid: int, pid: int) -> bool:
    return vid == MCHOSE_A5_ULTRA_VID and pid == MCHOSE_A5_ULTRA_PID


def _parse_mchose_mouse_status(
    r: list[int], report_id: int, vid: int, pid: int
) -> tuple[int, int, int, int]:
    """Returns (state, level, charging, flags).

    state: 1 = valid status reply, 0 = valid echo with empty payload (asleep), -1 = invalid.
    """
    if len(r) < 13 or r[0] != report_id or r[1] != (_MCHOSE_MOUSE_CMD_STATUS ^ 0xFF):
        return -1, 0, 0, 0
    p = [r[2 + i] ^ 0xFF for i in range(11)]
    if all(b == 0 for b in p):
        return 0, 0, 0, 0
    paired_vid = p[0] | (p[1] << 8)
    model = p[2] | (p[3] << 8)
    if _is_a5_ultra(vid, pid):
        if paired_vid not in (0x0001, 0x0BDA) or model != MCHOSE_A5_ULTRA_PID or p[9] > 100:
            return -1, 0, 0, 0
        if p[9] == 0:
            return 0, 0, 0, 0
    else:
        # L7 Ultra+ on the shared 5253:1020 receiver reports paired identity 3837:4016.
        l7_ultra_plus = (
            vid == MCHOSE_MOUSE_VID
            and pid == 0x1020
            and paired_vid == MCHOSE_REALTEK_VID
            and model == 0x4016
        )
        if (
            paired_vid != vid
            and not (vid == MCHOSE_REALTEK_VID and paired_vid == 0x41E4)
            and not l7_ultra_plus
        ):
            return -1, 0, 0, 0
    level = p[9]
    charging = p[10]
    flags = p[8]
    return (1, level, charging, flags) if level <= 100 else (-1, 0, 0, 0)


class MchoseMouseReader:
    """Queries MCHOSE wireless mice (L7 / M7 / A7 / K7 / A5 Ultra) via feature reports."""

    def __init__(self) -> None:
        self._last_percents: dict[str, int] = {}

    def _poll_product(self, vid: int, pid: int, debug: bool = False) -> Optional[BatteryReading]:
        colls = [
            c
            for c in hid.enumerate(vid, pid)
            if c.get("usage_page") == 0xFF01 and c.get("usage") == 0x0001
        ]
        for c in colls:
            dev = _open_feature_device(c["path"], debug=debug, tag=f"MCHOSE {vid:04X}:{pid:04X}")
            if dev is None:
                continue
            try:
                feat_len = dev.feat_len if dev.feat_len > 0 else 65
                if feat_len < 65:
                    continue
                state = -1
                level = 0
                charging = 0
                flags = 0
                for report_id in _MCHOSE_MOUSE_REPORTS:
                    if _is_a5_ultra(vid, pid) and report_id != 0x11:
                        continue
                    req = bytearray([0xFF] * feat_len)  # inverted zero padding
                    req[0] = report_id
                    req[1] = _MCHOSE_MOUSE_CMD_STATUS ^ 0xFF
                    for attempt in range(5):
                        if state == 1:
                            break
                        if attempt > 0:
                            time.sleep(0.10)
                        if not dev.set_feature(bytes(req)):
                            break
                        time.sleep(0.12)
                        r = dev.get_feature(report_id, feat_len)
                        if not r:
                            continue
                        st, lvl, chg, flg = _parse_mchose_mouse_status(r, report_id, vid, pid)
                        if debug:
                            preview = " ".join(f"{b:02X}" for b in r[:13])
                            print(
                                f"[MCHOSE {vid:04X}:{pid:04X}] rep=0x{report_id:02X} "
                                f"attempt={attempt + 1} st={st} lvl={lvl} chg={chg} raw={preview}",
                                flush=True,
                            )
                        if st > state:
                            state, level, charging, flags = st, lvl, chg, flg
                    if state >= 0:
                        break
            finally:
                dev.close()

            if state < 0:
                continue

            dev_id = f"mchose_mouse_{pid:04x}"
            name = (c.get("product_string") or "").strip() or "MCHOSE mouse"
            if state == 1:
                pct = _clamp100(level)
                is_chg = charging != 0
                self._last_percents[dev_id] = pct
                return BatteryReading(
                    device_id=dev_id,
                    name=name,
                    status="ok",
                    percent=pct,
                    charging=is_chg,
                    full=(is_chg and pct == 100),
                    via="USB-кабель" if (flags == 0 and is_chg) else "2.4 ГГц донгл",
                )
            return BatteryReading(
                device_id=dev_id,
                name=name,
                status="asleep",
                percent=self._last_percents.get(dev_id),
                via="2.4 ГГц донгл",
            )
        return None

    def poll(self, debug: bool = False) -> list[BatteryReading]:
        _ensure_hid()
        readings: list[BatteryReading] = []
        claimed: set[tuple[int, int]] = set()

        # 1. All VID 0x5253 products (L7 / M7 / A7 / K7)
        pids_5253 = sorted({c.get("product_id", 0) for c in hid.enumerate(MCHOSE_MOUSE_VID)})
        for pid in pids_5253:
            res = self._poll_product(MCHOSE_MOUSE_VID, pid, debug=debug)
            if res is not None:
                readings.append(res)
                claimed.add((MCHOSE_MOUSE_VID, pid))

        # 2. Explicit Realtek ODM dongle PIDs on VID 0x3837
        for pid in MCHOSE_REALTEK_MOUSE_PIDS:
            if (MCHOSE_REALTEK_VID, pid) in claimed:
                continue
            res = self._poll_product(MCHOSE_REALTEK_VID, pid, debug=debug)
            if res is not None:
                readings.append(res)
                claimed.add((MCHOSE_REALTEK_VID, pid))

        # 3. MCHOSE A5 Ultra on Realtek VID 0x0BDA:0x4762 (only if product string matches)
        if (MCHOSE_A5_ULTRA_VID, MCHOSE_A5_ULTRA_PID) not in claimed:
            a5_colls = hid.enumerate(MCHOSE_A5_ULTRA_VID, MCHOSE_A5_ULTRA_PID)
            if a5_colls:
                product = (a5_colls[0].get("product_string") or "").strip().lower()
                if product in ("a5 ultra", "mchose a5 ultra"):
                    res = self._poll_product(MCHOSE_A5_ULTRA_VID, MCHOSE_A5_ULTRA_PID, debug=debug)
                    if res is not None:
                        readings.append(res)

        return readings


# ---- MCHOSE V9 PRO (2.4 GHz dongle: BLK + V9 Pro 2 MC + Turbo fallbacks) -----

# 1st-gen MCHOSE V9 / V9 PRO / S9 PRO / G9 PRO / X9 (BLK protocol)
MCHOSE_V9PRO_VID = 0x291D
MCHOSE_V9PRO_PID = 0x385D

# MCHOSE V9 Pro 2 (MC protocol)
MCHOSE_NEW_VID = 0x3837
MCHOSE_V9PRO2_PID = 0x6011

# MCHOSE V9 Turbo family (same bare BLK frame on VID 0x3837)
MCHOSE_V9TURBO_PIDS = (0x600A, 0x6009, 0x600D)

_BLK_REPORT_ID = 0x55
_BLK_CMD_BATTERY = 0x65
_BLK_STATE_DISCHARGE = 2
_BLK_STATE_CHARGING = 3
_BLK_STATE_FULL = 4
_BLK_STATE_SLEEP = 26  # 0x1A
_BLK_HEADSET_OFF = 0x0A

_MC_START = 0xAA
_MC_VERSION = 0x01
_MC_READ_BATTERY = 0x0B
_MC_NOTIFY_BATTERY = 0x22


def _open_rw_device(path: bytes, debug: bool = False, tag: str = "V9 RAW") -> Optional[_WinOverlappedHid | _HidApiWrapper]:
    """Open HID device read/write using Win32 overlapped I/O (strict timeouts)."""
    if sys.platform == "win32":
        try:
            dev = _WinOverlappedHid(path, read_only=False)
            if debug:
                print(
                    f"[{tag}] Open OK (Win32 overlapped, "
                    f"inLen={dev.in_len}, outLen={dev.out_len}, featLen={dev.feat_len})",
                    flush=True,
                )
            return dev
        except OSError as exc:
            if debug:
                print(f"[{tag}] Win32 open failed: {exc}; falling back to hidapi", flush=True)
    try:
        dev_api = _HidApiWrapper(path)
        if debug:
            print(f"[{tag}] Open OK (hidapi non-blocking)", flush=True)
        return dev_api
    except (OSError, IOError) as exc:
        if debug:
            print(f"[{tag}] hidapi open failed: {exc}", flush=True)
        return None


def _parse_blk_battery(r: list[int]) -> tuple[str, Optional[int], bool, bool]:
    """Returns (reply_kind, percent, charging, full).

    reply_kind is one of: "none", "off", "level".
    """
    if len(r) >= 2 and r[0] == _BLK_REPORT_ID and r[1] == _BLK_HEADSET_OFF:
        return "off", None, False, False
    if len(r) < 4 or r[0] != _BLK_REPORT_ID or r[1] != _BLK_CMD_BATTERY:
        return "none", None, False, False
    state = r[3]
    if state == _BLK_STATE_SLEEP:
        return "off", None, False, False
    if state not in (_BLK_STATE_DISCHARGE, _BLK_STATE_CHARGING, _BLK_STATE_FULL):
        return "none", None, False, False
    level = r[2]
    if level > 100:
        return "none", None, False, False
    charging = state == _BLK_STATE_CHARGING
    full = state == _BLK_STATE_FULL
    if full and level == 0:
        level = 100
    return "level", level, charging, full


def _parse_mc_battery(r: list[int]) -> tuple[str, Optional[int], bool]:
    """Parse MCHOSE V9 Pro 2 (MC protocol) battery reply or notification."""
    if len(r) < 9 or r[0] != _BLK_REPORT_ID:
        return "none", None, False
    f = r[1:]
    if f[0] != _MC_START or f[1] != _MC_VERSION or f[4] != 0x00:
        return "none", None, False
    is_reply = f[5] == 0x01 and f[6] == _MC_READ_BATTERY
    is_notify = f[5] == 0x04 and f[6] == _MC_NOTIFY_BATTERY
    if not (is_reply or is_notify):
        return "none", None, False

    length = f[3]  # sub-command + body
    if length < 3 or 6 + length >= len(f):
        return "none", None, False

    expected_chk = 0
    if f[2] == 1:
        expected_chk = f[2] ^ f[3] ^ f[4] ^ f[5]
        for i in range(length):
            expected_chk ^= f[6 + i]
    if f[6 + length] != expected_chk:
        return "none", None, False

    body = f[7:]
    if body[0] == 0:
        return "off", None, False
    percent = body[1] & 0x7F
    charging = (body[1] & 0x80) != 0
    if percent > 100:
        return "none", None, False
    return "level", percent, charging


class MchoseV9ProReader:
    """Queries MCHOSE V9 PRO battery level over its 2.4 GHz USB dongle."""

    def __init__(self, display_name: str = "MCHOSE V9 PRO") -> None:
        self.display_name = display_name
        self._last_percent: Optional[int] = None

    def _query_blk(self, path: bytes, debug: bool = False) -> tuple[str, Optional[int], bool, bool, bool]:
        """Returns (reply_kind, percent, charging, full, opened)."""
        _ensure_hid()
        if debug:
            print(f"[V9 RAW] Opening path: {path!r}", flush=True)
        dev = _open_rw_device(path, debug=debug, tag="V9 RAW")
        if dev is None:
            return "none", None, False, False, False

        req = bytes([_BLK_REPORT_ID, _BLK_CMD_BATTERY, 0x01]) + bytes(61)  # 64 bytes
        try:
            for attempt in range(2):
                label = f"[V9 RAW] Attempt {attempt + 1}/2"
                t0 = time.monotonic()
                if debug:
                    print(f"{label}: flushing queue...", flush=True)
                dev.flush()
                if debug:
                    print(f"{label}: flush done ({(time.monotonic() - t0) * 1000:.1f} ms)", flush=True)

                t_w = time.monotonic()
                if debug:
                    print(f"{label}: writing {req[:4].hex(' ').upper()}... (timeout 1000 ms)", flush=True)
                ok, info = dev.write(req, timeout_ms=1000)
                if debug:
                    print(
                        f"{label}: write {'OK' if ok else 'FAIL'} "
                        f"(info={info}, {(time.monotonic() - t_w) * 1000:.1f} ms)",
                        flush=True,
                    )
                if not ok:
                    return "none", None, False, False, True

                deadline = time.monotonic() + 1.5
                reads = 0
                while True:
                    left_ms = int((deadline - time.monotonic()) * 1000)
                    if left_ms <= 0:
                        if debug:
                            print(f"{label}: read timeout after {reads} packet(s)", flush=True)
                        break
                    t_r = time.monotonic()
                    resp = dev.read(64, left_ms)
                    elapsed_ms = (time.monotonic() - t_r) * 1000
                    if not resp:
                        if debug:
                            print(f"{label}: empty read / timeout ({elapsed_ms:.1f} ms)", flush=True)
                        break
                    reads += 1
                    if debug:
                        preview = " ".join(f"{b:02X}" for b in resp[:8])
                        print(f"{label}: read #{reads} ({len(resp)} bytes, {elapsed_ms:.1f} ms): {preview}", flush=True)
                    kind, pct, chg, full = _parse_blk_battery(resp)
                    if kind != "none":
                        if debug:
                            print(f"{label}: parsed -> kind={kind}, pct={pct}, chg={chg}, full={full}", flush=True)
                        return kind, pct, chg, full, True
        except (OSError, IOError) as exc:
            if debug:
                print(f"[V9 RAW] I/O error: {exc}", flush=True)
        finally:
            if debug:
                print("[V9 RAW] Closing handle", flush=True)
            dev.close()
        return "none", None, False, False, True

    def _query_mc(self, path: bytes, debug: bool = False) -> tuple[str, Optional[int], bool]:
        """Query V9 Pro 2 (3837:6011) via M HUB MC protocol."""
        _ensure_hid()
        if debug:
            print(f"[V9 RAW MC] Opening path: {path!r}", flush=True)
        dev = _open_rw_device(path, debug=debug, tag="V9 RAW MC")
        if dev is None:
            return "none", None, False

        # [55][AA 01 00 01 00 01 0B 00 ...] padded to 64 bytes
        req = bytes([_BLK_REPORT_ID, _MC_START, _MC_VERSION, 0x00, 0x01, 0x00, 0x01, _MC_READ_BATTERY, 0x00])
        req += bytes(64 - len(req))
        try:
            dev.flush()
            ok, info = dev.write(req, timeout_ms=1000)
            if debug:
                print(f"[V9 RAW MC] write {'OK' if ok else 'FAIL'} (info={info})", flush=True)
            if not ok:
                return "none", None, False
            deadline = time.monotonic() + 1.5
            while True:
                left_ms = int((deadline - time.monotonic()) * 1000)
                if left_ms <= 0:
                    if debug:
                        print("[V9 RAW MC] read timeout", flush=True)
                    break
                resp = dev.read(64, left_ms)
                if not resp:
                    if debug:
                        print("[V9 RAW MC] empty read / timeout", flush=True)
                    break
                if debug:
                    print(f"[V9 RAW MC] {' '.join(f'{b:02X}' for b in resp[:12])}", flush=True)
                kind, pct, chg = _parse_mc_battery(resp)
                if kind != "none":
                    return kind, pct, chg
        except (OSError, IOError) as exc:
            if debug:
                print(f"[V9 RAW MC] I/O error: {exc}", flush=True)
        finally:
            dev.close()
        return "none", None, False

    def poll(self, debug: bool = False) -> BatteryReading:
        _ensure_hid()

        # 1. Primary: MCHOSE V9 PRO 1st-gen (291D:385D, BLK on FF90:0001)
        if debug:
            print(f"[V9 RAW] Enumerating VID=0x{MCHOSE_V9PRO_VID:04X} PID=0x{MCHOSE_V9PRO_PID:04X}...", flush=True)
        colls = [
            c
            for c in hid.enumerate(MCHOSE_V9PRO_VID, MCHOSE_V9PRO_PID)
            if c.get("usage_page") == 0xFF90 and c.get("usage") == 0x0001
        ]
        if debug:
            print(f"[V9 RAW] Matched {len(colls)} FF90:0001 collection(s)", flush=True)
        for idx, c in enumerate(colls):
            if debug:
                print(f"[V9 RAW] Querying collection #{idx} (iface={c.get('interface_number')})", flush=True)
            kind, pct, chg, full, opened = self._query_blk(c["path"], debug=debug)
            if not opened:
                continue
            if kind == "level":
                self._last_percent = pct
                return BatteryReading(
                    device_id="mchose_v9_pro",
                    name=self.display_name,
                    status="ok",
                    percent=pct,
                    charging=chg,
                    full=full,
                    via="2.4 ГГц донгл",
                )
            # Dongle is present, headset is off/asleep or skipped this poll.
            return BatteryReading(
                device_id="mchose_v9_pro",
                name=self.display_name,
                status="asleep",
                percent=self._last_percent,
                via="2.4 ГГц донгл",
            )

        # 2. Fallback: MCHOSE V9 Pro 2 (3837:6011, MC protocol on FF07:0222)
        mc_colls = [
            c
            for c in hid.enumerate(MCHOSE_NEW_VID, MCHOSE_V9PRO2_PID)
            if c.get("usage_page") == 0xFF07 and c.get("usage") == 0x0222
        ]
        for c in mc_colls:
            kind, pct, chg = self._query_mc(c["path"], debug=debug)
            mc_name = (c.get("product_string") or "").strip() or "MCHOSE V9 Pro 2"
            if kind == "level":
                self._last_percent = pct
                return BatteryReading(
                    device_id="mchose_v9_pro_2",
                    name=mc_name,
                    status="ok",
                    percent=pct,
                    charging=chg,
                    full=(pct == 100 and chg),
                    via="2.4 ГГц донгл",
                )
            if kind == "off":
                return BatteryReading(
                    device_id="mchose_v9_pro_2",
                    name=mc_name,
                    status="asleep",
                    percent=self._last_percent,
                    via="2.4 ГГц донгл",
                )

        # 3. Fallback: MCHOSE V9 Turbo / Turbo+ (3837:6009/600A/600D, BLK on FF90/FF82:0001)
        for pid in MCHOSE_V9TURBO_PIDS:
            turbo_colls = [
                c
                for c in hid.enumerate(MCHOSE_NEW_VID, pid)
                if c.get("usage_page") in (0xFF90, 0xFF82) and c.get("usage") == 0x0001
            ]
            default_name = "MCHOSE V9 Turbo+" if pid == 0x600A else "MCHOSE V9 Turbo"
            for c in turbo_colls:
                kind, pct, chg, full, opened = self._query_blk(c["path"], debug=debug)
                if not opened:
                    continue
                turbo_name = (c.get("product_string") or "").strip() or default_name
                if kind == "level":
                    self._last_percent = pct
                    return BatteryReading(
                        device_id=f"mchose_v9_turbo_{pid:04x}",
                        name=turbo_name,
                        status="ok",
                        percent=pct,
                        charging=chg,
                        full=full,
                        via="2.4 ГГц донгл",
                    )
                if kind == "off":
                    return BatteryReading(
                        device_id=f"mchose_v9_turbo_{pid:04x}",
                        name=turbo_name,
                        status="asleep",
                        percent=self._last_percent,
                        via="2.4 ГГц донгл",
                    )

        return BatteryReading(
            device_id="mchose_v9_pro",
            name=self.display_name,
            status="disconnected",
        )


def dump_matching_hid() -> None:
    """Print all HID interfaces matching Attack Shark (1D57) and MCHOSE (291D/3837/5253/0BDA:4762)."""
    _ensure_hid()
    print("=== HID-діагностика (VID 1D57, 291D, 3837, 5253, 0BDA:4762) ===")
    found = False
    for vid in (XENTA_VID, MCHOSE_V9PRO_VID, MCHOSE_NEW_VID, MCHOSE_MOUSE_VID):
        for c in hid.enumerate(vid):
            found = True
            print(
                f"VID=0x{c['vendor_id']:04X} PID=0x{c['product_id']:04X} "
                f"page=0x{c['usage_page']:04X} usage=0x{c['usage']:04X} "
                f"iface={c.get('interface_number')} "
                f"product={c.get('product_string')!r}"
            )
    for c in hid.enumerate(MCHOSE_A5_ULTRA_VID, MCHOSE_A5_ULTRA_PID):
        found = True
        print(
            f"VID=0x{c['vendor_id']:04X} PID=0x{c['product_id']:04X} "
            f"page=0x{c['usage_page']:04X} usage=0x{c['usage']:04X} "
            f"iface={c.get('interface_number')} "
            f"product={c.get('product_string')!r}"
        )
    if not found:
        print("Не знайдено жодного пристрою з VID 0x1D57, 0x291D, 0x3837, 0x5253 або 0x0BDA:0x4762.")
