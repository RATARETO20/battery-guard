"""Battery Guard — легковажна фонова утиліта для Windows (системний трей + winotify).

Слідкує за зарядом:
  - Миші Attack Shark / Xenta (2.4 ГГц донгл або кабель, VID 0x1D57)
  - Миші MCHOSE L7 / M7 / A7 / K7 / A5 Ultra (VID 0x5253 / 0x3837 / 0x0BDA:0x4762)
  - Навушники MCHOSE V9 PRO / V9 Pro 2 / V9 Turbo (VID 0x291D / 0x3837)

Надсилає сповіщення з коротким звуком при падінні заряду до 15%, 10% і 5%
(1 раз на кожен поріг, стан скидається при зарядці вище 15%).

Запуск у режимі діагностики (з консоллю):
  python battery_guard.py --debug
"""

from __future__ import annotations

import argparse
import ctypes
import sys
import threading
from typing import Optional

from PIL import Image, ImageDraw
import pystray
from winotify import Notification, audio

try:
    import winsound
except ImportError:
    winsound = None  # type: ignore[assignment]

from battery_providers import (
    AjazzReader,
    AttackSharkR1Monitor,
    BatteryReading,
    MchoseMouseReader,
    MchoseV9ProReader,
    dump_matching_hid,
)


APP_NAME = "Battery Guard"
POLL_INTERVAL_SEC = 60
THRESHOLDS = [15, 10, 5]  # від більшого до меншого
RESET_ABOVE = 15          # скидаємо пороги, коли заряд > 15%


# ---- Захист від запуску двох копій одночасно --------------------------------

_SINGLE_INSTANCE_MUTEX = None


def acquire_single_instance() -> bool:
    """Повертає True, якщо це єдиний запущений екземпляр Battery Guard."""
    global _SINGLE_INSTANCE_MUTEX
    if sys.platform != "win32":
        return True
    ERROR_ALREADY_EXISTS = 183
    mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\BatteryGuardSingletonMutex")
    if ctypes.windll.kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
        return False
    _SINGLE_INSTANCE_MUTEX = mutex
    return True


# ---- Логіка сповіщень і cooldown --------------------------------------------

def send_alert(device_name: str, percent: int, sound_enabled: bool = True) -> None:
    """Надсилає Windows toast-сповіщення поверх ігор + короткий системний звук."""
    toast = Notification(
        app_id=APP_NAME,
        title=f"Низький заряд: {device_name}",
        msg=f"Залишилось {percent}% заряду! Пора підключити зарядку.",
        duration="short",
    )
    if sound_enabled:
        toast.set_audio(audio.Default, loop=False)
    try:
        toast.show()
    except Exception:
        pass

    # Додатковий короткий звук через winsound — чути навіть якщо CS2 у Fullscreen Exclusive
    # і Windows приховав візуальний банер.
    if sound_enabled and winsound is not None:
        try:
            sound_flag = winsound.MB_ICONEXCLAMATION if percent > 5 else winsound.MB_ICONHAND
            winsound.MessageBeep(sound_flag)
        except Exception:
            pass


class AlertTracker:
    """Стежить, щоб кожен поріг (15%, 10%, 5%) спрацював рівно 1 раз."""

    def __init__(self, thresholds: list[int], reset_above: int = 15) -> None:
        self._thresholds = sorted(thresholds, reverse=True)
        self._reset_above = reset_above
        self._triggered: dict[str, set[int]] = {}

    def check(self, reading: BatteryReading) -> Optional[int]:
        """Повертає поріг для сповіщення або None (якщо сповіщати не треба)."""
        if reading.status != "ok" or reading.percent is None:
            return None

        pct = reading.percent
        dev_set = self._triggered.setdefault(reading.device_id, set())

        # Скидаємо стан при зарядці / рівні вище 15%.
        if pct > self._reset_above:
            dev_set.clear()
            return None

        # Не спамимо, поки пристрій стоїть на кабелі/заряджається.
        if reading.charging or reading.full:
            return None

        crossed = [t for t in self._thresholds if pct <= t and t not in dev_set]
        if not crossed:
            return None

        # Позначаємо всі перетнуті пороги як показані (важливо для Attack Shark R1,
        # який звітує кроком по 10%: 20% -> 10% покаже 1 сповіщення для 10%, без дублю).
        dev_set.update(crossed)
        return min(crossed)


# ---- Генерація іконки батареї для системного трею ---------------------------

def create_tray_icon(
    min_percent: Optional[int] = None,
    any_charging: bool = False,
) -> Image.Image:
    """Малює чітку іконку батареї 64x64 без зовнішніх файлів."""
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Колір індикатора залежно від мінімального заряду.
    if min_percent is None:
        fill_color = (140, 145, 155, 255)   # сірий — не підключено / очікування
    elif any_charging:
        fill_color = (56, 189, 248, 255)    # блакитний — заряджається
    elif min_percent <= 15:
        fill_color = (239, 68, 68, 255)     # червоний — критично
    elif min_percent <= 30:
        fill_color = (245, 158, 11, 255)    # жовтий — увага
    else:
        fill_color = (34, 197, 94, 255)     # зелений — норма

    # Корпус батареї (горизонтальна орієнтація).
    border_color = (235, 240, 245, 255)
    body = (6, 16, 52, 48)
    draw.rounded_rectangle(body, radius=6, outline=border_color, width=4, fill=(24, 28, 36, 230))
    # Полюс батареї справа.
    draw.rounded_rectangle((52, 24, 59, 40), radius=2, fill=border_color)

    # Рівень заповнення.
    if min_percent is not None:
        pct = max(0, min(100, min_percent))
        inner_left = 12
        inner_top = 22
        inner_right = 46
        inner_bottom = 42
        max_w = inner_right - inner_left
        fill_w = max(3, int(round(max_w * (pct / 100.0)))) if pct > 0 else 0
        if fill_w > 0:
            draw.rounded_rectangle(
                (inner_left, inner_top, inner_left + fill_w, inner_bottom),
                radius=3,
                fill=fill_color,
            )

    return img


# ---- Головний клас застосунку -----------------------------------------------

class BatteryGuardApp:
    def __init__(self) -> None:
        self._mouse_monitor = AttackSharkR1Monitor("Attack Shark R1")
        self._mchose_mouse_reader = MchoseMouseReader()
        self._headset_reader = MchoseV9ProReader("MCHOSE V9 PRO")
        self._ajazz_reader = AjazzReader()
        self._alerts = AlertTracker(THRESHOLDS, reset_above=RESET_ABOVE)

        self._lock = threading.Lock()
        self._connected_readings: list[BatteryReading] = []
        self._last_menu_signature: Optional[tuple[tuple[str, str, str], ...]] = None
        self._sound_enabled = True

        self._stop_flag = False
        self._wake_event = threading.Event()
        self._worker: Optional[threading.Thread] = None
        self._icon: Optional[pystray.Icon] = None

    def _build_menu(self) -> pystray.Menu:
        with self._lock:
            readings = list(self._connected_readings)

        items: list = [
            pystray.MenuItem(APP_NAME, None, enabled=False),
            pystray.Menu.SEPARATOR,
        ]
        if readings:
            for r in readings:
                label = f"{r.name}: {r.format_short()}"
                items.append(pystray.MenuItem(label, None, enabled=False))
        else:
            items.append(pystray.MenuItem("Немає підключених пристроїв", None, enabled=False))

        items.extend([
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Оновити зараз", self._on_refresh),
            pystray.MenuItem(
                "Звук сповіщень",
                self._on_toggle_sound,
                checked=lambda _item: self._sound_enabled,
            ),
            pystray.MenuItem("Тестове сповіщення", self._on_test_alert),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Вихід", self._on_exit),
        ])
        return pystray.Menu(*items)

    def _on_refresh(self, _icon=None, _item=None) -> None:
        self._wake_event.set()

    def _on_toggle_sound(self, _icon=None, _item=None) -> None:
        with self._lock:
            self._sound_enabled = not self._sound_enabled

    def _on_test_alert(self, _icon=None, _item=None) -> None:
        with self._lock:
            sound = self._sound_enabled
        send_alert("Тест Battery Guard", 15, sound_enabled=sound)

    def _on_exit(self, icon: pystray.Icon, _item=None) -> None:
        self._stop_flag = True
        self._wake_event.set()
        icon.stop()

    def _update_tray(self, connected: list[BatteryReading]) -> None:
        if self._icon is None:
            return

        levels = [
            r.percent
            for r in connected
            if r.percent is not None and r.status in ("ok", "asleep")
        ]
        min_pct = min(levels) if levels else None
        any_charging = any(r.charging for r in connected if r.status == "ok")

        if connected:
            lines = [APP_NAME] + [f"{r.name}: {r.format_short()}" for r in connected]
            tooltip = "\n".join(lines)
        else:
            tooltip = f"{APP_NAME}\nНемає підключених пристроїв"

        # Windows обмежує tooltip трею 127 символами.
        self._icon.title = tooltip[:127]
        self._icon.icon = create_tray_icon(min_pct, any_charging=any_charging)

        signature = tuple((r.device_id, r.name, r.format_short()) for r in connected)
        if signature != self._last_menu_signature:
            self._last_menu_signature = signature
            try:
                self._icon.menu = self._build_menu()
                self._icon.update_menu()
            except Exception:
                pass

    def _poll_once(self) -> None:
        readings: list[BatteryReading] = []

        try:
            readings.append(self._mouse_monitor.poll())
        except Exception as exc:
            readings.append(BatteryReading("attack_shark_r1", "Attack Shark R1", "error", detail=str(exc)))

        try:
            readings.extend(self._mchose_mouse_reader.poll())
        except Exception as exc:
            readings.append(BatteryReading("mchose_mice", "MCHOSE миша", "error", detail=str(exc)))

        try:
            readings.append(self._headset_reader.poll())
        except Exception as exc:
            readings.append(BatteryReading("mchose_v9_pro", "MCHOSE V9 PRO", "error", detail=str(exc)))

        try:
            readings.extend(self._ajazz_reader.poll())
        except Exception as exc:
            readings.append(BatteryReading("ajazz_devices", "Ajazz", "error", detail=str(exc)))

        connected = [r for r in readings if r.status != "disconnected"]

        with self._lock:
            self._connected_readings = connected
            sound = self._sound_enabled

        for reading in connected:
            triggered_threshold = self._alerts.check(reading)
            if triggered_threshold is not None and reading.percent is not None:
                send_alert(reading.name, reading.percent, sound_enabled=sound)

        self._update_tray(connected)

    def _worker_loop(self) -> None:
        while not self._stop_flag:
            self._poll_once()
            self._wake_event.wait(POLL_INTERVAL_SEC)
            self._wake_event.clear()
        self._mouse_monitor.close()

    def _setup(self, icon: pystray.Icon) -> None:
        icon.visible = True
        self._worker = threading.Thread(target=self._worker_loop, name="BatteryPollWorker", daemon=True)
        self._worker.start()

    def run(self) -> None:
        self._icon = pystray.Icon(
            "battery_guard",
            create_tray_icon(None),
            f"{APP_NAME} — ініціалізація...",
            self._build_menu(),
        )
        self._icon.run(setup=self._setup)
        self._stop_flag = True
        self._wake_event.set()
        if self._worker is not None:
            self._worker.join(timeout=2.0)
        self._mouse_monitor.close()


def run_debug() -> None:
    """Консольний режим для перевірки VID/PID та реального зчитування заряду."""
    dump_matching_hid()
    print("\n=== Зчитування заряду ===")
    mouse_mon = AttackSharkR1Monitor("Attack Shark R1")
    mchose_mice = MchoseMouseReader()
    headset_reader = MchoseV9ProReader("MCHOSE V9 PRO")
    ajazz_reader = AjazzReader()
    try:
        mouse = mouse_mon.poll(debug=True)
        print(f"{mouse.name:20s}: {mouse.format_short()} (status={mouse.status}, via={mouse.via})")
        for m in mchose_mice.poll(debug=True):
            print(f"{m.name:20s}: {m.format_short()} (status={m.status}, via={m.via})")
        headset = headset_reader.poll(debug=True)
        print(f"{headset.name:20s}: {headset.format_short()} (status={headset.status}, via={headset.via})")
        for a in ajazz_reader.poll(debug=True):
            print(f"{a.name:20s}: {a.format_short()} (status={a.status}, via={a.via})")
    finally:
        mouse_mon.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Battery Guard — моніторинг заряду миші та навушників")
    parser.add_argument("--debug", action="store_true", help="Вивести HID-діагностику та заряд у консоль")
    args = parser.parse_args()

    if args.debug:
        run_debug()
        return

    if not acquire_single_instance():
        return

    BatteryGuardApp().run()


if __name__ == "__main__":
    main()
