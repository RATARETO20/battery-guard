@echo off
chcp 65001 >nul
pyinstaller --noconsole --onefile --clean ^
  --name BatteryGuard ^
  --hidden-import=hid ^
  --hidden-import=pystray._win32 ^
  --collect-binaries=hidapi ^
  --collect-all=winotify ^
  battery_guard.py
echo.
echo Готово! Шукай файл dist\BatteryGuard.exe
pause
