@echo off
py -m PyInstaller --noconsole --onefile --clean --name BatteryGuard --hidden-import=hid --hidden-import=pystray._win32 --collect-binaries=hidapi --collect-all=winotify battery_guard.py
echo.
echo Done! Output: dist\BatteryGuard.exe
pause
