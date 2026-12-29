@echo off
cd /d "%~dp0"
if exist "target\release\usb_fortress.exe" (
    start "" "target\release\usb_fortress.exe"
) else if exist "usb_fortress.exe" (
    start "" "usb_fortress.exe"
) else (
    echo Compilation du binaire natif Release en cours...
    cargo build --release
    start "" "target\release\usb_fortress.exe"
)
