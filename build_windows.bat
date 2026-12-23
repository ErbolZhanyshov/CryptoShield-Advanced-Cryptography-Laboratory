@echo off
chcp 65001 >nul
cd /d "%~dp0"
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
py -m PyInstaller --noconfirm --clean --onefile --windowed --name CryptoShield --paths src src\cryptoshield\main.py
echo.
echo EXE output: dist\CryptoShield.exe
pause
