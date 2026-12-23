#!/bin/bash
set -e
python3 -m pip install -r requirements.txt
python3 -m PyInstaller --noconfirm --clean --windowed --name CryptoShield --paths src src/cryptoshield/main.py
echo "Build output: dist/CryptoShield.app"
