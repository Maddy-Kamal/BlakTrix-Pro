#!/bin/bash
# BlakTrix Pro v3 - Linux/macOS Installer
echo "[*] Installing BlakTrix Pro v3..."
python3 -m venv venv 2>/dev/null || python -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
echo "[+] Installation complete!"
echo "[*] Starting server..."
python3 app.py

