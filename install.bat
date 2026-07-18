@echo off
REM BlakTrix Pro v3 - Windows Installer
echo [*] Installing BlakTrix Pro v3...
python -m venv venv
call venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt
echo [+] Installation complete!
echo [*] Starting server...
python app.py

