@echo off
REM Windows: installs (first run only) and starts the website.
cd /d "%~dp0"
if not exist venv\Scripts\python.exe python -m venv venv
if errorlevel 1 goto failed
venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto failed
venv\Scripts\python.exe manage.py migrate
if errorlevel 1 goto failed
echo Open http://127.0.0.1:8000 in your browser
venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000
:failed
pause
