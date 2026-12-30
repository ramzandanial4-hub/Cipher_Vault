#!/usr/bin/env bash
# Linux / macOS: installs (first run only) and starts the website.
set -e
cd "$(dirname "$0")"
[ -d venv ] || python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
venv/bin/python manage.py migrate
echo "Open http://127.0.0.1:8000 in your browser"
venv/bin/python manage.py runserver 127.0.0.1:8000
