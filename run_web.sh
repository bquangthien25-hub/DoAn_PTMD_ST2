#!/usr/bin/env bash
# Mở giao diện Web trên REMnux. Truy cập từ Windows Host: http://<IP-REMnux>:8000
cd "$(dirname "$0")"
[ -d .venv ] || bash setup/remnux_setup.sh
. .venv/bin/activate
python -m uvicorn demo.app:app --host 0.0.0.0 --port 8000
