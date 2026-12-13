@echo off
REM Bấm đúp để mở giao diện Web của AI Agent (Windows Host)
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo [*] Lan dau chay: tao moi truong Python .venv ...
  py -3 -m venv .venv || (echo Khong tim thay Python. Cai Python 3.10+ tu python.org & pause & exit /b 1)
  ".venv\Scripts\python.exe" -m pip install --upgrade pip
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
)
echo [*] Mo trinh duyet: http://127.0.0.1:8000
start "" http://127.0.0.1:8000
".venv\Scripts\python.exe" -m uvicorn demo.app:app --host 127.0.0.1 --port 8000
pause
