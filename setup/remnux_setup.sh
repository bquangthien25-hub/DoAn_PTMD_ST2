#!/usr/bin/env bash
# remnux_setup.sh - Cài môi trường Python cho Agent trên máy ảo REMnux (mạng Host-Only).
# Dùng: bash setup/remnux_setup.sh 192.168.56.1
set -euo pipefail
HOST_IP="${1:-192.168.56.1}"
cd "$(dirname "$0")/.."

python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

[ -f .env ] || sed "s#192.168.56.1#${HOST_IP}#" .env.example > .env

echo "== Công cụ có sẵn trên REMnux =="
for t in upx floss yara capa diec; do printf "%-6s: " "$t"; command -v "$t" || echo "(không có)"; done

echo "== Kiểm tra kết nối Ollama trên Windows Host =="
curl -s --max-time 5 "http://${HOST_IP}:11434/api/tags" | python3 -m json.tool || \
  echo "!! Không kết nối được. Kiểm tra OLLAMA_HOST, firewall và card VMnet1 (Host-Only)."

echo "== Kiểm tra cách ly mạng (REMnux KHÔNG nên ra Internet khi phân tích) =="
if curl -s --max-time 3 https://example.com >/dev/null; then
  echo "!! Cảnh báo: VM đang ra Internet được. Chỉ bật mạng NAT khi tải mẫu, sau đó chuyển về Host-Only."
else
  echo "OK: không ra Internet."
fi
