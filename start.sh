#!/bin/sh
set -eu

PORT="${PORT:-8501}"
ADDRESS="${HOST:-0.0.0.0}"
MAX_UPLOAD_MB="${IOCULUS_MAX_UPLOAD_MB:-25}"
case "$MAX_UPLOAD_MB" in
  ''|*[!0-9]*) MAX_UPLOAD_MB=25 ;;
esac
if [ "$MAX_UPLOAD_MB" -lt 1 ]; then
  MAX_UPLOAD_MB=1
elif [ "$MAX_UPLOAD_MB" -gt 200 ]; then
  MAX_UPLOAD_MB=200
fi

PYTHON="${PYTHON:-}"
if [ -z "$PYTHON" ]; then
  if [ -x ".venv/bin/python" ]; then
    PYTHON=".venv/bin/python"
  elif [ -x ".venv/bin/python3" ]; then
    PYTHON=".venv/bin/python3"
  elif command -v python >/dev/null 2>&1; then
    PYTHON="python"
  else
    PYTHON="python3"
  fi
fi

exec "$PYTHON" -m streamlit run app.py \
  --server.address="$ADDRESS" \
  --server.port="$PORT" \
  --server.maxUploadSize="$MAX_UPLOAD_MB" \
  --server.maxMessageSize="$MAX_UPLOAD_MB" \
  --server.headless=true \
  --server.fileWatcherType=none
