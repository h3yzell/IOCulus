#!/bin/sh
set -eu

PORT="${PORT:-8501}"
ADDRESS="${HOST:-0.0.0.0}"
MAX_UPLOAD_MB="${IOCULUS_MAX_UPLOAD_MB:-25}"

PYTHON="${PYTHON:-}"
if [ -z "$PYTHON" ]; then
  if command -v python >/dev/null 2>&1; then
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
