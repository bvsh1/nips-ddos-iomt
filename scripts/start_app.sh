#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WEB_PORT="${1:-8080}"
API_PORT="${API_PORT:-8000}"

UVICORN_BIN="${ROOT_DIR}/venv/bin/uvicorn"
if [[ ! -x "${UVICORN_BIN}" ]]; then
  UVICORN_BIN="uvicorn"
fi

PYTHON_BIN="${ROOT_DIR}/venv/bin/python3"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

API_PID=""
cleanup() {
  if [[ -n "${API_PID}" ]] && kill -0 "${API_PID}" 2>/dev/null; then
    echo ""
    echo "Deteniendo API (PID ${API_PID})..."
    kill "${API_PID}" 2>/dev/null || true
    wait "${API_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

cd "${ROOT_DIR}"

echo "Iniciando API FastAPI en http://127.0.0.1:${API_PORT}..."
PYTHONPATH="${ROOT_DIR}" "${UVICORN_BIN}" src.inference.api:app --host 127.0.0.1 --port "${API_PORT}" &
API_PID=$!

echo "Iniciando NIPS DDoS IoMT Web UI en http://localhost:${WEB_PORT}"
"${PYTHON_BIN}" -m http.server "${WEB_PORT}" --directory "${ROOT_DIR}/app"
