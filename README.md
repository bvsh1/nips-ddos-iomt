# NIPS DDoS IoMT

Sistema de Detección y Prevención de Intrusiones de Red (NIPS) orientado a ataques DDoS en entornos IoMT (Internet of Medical Things). Combina captura de flujos en tiempo real con **NFStream**, inferencia **Machine Learning** (binaria y multiclase) expuesta mediante **FastAPI**, mitigación automática con cuarentena temporal (TTL) y una consola SOC web.

## Arquitectura

```text
Tráfico de red (NFStream)
        │
        ▼
src/extractor/live_extractor.py  ──►  src/extractor/feature_mapper.py
        │
        ▼
src/inference/api.py (FastAPI :8000)
   ├── Modelos: mejor_binaria.joblib + mejor_multiclase.joblib
   └── src/mitigation/mitigation_engine.py
           ├── Firewall / cuarentena TTL (logs/active_quarantine.json)
           └── Auditoría JSONL (logs/mitigation_audit.jsonl)
        │
        ▼
app/ (Consola SOC Web :8080 vía scripts/start_app.sh o Nginx)
```

## Estructura del proyecto

```text
nips-ddos-iomt/
├── app/                     # Consola SOC web (HTML/CSS/JS)
├── config/
│   ├── settings.yaml        # Modo, interfaz, umbrales, TTL y rutas de modelos
│   └── allowlist.json       # IPs y subredes protegidas contra bloqueo
├── data/processed/          # Lista de variables esperadas (variables.json)
├── deploy/                  # Unidades systemd (nips-api.service, nips-sensor.service)
├── docker/                  # Dockerfile.api, nginx.conf
├── docker-compose.yml       # Servicios api (:8000) y web (:8080)
├── logs/                    # Estado de cuarentena y registro de auditoría
├── models/                  # Modelos serializados (.joblib)
├── scripts/
│   ├── start_app.sh         # Inicia la API FastAPI y la consola web en local
│   └── debug_live_attack.py # Utilidad de depuración
├── src/
│   ├── calibration/         # Calibración de dominio y monitoreo de drift
│   ├── dashboard/           # Dashboard alternativo servido en /dashboard
│   ├── extractor/           # Captura NFStream y mapeo de características
│   ├── inference/           # API FastAPI y esquemas Pydantic
│   └── mitigation/          # Motor de decisión, driver de firewall y gestión TTL
└── tests/                   # Suite de pruebas con pytest
```

## Requisitos

- Python 3.12+ (entorno virtual en `venv/`)
- Docker y Docker Compose (opcional, para despliegue en contenedores)
- Permisos de captura de red si se ejecuta el sensor en vivo (`live_extractor.py`)

## Instalación local

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Configuración

### `config/settings.yaml`

| Sección | Clave | Valor por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `system` | `mode` | `"shadow"` | `"shadow"` (dry-run) o `"active"` (bloqueo real) |
| `system` | `interface` | `"enp1s0"` | Interfaz de red a monitorear |
| `system` | `window_seconds` | `2` | Ventana de observación en segundos |
| `mitigation` | `prob_alert_threshold` | `0.70` | Umbral mínimo de probabilidad para alerta |
| `mitigation` | `prob_block_threshold` | `0.90` | Umbral mínimo de probabilidad para bloqueo |
| `mitigation` | `consecutive_flows_required` | `3` | Flujos consecutivos requeridos antes de bloquear |
| `mitigation` | `recurrence_window_seconds` | `5` | Ventana de recurrencia en segundos |
| `mitigation` | `default_ttl_minutes` | `30` | Duración de la cuarentena por defecto |
| `mitigation` | `max_ipset_entries` | `10000` | Límite de entradas en `ipset` |
| `model` | `binary_model_path` | `"models/mejor_binaria.joblib"` | Ruta al modelo binario |
| `model` | `multiclass_model_path` | `"models/mejor_multiclase.joblib"` | Ruta al modelo multiclase |
| `model` | `variables_path` | `"data/processed/variables.json"` | Variables de entrada esperadas |

### `config/allowlist.json`

Define las direcciones `ips` y subredes `cidrs` protegidas que nunca deben ser bloqueadas automáticamente.

## Uso

### 1. Inicio rápido local (API + Consola Web)

```bash
./scripts/start_app.sh
```

- API FastAPI: `http://127.0.0.1:8000` (configurable con `API_PORT`)
- Consola SOC: `http://localhost:8080` (configurable como primer argumento, ej. `./scripts/start_app.sh 3000`)
- Al presionar `Ctrl+C`, se detienen ambos procesos automáticamente.

### 2. Con Docker Compose

```bash
docker compose up -d --build
```

- `nips-api`: FastAPI en `http://localhost:8000` (monta `./config`, `./models` en solo lectura y `./logs`).
- `nips-web`: Nginx en `http://localhost:8080`, sirve `app/` y hace proxy de `/health`, `/predict`, `/quarantine` y `/audit` hacia `api:8000`.

### 3. Sensor de red en vivo

```bash
PYTHONPATH=. venv/bin/python src/extractor/live_extractor.py
```

Para despliegue con `systemd`, los archivos de servicio están en `deploy/nips-api.service` y `deploy/nips-sensor.service` (asumen instalación en `/opt/nips-ddos-iomt`).

## Endpoints de la API

| Método | Ruta | Descripción |
| :--- | :--- | :--- |
| `GET` | `/health` | Estado de la API, modo, backend de firewall, modelos y umbral |
| `POST` | `/predict` | Clasifica un flujo individual y devuelve tipo de ataque y top de variables |
| `POST` | `/predict/batch` | Clasifica un lote de flujos |
| `GET` | `/quarantine` | Lista las IPs actualmente en cuarentena activa |
| `DELETE` | `/quarantine/{ip}` | Libera manualmente una IP de cuarentena |
| `GET` | `/audit?limit=20` | Devuelve las últimas decisiones registradas en `logs/mitigation_audit.jsonl` |
| `GET` | `/dashboard` | Sirve el dashboard minimalista de `src/dashboard/index.html` |

### Etiquetas multiclase

- `0`: `Benigno`
- `1`: `DDoS-ICMP`
- `2`: `DDoS-UDP`
- `3`: `DDoS-SYN`
- `4`: `DoS-ICMP/Recon`

## Pruebas

```bash
pytest
```

Las pruebas cubren la API (`tests/test_api.py`), el extractor (`tests/test_extractor.py`), el firewall/TTL (`tests/test_firewall_ttl.py`) y el motor de mitigación (`tests/test_mitigation.py`).
