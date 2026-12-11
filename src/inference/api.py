import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Tuple
import joblib
import numpy as np
import pandas as pd
import yaml
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from src.inference.schemas import (
    BatchInferenceRequest,
    BatchInferenceResponse,
    FeatureContribution,
    FlowInferenceRequest,
    FlowInferenceResponse,
)
from src.mitigation.mitigation_engine import MitigationEngine

MULTICLASS_LABELS = {
    "0": "Benigno",
    "1": "DDoS-ICMP",
    "2": "DDoS-UDP",
    "3": "DDoS-SYN",
    "4": "DoS-ICMP/Recon",
}


def load_config(config_path: str = "config/settings.yaml") -> dict:
    with open(config_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def unpack_artifact(path_str: str) -> Tuple[Any, List[str], List[Any]]:
    path = Path(path_str)
    if not path.exists():
        raise FileNotFoundError(f"Artefacto no encontrado: {path_str}")
    raw = joblib.load(path)
    if isinstance(raw, dict):
        model = raw.get("modelo") or raw.get("model")
        features = list(raw.get("variables") or raw.get("features") or [])
        classes = list(raw.get("clases") or [])
        return model, features, classes
    return raw, [], []


def extract_lgbm_booster(estimator: Any) -> Any:
    if hasattr(estimator, "named_steps"):
        last_step = estimator.named_steps[list(estimator.named_steps.keys())[-1]]
        return getattr(last_step, "booster_", None)
    return getattr(estimator, "booster_", None)


class InferenceState:
    cfg: dict = {}
    binary_model: Any = None
    binary_booster: Any = None
    multiclass_model: Any = None
    multiclass_classes: List[Any] = []
    feature_names: List[str] = []
    alert_threshold: float = 0.70
    engine: MitigationEngine | None = None


state = InferenceState()


@asynccontextmanager
async def lifespan(app: FastAPI):
    state.cfg = load_config()
    state.alert_threshold = float(state.cfg["mitigation"]["prob_alert_threshold"])

    bin_path = state.cfg["model"]["binary_model_path"]
    state.binary_model, state.feature_names, _ = unpack_artifact(bin_path)
    state.binary_booster = extract_lgbm_booster(state.binary_model)

    multi_path = state.cfg["model"].get("multiclass_model_path", "")
    if multi_path and Path(multi_path).exists():
        state.multiclass_model, _, state.multiclass_classes = unpack_artifact(multi_path)

    state.engine = MitigationEngine()
    yield


app = FastAPI(
    title="NIPS DDoS IoMT - API de Inferencia y Mitigación",
    version="2.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def compute_top_contributors(X_df: pd.DataFrame, top_k: int = 3) -> List[FeatureContribution]:
    if state.binary_booster is None:
        return []
    try:
        contribs = state.binary_booster.predict(X_df, pred_contrib=True)[0][:-1]
        row_vals = X_df.iloc[0].values
        ranked_idx = np.argsort(np.abs(contribs))[::-1][:top_k]
        return [
            FeatureContribution(
                feature=state.feature_names[idx],
                value=round(float(row_vals[idx]), 4),
                contribution=round(float(contribs[idx]), 4),
            )
            for idx in ranked_idx
        ]
    except Exception:
        return []


def predict_single(req: FlowInferenceRequest) -> FlowInferenceResponse:
    if state.binary_model is None:
        raise HTTPException(status_code=503, detail="Modelo binario no inicializado")

    t0 = time.perf_counter()
    X_df = pd.DataFrame([req.features], columns=state.feature_names)

    prob_attack = float(state.binary_model.predict_proba(X_df)[0][1])
    is_attack = prob_attack >= state.alert_threshold

    attack_type = "BENIGNO"
    top_features: List[FeatureContribution] = []

    if is_attack:
        top_features = compute_top_contributors(X_df, top_k=3)
        if state.multiclass_model is not None:
            pred_idx = state.multiclass_model.predict(X_df)[0]
            raw_label = (
                str(state.multiclass_classes[int(pred_idx)])
                if isinstance(pred_idx, (int, np.integer)) and state.multiclass_classes
                else str(pred_idx)
            )
            attack_type = MULTICLASS_LABELS.get(raw_label, raw_label)
        else:
            attack_type = "DDOS_GENERICO"

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return FlowInferenceResponse(
        flow_id=req.flow_id,
        src_ip=req.src_ip,
        dst_ip=req.dst_ip,
        is_attack=is_attack,
        prob_attack=round(prob_attack, 6),
        attack_type=attack_type,
        inference_ms=round(elapsed_ms, 3),
        top_features=top_features,
    )


@app.get("/health")
def health_check() -> Dict[str, Any]:
    return {
        "status": "ok",
        "mode": state.engine.mode if state.engine else "unknown",
        "firewall_backend": state.engine.firewall.backend if state.engine else "unknown",
        "binary_loaded": state.binary_model is not None,
        "multiclass_loaded": state.multiclass_model is not None,
        "features_count": len(state.feature_names),
        "alert_threshold": state.alert_threshold,
    }


@app.post("/predict", response_model=FlowInferenceResponse)
def predict_flow(req: FlowInferenceRequest) -> FlowInferenceResponse:
    return predict_single(req)


@app.post("/predict/batch", response_model=BatchInferenceResponse)
def predict_batch(req: BatchInferenceRequest) -> BatchInferenceResponse:
    t0 = time.perf_counter()
    results = [predict_single(item) for item in req.flows]
    total_ms = (time.perf_counter() - t0) * 1000.0
    return BatchInferenceResponse(
        count=len(results),
        total_ms=round(total_ms, 3),
        results=results,
    )


@app.get("/quarantine")
def list_quarantine() -> Dict[str, Any]:
    if state.engine is None:
        raise HTTPException(status_code=503, detail="Motor de mitigación no inicializado")
    # Recargar estado actualizado desde disco por si el extractor corre en otro proceso
    state.engine.firewall.quarantine = state.engine.firewall._load_state()
    active = state.engine.firewall.list_active()
    return {"count": len(active), "blocked_ips": active}


@app.delete("/quarantine/{ip}")
def release_quarantine(ip: str) -> Dict[str, Any]:
    if state.engine is None:
        raise HTTPException(status_code=503, detail="Motor de mitigación no inicializado")
    state.engine.firewall.quarantine = state.engine.firewall._load_state()
    if ip not in state.engine.firewall.quarantine:
        raise HTTPException(status_code=404, detail=f"La IP {ip} no está en cuarentena activa")
    removed = state.engine.firewall.unblock_ip(ip)
    return {"ip": ip, "released": removed}


@app.get("/audit")
def get_recent_audit(limit: int = 20) -> Dict[str, Any]:
    audit_file = Path("logs/mitigation_audit.jsonl")
    if not audit_file.exists():
        return {"count": 0, "events": []}
    with open(audit_file, "r", encoding="utf-8") as f:
        lines = f.readlines()[-limit:]
    events = [json.loads(line) for line in lines if line.strip()]
    return {"count": len(events), "events": events}


@app.get("/dashboard", response_class=HTMLResponse)
def serve_dashboard() -> HTMLResponse:
    html_path = Path("src/dashboard/index.html")
    if not html_path.exists():
        raise HTTPException(status_code=404, detail="Dashboard no encontrado")
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))
