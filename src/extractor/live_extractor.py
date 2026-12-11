import argparse
import json
from dataclasses import asdict
from pathlib import Path
import httpx
import yaml
from nfstream import NFStreamer
from src.extractor.feature_mapper import LiveFeatureMapper
from src.mitigation.mitigation_engine import MitigationEngine


def load_config(config_path: str = "config/settings.yaml") -> dict:
    with open(config_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def resolve_source(configured_source: str) -> str:
    if Path(configured_source).is_file():
        return configured_source
    net_dir = Path("/sys/class/net")
    available = sorted([iface.name for iface in net_dir.iterdir()]) if net_dir.exists() else []
    if configured_source in available:
        return configured_source
    if "lo" in available:
        return "lo"
    raise ValueError(f"Fuente inválida: '{configured_source}'. Disponibles: {available}")


def run_pipeline(
    source_override: str | None = None,
    api_url: str = "http://127.0.0.1:8000",
    spoof_src: str | None = None,
):
    cfg = load_config()
    source = resolve_source(source_override or cfg["system"]["interface"])
    window_sec = max(1, int(round(float(cfg["system"]["window_seconds"]))))

    mapper = LiveFeatureMapper(variables_json_path="")
    engine = MitigationEngine()

    print(
        f"[*] Pipeline NIPS iniciado | Interfaz: '{source}' | Modo: {engine.mode.upper()} "
        f"| Backend FW: {engine.firewall.backend} | API: {api_url}"
    )
    if spoof_src:
        print(f"[!] MODO LABORATORIO: Reemplazando src_ip=127.0.0.1 por '{spoof_src}'")

    streamer = NFStreamer(
        source=source,
        decode_tunnels=True,
        bpf_filter="ip",
        promiscuous_mode=True,
        snapshot_length=1536,
        idle_timeout=window_sec,
        active_timeout=window_sec,
        statistical_analysis=True,
        splt_analysis=0,
        n_dissections=0,
    )

    flow_count = 0
    with httpx.Client(base_url=api_url, timeout=2.0) as client:
        try:
            for flow in streamer:
                flow_count += 1
                effective_src = spoof_src if (spoof_src and flow.src_ip == "127.0.0.1") else flow.src_ip
                vec = mapper.to_vector(flow).tolist()
                req_payload = {
                    "flow_id": f"flow-{flow_count}",
                    "src_ip": effective_src,
                    "dst_ip": flow.dst_ip,
                    "src_port": int(flow.src_port),
                    "dst_port": int(flow.dst_port),
                    "protocol": int(flow.protocol),
                    "packets": int(flow.bidirectional_packets),
                    "features": vec,
                }

                resp = client.post("/predict", json=req_payload)
                resp.raise_for_status()
                pred = resp.json()

                decision = engine.evaluate(
                    src_ip=pred["src_ip"],
                    dst_ip=pred["dst_ip"],
                    prob_attack=pred["prob_attack"],
                    attack_type=pred["attack_type"],
                )

                if decision.action != "ALLOW":
                    print(json.dumps({
                        "flow_id": pred["flow_id"],
                        "attack_type": pred["attack_type"],
                        "decision": asdict(decision),
                        "top_features": pred["top_features"],
                    }))

        except KeyboardInterrupt:
            print(f"\n[*] Pipeline detenido. Flujos analizados: {flow_count}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Pipeline NIPS en vivo conectado a API FastAPI")
    parser.add_argument("--source", type=str, default=None, help="Interfaz de red o ruta .pcap")
    parser.add_argument("--api", type=str, default="http://127.0.0.1:8000", help="URL base de la API")
    parser.add_argument("--spoof-src", type=str, default=None, help="IP externa simulada para pruebas en lo")
    args = parser.parse_args()
    run_pipeline(args.source, args.api, args.spoof_src)
