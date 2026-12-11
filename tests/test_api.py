from fastapi.testclient import TestClient
from src.inference.api import app


def build_udp_attack_vector() -> list[float]:
    # Orden exacto de las 35 variables CICIoMT2024
    return [
        420.0, 17.0, 0.005, 1994.5,  # Header_Length, Protocol Type, Duration, Rate
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,  # *_flag_number
        0.0, 0.0, 0.0, 0.0,  # *_count
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,  # HTTP..IRC
        0.0, 1.0, 0.0, 0.0, 0.0, 0.0,  # TCP, UDP, DHCP, ARP, ICMP, IGMP
        500.0, 50.0, 50.0, 50.0, 0.0, 0.0, 0.0,  # Tot sum, Min, Max, AVG, Std, Cov, Var
    ]


def test_health_and_attack_inference():
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["binary_loaded"] is True

        payload = {
            "flow_id": "test-001",
            "src_ip": "10.10.10.99",
            "dst_ip": "192.168.1.10",
            "src_port": 44120,
            "dst_port": 9999,
            "protocol": 17,
            "packets": 500,
            "features": build_udp_attack_vector(),
        }
        resp = client.post("/predict", json=payload)
        assert resp.status_code == 200
        body = resp.json()
        assert body["is_attack"] is True
        assert body["prob_attack"] > 0.90
        assert len(body["top_features"]) == 3
