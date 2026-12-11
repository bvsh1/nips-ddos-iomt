import json
import math
from pathlib import Path
from typing import Any, Dict, List
import numpy as np


class LiveFeatureMapper:
    """
    Transforma flujos bidireccionales en vivo (NFStream) al esquema exacto
    de 35 variables de models/mejor_binaria.joblib (CICIoMT2024, micro-ventana de 10 pkts).
    """

    EXACT_35_FEATURES = [
        "Header_Length", "Protocol Type", "Duration", "Rate",
        "fin_flag_number", "syn_flag_number", "rst_flag_number",
        "psh_flag_number", "ack_flag_number", "ece_flag_number",
        "cwr_flag_number", "ack_count", "syn_count", "fin_count",
        "rst_count", "HTTP", "HTTPS", "DNS", "Telnet", "SMTP",
        "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IGMP",
        "Tot sum", "Min", "Max", "AVG", "Std", "Covariance", "Variance"
    ]

    CIC_WINDOW_PACKETS = 10.0

    def __init__(self, variables_json_path: str = "data/processed/variables.json", link_offset_bytes: float = 0.0):
        self.link_offset_bytes = float(link_offset_bytes)
        path = Path(variables_json_path)
        if variables_json_path and path.is_file():
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list) and len(data) == 35:
                self.feature_names: List[str] = data
            elif isinstance(data, dict):
                loaded = data.get("features") or data.get("variables")
                self.feature_names = list(loaded) if loaded else list(self.EXACT_35_FEATURES)
            else:
                self.feature_names = list(self.EXACT_35_FEATURES)
        else:
            self.feature_names = list(self.EXACT_35_FEATURES)

    def _safe_div(self, num: float, den: float) -> float:
        return float(num / den) if den and den > 0 else 0.0

    def extract_raw_dict(self, flow: Any) -> Dict[str, float]:
        duration_sec = max(float(getattr(flow, "bidirectional_duration_ms", 0.0)) / 1000.0, 1e-6)
        total_pkts = max(float(getattr(flow, "bidirectional_packets", 1)), 1.0)

        min_pkt = float(getattr(flow, "bidirectional_min_ps", 0.0)) + self.link_offset_bytes
        max_pkt = float(getattr(flow, "bidirectional_max_ps", 0.0)) + self.link_offset_bytes
        mean_pkt = float(getattr(flow, "bidirectional_mean_ps", 0.0)) + self.link_offset_bytes
        std_pkt = float(getattr(flow, "bidirectional_stddev_ps", 0.0))
        var_pkt = std_pkt ** 2

        rate = self._safe_div(total_pkts, duration_sec)

        effective_pkts = min(total_pkts, self.CIC_WINDOW_PACKETS)
        effective_duration = self._safe_div(effective_pkts, rate) if rate > 0 else duration_sec
        tot_sum = effective_pkts * mean_pkt

        proto = int(getattr(flow, "protocol", 0))
        is_tcp = 1.0 if proto == 6 else 0.0
        is_udp = 1.0 if proto == 17 else 0.0
        is_icmp = 1.0 if proto in (1, 58) else 0.0
        is_igmp = 1.0 if proto == 2 else 0.0

        if proto == 6:
            hdr_per_pkt = 54.0
        elif proto == 17:
            hdr_per_pkt = 42.0
        else:
            hdr_per_pkt = 34.0
        header_len_total = effective_pkts * hdr_per_pkt

        syn_ratio = self._safe_div(float(getattr(flow, "bidirectional_syn_packets", 0)), total_pkts)
        ack_ratio = self._safe_div(float(getattr(flow, "bidirectional_ack_packets", 0)), total_pkts)
        psh_ratio = self._safe_div(float(getattr(flow, "bidirectional_psh_packets", 0)), total_pkts)
        rst_ratio = self._safe_div(float(getattr(flow, "bidirectional_rst_packets", 0)), total_pkts)
        fin_ratio = self._safe_div(float(getattr(flow, "bidirectional_fin_packets", 0)), total_pkts)
        ece_ratio = self._safe_div(float(getattr(flow, "bidirectional_ece_packets", 0)), total_pkts)
        cwr_ratio = self._safe_div(float(getattr(flow, "bidirectional_cwr_packets", 0)), total_pkts)

        dst_port = int(getattr(flow, "dst_port", 0))
        src_port = int(getattr(flow, "src_port", 0))
        ports = {dst_port, src_port}
        iat_mean = float(getattr(flow, "bidirectional_mean_piat_ms", 0.0)) / 1000.0

        return {
            "flow_duration": effective_duration,
            "Header_Length": header_len_total,
            "Protocol Type": float(proto),
            "Duration": effective_duration,
            "Rate": rate,
            "Srate": rate,
            "Drate": self._safe_div(float(getattr(flow, "dst2src_packets", 0)), duration_sec),
            "fin_flag_number": fin_ratio,
            "syn_flag_number": syn_ratio,
            "rst_flag_number": rst_ratio,
            "psh_flag_number": psh_ratio,
            "ack_flag_number": ack_ratio,
            "ece_flag_number": ece_ratio,
            "cwr_flag_number": cwr_ratio,
            "ack_count": ack_ratio,
            "syn_count": syn_ratio,
            "fin_count": fin_ratio,
            "rst_count": rst_ratio,
            "HTTP": 1.0 if ports & {80, 8080} else 0.0,
            "HTTPS": 1.0 if 443 in ports else 0.0,
            "DNS": 1.0 if 53 in ports else 0.0,
            "Telnet": 1.0 if 23 in ports else 0.0,
            "SMTP": 1.0 if ports & {25, 587} else 0.0,
            "SSH": 1.0 if 22 in ports else 0.0,
            "IRC": 1.0 if 6667 in ports else 0.0,
            "TCP": is_tcp,
            "UDP": is_udp,
            "DHCP": 1.0 if ports & {67, 68} else 0.0,
            "ARP": 0.0,
            "ICMP": is_icmp,
            "IGMP": is_igmp,
            "Tot sum": tot_sum,
            "Min": min_pkt,
            "Max": max_pkt,
            "AVG": mean_pkt,
            "Std": std_pkt,
            "Tot size": mean_pkt,
            "IAT": iat_mean,
            "Number": effective_pkts,
            "Magnitue": math.sqrt(max(mean_pkt, 0.0) * 2.0),
            "Radius": math.sqrt(var_pkt * 2.0),
            "Covariance": var_pkt,
            "Variance": var_pkt,
            "Weight": float(getattr(flow, "src2dst_packets", 0) * getattr(flow, "dst2src_packets", 1)),
        }

    def to_vector(self, flow: Any) -> np.ndarray:
        raw = self.extract_raw_dict(flow)
        vector = [float(raw.get(col, 0.0)) for col in self.feature_names]
        return np.nan_to_num(np.array(vector, dtype=np.float32), nan=0.0, posinf=0.0, neginf=0.0)
