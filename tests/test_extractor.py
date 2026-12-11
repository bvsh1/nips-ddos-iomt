import time
from types import SimpleNamespace
import numpy as np
from src.extractor.feature_mapper import LiveFeatureMapper


def make_dummy_flow(syn=0, proto=6, pkts=100, bytes_total=2000, duration_ms=1000):
    return SimpleNamespace(
        bidirectional_duration_ms=duration_ms,
        bidirectional_packets=pkts,
        bidirectional_bytes=bytes_total,
        bidirectional_min_ps=20,
        bidirectional_max_ps=20,
        bidirectional_mean_ps=20.0,
        bidirectional_stddev_ps=0.0,
        protocol=proto,
        bidirectional_syn_packets=syn,
        bidirectional_ack_packets=0,
        bidirectional_psh_packets=0,
        bidirectional_rst_packets=0,
        bidirectional_fin_packets=0,
        bidirectional_urg_packets=0,
        bidirectional_ece_packets=0,
        bidirectional_cwr_packets=0,
        bidirectional_mean_piat_ms=10.0,
        bidirectional_stddev_piat_ms=0.5,
        bidirectional_max_piat_ms=15.0,
        bidirectional_min_piat_ms=5.0,
        dst2src_packets=0,
        src2dst_packets=pkts,
        dst_port=80,
        ip_version=4,
    )


def test_feature_vector_shape_and_speed():
    mapper = LiveFeatureMapper("data/processed/variables.json")
    flow = make_dummy_flow(syn=100, proto=6)

    t0 = time.perf_counter()
    vec = mapper.to_vector(flow)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert vec.shape == (len(mapper.feature_names),), "Dimensión del vector incorrecta"
    assert not np.isnan(vec).any(), "El vector contiene NaN"
    assert not np.isinf(vec).any(), "El vector contiene Inf"
    assert elapsed_ms < 50.0, f"Extracción demasiado lenta: {elapsed_ms:.2f} ms"