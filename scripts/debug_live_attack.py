import time
import joblib
import pandas as pd
from nfstream import NFStreamer
from src.extractor.feature_mapper import LiveFeatureMapper

art = joblib.load("models/mejor_binaria.joblib")
modelo = art["modelo"]
mapper = LiveFeatureMapper()
mapper.feature_names = list(art["variables"])

print("[*] Escuchando ráfagas (>20 pkts) en 'lo'... Lanza el flood en otra terminal.")
streamer = NFStreamer(
    source="lo",
    bpf_filter="ip",
    idle_timeout=2,
    active_timeout=2,
    statistical_analysis=True,
    n_dissections=0,
)

for flow in streamer:
    if flow.bidirectional_packets < 20:
        continue
    raw = mapper.extract_raw_dict(flow)
    vec = mapper.to_vector(flow)
    X = pd.DataFrame([vec], columns=mapper.feature_names)
    prob = float(modelo.predict_proba(X)[0][1])
    print(
        f"[FLUJO] proto={flow.protocol} dst_port={flow.dst_port} pkts={flow.bidirectional_packets} "
        f"| Min={raw['Min']:.1f} Max={raw['Max']:.1f} Hdr={raw['Header_Length']:.1f} "
        f"TotSum={raw['Tot sum']:.1f} Rate={raw['Rate']:.1f} -> PROB={prob:.4f}"
    )
