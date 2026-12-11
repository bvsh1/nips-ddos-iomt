from typing import Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class FeatureContribution(BaseModel):
    feature: str
    value: float
    contribution: float


class FlowInferenceRequest(BaseModel):
    flow_id: Optional[str] = None
    src_ip: str = Field(..., examples=["192.168.1.50"])
    dst_ip: str = Field(..., examples=["10.0.0.12"])
    src_port: int = Field(0, ge=0, le=65535)
    dst_port: int = Field(0, ge=0, le=65535)
    protocol: int = Field(6, ge=0, le=255)
    packets: int = Field(1, ge=1)
    features: List[float] = Field(..., description="Vector ordenado de 35 variables CICIoMT2024")

    @field_validator("features")
    @classmethod
    def check_vector_length(cls, v: List[float]) -> List[float]:
        if len(v) != 35:
            raise ValueError(f"Se esperaban exactamente 35 variables, se recibieron {len(v)}")
        return v


class FlowInferenceResponse(BaseModel):
    flow_id: Optional[str]
    src_ip: str
    dst_ip: str
    is_attack: bool
    prob_attack: float
    attack_type: str
    inference_ms: float
    top_features: List[FeatureContribution]


class BatchInferenceRequest(BaseModel):
    flows: List[FlowInferenceRequest]


class BatchInferenceResponse(BaseModel):
    count: int
    total_ms: float
    results: List[FlowInferenceResponse]
