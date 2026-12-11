import ipaddress
import json
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Deque, Dict, List, Optional
import yaml
from src.mitigation.firewall_driver import FirewallDriver


@dataclass
class MitigationDecision:
    timestamp: float
    src_ip: str
    dst_ip: str
    prob_attack: float
    attack_type: str
    action: str  # "ALLOW", "WATCH", "PROTECTED_ALLOWLIST", "SHADOW_BLOCK", "ACTIVE_BLOCK"
    reason: str
    ttl_minutes: int = 0
    hits_in_window: int = 0
    firewall_cmd: str = ""


class MitigationEngine:
    """
    Motor de decisión NIPS con 3 salvaguardas + Driver de Firewall con TTL:
    1. Allowlist inmutable (IPs y CIDRs).
    2. Ventana de reincidencia (N flujos en T segundos).
    3. Modo Shadow (dry-run en firewall) vs Modo Active (bloqueo real en kernel).
    """

    def __init__(
        self,
        settings_path: str = "config/settings.yaml",
        allowlist_path: str = "config/allowlist.json",
        audit_log_path: str = "logs/mitigation_audit.jsonl",
        quarantine_state_path: str = "logs/active_quarantine.json",
    ):
        with open(settings_path, "r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f)

        self.mode: str = cfg["system"].get("mode", "shadow").lower()
        mit_cfg = cfg["mitigation"]
        self.alert_threshold = float(mit_cfg["prob_alert_threshold"])
        self.block_threshold = float(mit_cfg["prob_block_threshold"])
        self.required_hits = int(mit_cfg["consecutive_flows_required"])
        self.window_sec = float(mit_cfg["recurrence_window_seconds"])
        self.default_ttl = int(mit_cfg["default_ttl_minutes"])

        self.protected_ips, self.protected_networks = self._load_allowlist(allowlist_path)
        self.hit_history: Dict[str, Deque[float]] = defaultdict(deque)

        self.firewall = FirewallDriver(
            dry_run=(self.mode != "active"),
            backend=mit_cfg.get("firewall_backend", "auto"),
            state_path=quarantine_state_path,
        )
        self.firewall.initialize_rules()

        self.audit_path = Path(audit_log_path)
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)

    def _load_allowlist(self, path_str: str):
        ips = set()
        networks = []
        path = Path(path_str)
        if not path.exists():
            return ips, networks
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for ip_str in data.get("ips", []):
            ips.add(ipaddress.ip_address(ip_str))
        for cidr_str in data.get("cidrs", []):
            networks.append(ipaddress.ip_network(cidr_str, strict=False))
        return ips, networks

    def is_allowlisted(self, ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return True
        if ip_obj in self.protected_ips:
            return True
        return any(ip_obj in net for net in self.protected_networks)

    def _record_audit(self, decision: MitigationDecision) -> None:
        if decision.action in ("ALLOW", "WATCH"):
            return
        with open(self.audit_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(decision)) + "\n")

    def evaluate(
        self,
        src_ip: str,
        dst_ip: str,
        prob_attack: float,
        attack_type: str,
        now: Optional[float] = None,
    ) -> MitigationDecision:
        ts = now if now is not None else time.time()
        self.firewall.cleanup_expired(now=ts)

        if prob_attack < self.alert_threshold:
            return MitigationDecision(
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                prob_attack=prob_attack,
                attack_type=attack_type,
                action="ALLOW",
                reason="Tráfico benigno bajo umbral de alerta",
            )

        if self.is_allowlisted(src_ip):
            decision = MitigationDecision(
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                prob_attack=prob_attack,
                attack_type=attack_type,
                action="PROTECTED_ALLOWLIST",
                reason="IP protegida en allowlist.json; bloqueo abortado",
            )
            self._record_audit(decision)
            return decision

        if prob_attack < self.block_threshold:
            return MitigationDecision(
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                prob_attack=prob_attack,
                attack_type=attack_type,
                action="WATCH",
                reason=f"Sospechoso ({prob_attack:.2f} < {self.block_threshold}); en observación",
            )

        history = self.hit_history[src_ip]
        history.append(ts)
        cutoff = ts - self.window_sec
        while history and history[0] < cutoff:
            history.popleft()

        hits = len(history)
        if hits < self.required_hits:
            return MitigationDecision(
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                prob_attack=prob_attack,
                attack_type=attack_type,
                action="WATCH",
                reason=f"Reincidencia insuficiente ({hits}/{self.required_hits} en {self.window_sec}s)",
                hits_in_window=hits,
            )

        reason = f"Umbral superado ({hits} flujos >= {self.block_threshold} en {self.window_sec}s)"
        fw_entry = self.firewall.block_ip(
            ip_str=src_ip,
            ttl_minutes=self.default_ttl,
            reason=reason,
            attack_type=attack_type,
            now=ts,
        )
        action = "SHADOW_BLOCK" if self.mode == "shadow" else "ACTIVE_BLOCK"
        decision = MitigationDecision(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            prob_attack=prob_attack,
            attack_type=attack_type,
            action=action,
            reason=reason,
            ttl_minutes=self.default_ttl,
            hits_in_window=hits,
            firewall_cmd=fw_entry["command"],
        )
        self._record_audit(decision)
        return decision
