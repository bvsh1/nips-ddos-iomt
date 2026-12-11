import ipaddress
import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional


class FirewallDriver:
    """
    Driver de mitigación activa en Linux usando nftables (preferido) o ipset+iptables.
    Soporta ejecución en modo dry-run (shadow) y expiración automática por TTL.
    """

    NFT_TABLE = "nips_ddos"
    NFT_SET = "blocked_attackers"
    NFT_CHAIN = "prerouting_filter"
    IPSET_NAME = "nips_blocked_ips"

    def __init__(
        self,
        dry_run: bool = True,
        backend: str = "auto",
        state_path: str = "logs/active_quarantine.json",
    ):
        self.dry_run = dry_run
        self.backend = self._detect_backend(backend)
        self.state_path = Path(state_path)
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.quarantine: Dict[str, dict] = self._load_state()

    def _detect_backend(self, requested: str) -> str:
        if requested in ("nftables", "ipset"):
            return requested
        if shutil.which("nft"):
            return "nftables"
        if shutil.which("ipset") and shutil.which("iptables"):
            return "ipset"
        return "mock"

    def _load_state(self) -> Dict[str, dict]:
        if not self.state_path.exists():
            return {}
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save_state(self) -> None:
        with open(self.state_path, "w", encoding="utf-8") as f:
            json.dump(self.quarantine, f, indent=2)

    def _run_cmd(self, cmd: List[str]) -> bool:
        if self.dry_run or self.backend == "mock":
            return True
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            return True
        except subprocess.CalledProcessError as exc:
            print(f"[!] Error ejecutando firewall ({' '.join(cmd)}): {exc.stderr.strip()}")
            return False

    def initialize_rules(self) -> None:
        """Crea de forma idempotente la tabla/conjunto/cadena de filtrado en el kernel."""
        if self.backend == "nftables":
            self._run_cmd(["nft", "add", "table", "inet", self.NFT_TABLE])
            self._run_cmd([
                "nft", "add", "set", "inet", self.NFT_TABLE, self.NFT_SET,
                "{ type ipv4_addr; flags timeout; }"
            ])
            self._run_cmd([
                "nft", "add", "chain", "inet", self.NFT_TABLE, self.NFT_CHAIN,
                "{ type filter hook prerouting priority -150; policy accept; }"
            ])
            # Evitar duplicar la regla drop si ya existe
            if not self.dry_run:
                check = subprocess.run(
                    ["nft", "list", "chain", "inet", self.NFT_TABLE, self.NFT_CHAIN],
                    capture_output=True, text=True
                )
                if f"@{self.NFT_SET}" not in check.stdout:
                    self._run_cmd([
                        "nft", "add", "rule", "inet", self.NFT_TABLE, self.NFT_CHAIN,
                        "ip", "saddr", f"@{self.NFT_SET}", "counter", "drop"
                    ])
        elif self.backend == "ipset":
            self._run_cmd([
                "ipset", "create", self.IPSET_NAME, "hash:ip", "timeout", "1800", "-exist"
            ])
            if not self.dry_run:
                check = subprocess.run(
                    ["iptables", "-C", "INPUT", "-m", "set", "--match-set", self.IPSET_NAME, "src", "-j", "DROP"],
                    capture_output=True, text=True
                )
                if check.returncode != 0:
                    self._run_cmd([
                        "iptables", "-I", "INPUT", "1", "-m", "set",
                        "--match-set", self.IPSET_NAME, "src", "-j", "DROP"
                    ])

    def block_ip(
        self,
        ip_str: str,
        ttl_minutes: int = 30,
        reason: str = "",
        attack_type: str = "",
        now: Optional[float] = None,
    ) -> dict:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version != 4:
            raise ValueError("Solo direcciones IPv4 soportadas en este conjunto")

        ts = now if now is not None else time.time()
        ttl_sec = max(60, int(ttl_minutes * 60))
        expires_at = ts + ttl_sec

        if self.backend == "nftables":
            cmd = [
                "nft", "add", "element", "inet", self.NFT_TABLE, self.NFT_SET,
                f"{{ {ip_str} timeout {ttl_sec}s }}"
            ]
        elif self.backend == "ipset":
            cmd = ["ipset", "add", self.IPSET_NAME, ip_str, "timeout", str(ttl_sec), "-exist"]
        else:
            cmd = ["echo", f"MOCK_DROP {ip_str} ttl={ttl_sec}s"]

        applied = self._run_cmd(cmd)
        entry = {
            "ip": ip_str,
            "blocked_at": ts,
            "expires_at": expires_at,
            "ttl_minutes": ttl_minutes,
            "attack_type": attack_type,
            "reason": reason,
            "backend": self.backend,
            "dry_run": self.dry_run,
            "applied": applied,
            "command": " ".join(cmd),
        }
        self.quarantine[ip_str] = entry
        self._save_state()
        return entry

    def unblock_ip(self, ip_str: str) -> bool:
        if self.backend == "nftables":
            cmd = ["nft", "delete", "element", "inet", self.NFT_TABLE, self.NFT_SET, f"{{ {ip_str} }}"]
        elif self.backend == "ipset":
            cmd = ["ipset", "del", self.IPSET_NAME, ip_str, "-exist"]
        else:
            cmd = ["echo", f"MOCK_UNBLOCK {ip_str}"]

        ok = self._run_cmd(cmd)
        if ip_str in self.quarantine:
            del self.quarantine[ip_str]
            self._save_state()
        return ok

    def cleanup_expired(self, now: Optional[float] = None) -> List[str]:
        """Libera cualquier IP cuyo TTL haya vencido y actualiza el estado persistente."""
        ts = now if now is not None else time.time()
        expired = [ip for ip, info in self.quarantine.items() if ts >= float(info["expires_at"])]
        for ip in expired:
            self.unblock_ip(ip)
        return expired

    def list_active(self, now: Optional[float] = None) -> List[dict]:
        self.cleanup_expired(now=now)
        return list(self.quarantine.values())
