from src.mitigation.firewall_driver import FirewallDriver
from src.mitigation.mitigation_engine import MitigationEngine


def test_firewall_driver_block_and_ttl_expiration(tmp_path):
    state_file = tmp_path / "quarantine.json"
    driver = FirewallDriver(dry_run=True, backend="nftables", state_path=str(state_file))
    driver.initialize_rules()

    t0 = 1_700_000_000.0
    entry = driver.block_ip("198.51.100.77", ttl_minutes=15, reason="DDoS-UDP", now=t0)
    assert entry["ip"] == "198.51.100.77"
    assert "timeout 900s" in entry["command"]
    assert len(driver.list_active(now=t0 + 60)) == 1

    # Tras 15 minutos + 1 segundo, el gestor TTL debe liberar la IP automáticamente
    expired = driver.cleanup_expired(now=t0 + 901)
    assert expired == ["198.51.100.77"]
    assert len(driver.list_active(now=t0 + 901)) == 0


def test_engine_executes_firewall_and_releases_after_ttl(tmp_path):
    audit_file = tmp_path / "audit.jsonl"
    state_file = tmp_path / "quarantine.json"
    engine = MitigationEngine(
        audit_log_path=str(audit_file),
        quarantine_state_path=str(state_file),
    )
    attacker = "203.0.113.88"
    t0 = 1_700_000_500.0

    engine.evaluate(attacker, "10.0.0.5", 0.99, "DDoS-UDP", now=t0)
    engine.evaluate(attacker, "10.0.0.5", 0.99, "DDoS-UDP", now=t0 + 1)
    dec = engine.evaluate(attacker, "10.0.0.5", 0.99, "DDoS-UDP", now=t0 + 2)

    assert dec.action == "SHADOW_BLOCK"
    assert attacker in dec.firewall_cmd
    assert len(engine.firewall.list_active(now=t0 + 10)) == 1

    # Evaluar un flujo nuevo 31 minutos después limpia automáticamente la cuarentena
    engine.evaluate("192.168.1.20", "10.0.0.5", 0.01, "BENIGNO", now=t0 + (31 * 60))
    assert len(engine.firewall.list_active(now=t0 + (31 * 60))) == 0
