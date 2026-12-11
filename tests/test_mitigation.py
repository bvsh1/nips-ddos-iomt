from src.mitigation.mitigation_engine import MitigationEngine


def test_allowlist_protects_local_and_private_ips(tmp_path):
    audit_file = tmp_path / "audit.jsonl"
    engine = MitigationEngine(audit_log_path=str(audit_file))

    dec_loopback = engine.evaluate("127.0.0.1", "127.0.0.1", 0.999, "DDoS-UDP", now=100.0)
    assert dec_loopback.action == "PROTECTED_ALLOWLIST"

    dec_private = engine.evaluate("192.168.1.10", "192.168.1.1", 0.999, "DDoS-SYN", now=101.0)
    assert dec_private.action == "PROTECTED_ALLOWLIST"


def test_recurrence_and_shadow_block_on_external_attacker(tmp_path):
    audit_file = tmp_path / "audit.jsonl"
    engine = MitigationEngine(audit_log_path=str(audit_file))
    attacker = "203.0.113.45"

    # Hit 1 y Hit 2 -> deben quedar en WATCH
    d1 = engine.evaluate(attacker, "192.168.1.10", 0.98, "DDoS-UDP", now=200.0)
    d2 = engine.evaluate(attacker, "192.168.1.10", 0.99, "DDoS-UDP", now=201.0)
    assert d1.action == "WATCH"
    assert d2.action == "WATCH"

    # Hit 3 dentro de 5 segundos -> dispara SHADOW_BLOCK
    d3 = engine.evaluate(attacker, "192.168.1.10", 0.995, "DDoS-UDP", now=202.0)
    assert d3.action == "SHADOW_BLOCK"
    assert d3.ttl_minutes == 30
    assert d3.hits_in_window == 3
