"""RuleLoader et SignatureEngine : les règles détectent les attaques, pas le trafic normal."""

import pytest

from mini_ids import IDSError
from mini_ids.packet_info import PacketInfo
from mini_ids.paths import RULES_FILE
from mini_ids.rules import RuleLoader
from mini_ids.signature_engine import SignatureEngine


def tcp(time, port, flags="S"):
    """Un paquet TCP."""
    return PacketInfo(time, "10.0.0.1", "10.0.0.2", "TCP", 50000, port, flags)


def ping(time, target="10.0.0.2"):
    """Une demande de ping."""
    return PacketInfo(time, "10.0.0.1", target, "ICMP", icmp_type=8)


def detect(packets):
    """Noms des règles déclenchées."""
    engine = SignatureEngine(RULES_FILE)
    return {alert.rule for packet in packets for alert in engine.analyze(packet)}


def test_at_least_8_documented_rules():
    rules = RuleLoader(RULES_FILE).load()
    assert len(rules) >= 8 and all(rule.description for rule in rules)


@pytest.mark.parametrize("flags, name", [
    ("S", "Scan SYN"), ("FPU", "Scan XMAS"), ("", "Scan NULL"), ("F", "Scan FIN")])
def test_scans(flags, name):
    assert detect(tcp(port / 100, port, flags) for port in range(1, 50)) == {name}


def test_udp_scan():
    packets = [PacketInfo(port / 100, "10.0.0.1", "10.0.0.2", "UDP", 50000, port)
               for port in range(1, 50)]
    assert detect(packets) == {"Scan UDP"}


def test_ping_sweep():
    assert detect(ping(i / 100, f"10.0.0.{i}") for i in range(1, 30)) == {"Ping sweep"}


def test_floods():
    assert detect(ping(i / 100) for i in range(150)) == {"Flood ICMP"}
    assert detect(tcp(i / 100, 80) for i in range(300)) == {"Flood SYN"}


def test_threshold():
    assert detect(tcp(0, port) for port in range(1, 15)) == set()               # 14 ports
    assert detect(tcp(0, port) for port in range(1, 16)) == {"Scan SYN"}        # 15 ports


def test_no_alert_on_normal_traffic():
    assert detect(ping(second) for second in range(60)) == set()
    assert detect(tcp(second, 443) for second in range(60)) == set()


@pytest.mark.parametrize("text", [
    "rules: [{id: 1}]",                                                         # champs absents
    RULES_FILE.read_text("utf-8").replace("severity: critical", "severity: enorme"),
    "pas du yaml: [",
])
def test_wrong_file(tmp_path, text):
    path = tmp_path / "rules.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(IDSError):
        RuleLoader(path).load()
