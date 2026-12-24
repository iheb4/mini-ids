"""IDS complet : captures du laboratoire, journal JSON, comparaison et pages web."""

import json

import pytest

import app as web
from evaluate import Evaluator
from generate_attacks import ATTACKS, send_attack
from mini_ids import IDSError
from mini_ids.alerts import Alert, AlertManager
from mini_ids.controller import IDSController
from mini_ids.paths import CAPTURES_DIR


def alert(time="2026-12-10T09:00:00+01:00", source="10.0.0.1", method="signature"):
    """Une alerte de test."""
    return Alert(time, source, "10.0.0.2", "Scan", "high", method)


@pytest.mark.parametrize("name, methods", [
    ("trafic_normal", set()),
    ("scan_xmas", {"signature", "ml"}),
    ("flood_icmp", {"signature"}),      # ratée par le modèle
    ("scan_ack", {"ml"}),               # aucune règle ne la décrit
])
def test_captures(name, methods, tmp_path):
    log = tmp_path / "alerts.json"
    IDSController(read_pcap=CAPTURES_DIR / f"{name}.pcap", log_path=log).run()
    alerts = json.loads(log.read_text(encoding="utf-8"))
    assert {alert["method"] for alert in alerts} == methods
    assert {alert["source"] for alert in alerts} <= {attack[1] for attack in ATTACKS.values()}


def test_missing_file(tmp_path):
    with pytest.raises(IDSError):
        IDSController(read_pcap="absent.pcap", log_path=tmp_path / "alerts.json").run()


def test_stop(tmp_path):
    ids = IDSController(read_pcap=CAPTURES_DIR / "scan_syn.pcap", log_path=tmp_path / "a.json")
    ids.stop()
    assert ids.run()["paquets"] == 0


def test_one_alert_per_attack(tmp_path):
    manager = AlertManager(tmp_path / "alerts.json")
    manager.emit(alert())
    manager.emit(alert("2026-12-10T09:00:10+01:00"))        # 10 s après : même attaque
    manager.emit(alert("2026-12-10T09:01:00+01:00"))
    manager.write_json()
    assert len(manager.read_log()) == 2


def test_metrics():
    signatures = [alert(), alert(source="10.0.0.9")]        # une vraie et une fausse alerte
    evaluator = Evaluator(["10.0.0.1", "10.0.0.3"], signatures, [alert(source="10.0.0.3")])
    result = evaluator.compare_methods()
    assert result["Signatures"] == {"detected": 1, "attacks": 2, "false_alerts": 1,
                                    "precision": 0.5, "recall": 0.5, "f1": 0.5}
    assert result["Les deux"]["detected"] == 2


@pytest.mark.parametrize("address", ["8.8.8.8", "abc"])
def test_real_attacks_only_in_the_lab(address):
    with pytest.raises(SystemExit, match="Refusé"):
        send_attack("scan_syn", address)


def test_pages():
    client = web.app.test_client()
    assert "scenario_mixte.pcap" in client.get("/").text
    assert "Scan XMAS" in client.get("/regles").text
    assert "Random Forest" in client.get("/resultats").text


def test_unknown_file_is_refused():
    web.app.test_client().post("/analyser", data={"capture": "../rules.yaml"})
    assert web.session.ids is None
