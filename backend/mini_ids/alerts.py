"""Classes Alert (une alerte) et AlertManager (affichage et journal JSON)."""

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

SILENCE = timedelta(seconds=30)     # une attaque longue = une alerte toutes les 30 secondes


def iso_date(timestamp):
    """Secondes -> date ISO 8601, ex. 2026-12-10T09:10:20.027+01:00."""
    date = datetime.fromtimestamp(timestamp, timezone.utc).astimezone()
    return date.isoformat(timespec="milliseconds")


@dataclass
class Alert:
    """Une alerte."""

    timestamp: str      # date ISO 8601
    source: str         # adresse IP de l'attaquant
    target: str         # machine ou réseau visé
    rule: str           # nom de la règle
    severity: str       # low, medium, high ou critical
    method: str         # "signature" ou "ml"

    def to_json(self) -> str:
        """Retourne l'alerte au format JSON."""
        return json.dumps(asdict(self), ensure_ascii=False)


class AlertManager:
    """Reçoit les alertes, les affiche et les écrit dans le journal JSON."""

    def __init__(self, log_path):
        self.log_path = Path(log_path)
        self.alerts = []
        self.last_seen = {}     # (règle, machine) -> date de la dernière alerte

    def emit(self, alert: Alert) -> None:
        """Garde et affiche l'alerte, sauf si la même vient d'être donnée."""
        date = datetime.fromisoformat(alert.timestamp)
        keys = [(alert.rule, "source", alert.source), (alert.rule, "cible", alert.target)]
        if any(key in self.last_seen and date - self.last_seen[key] < SILENCE for key in keys):
            return
        self.last_seen.update(dict.fromkeys(keys, date))
        self.alerts.append(alert)
        print(f"{alert.timestamp[11:19]}  {alert.severity:8}  {alert.method:9}  "
              f"{alert.rule} : {alert.source} -> {alert.target}")

    def write_json(self) -> None:
        """Écrit toutes les alertes dans le journal."""
        lines = ",\n".join(alert.to_json() for alert in self.alerts)
        self.log_path.parent.mkdir(exist_ok=True)
        self.log_path.write_text(f"[\n{lines}\n]\n", encoding="utf-8")

    def read_log(self) -> list[Alert]:
        """Relit le journal."""
        return [Alert(**fields) for fields in json.loads(self.log_path.read_text("utf-8"))]
