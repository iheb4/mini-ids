"""Compare les signatures et le Random Forest sur les captures du laboratoire.

    python evaluate.py

Chaque attaque a sa propre adresse IP : la source d'une alerte dit donc quelle attaque a été
vue. Une alerte sur une autre machine est une fausse alerte.
"""

import json

from generate_attacks import ATTACKS
from mini_ids.controller import IDSController
from mini_ids.paths import ALERTS_FILE, CAPTURES_DIR, IDS_RESULTS


class Evaluator:
    """Compare les alertes des deux méthodes aux attaques réellement lancées."""

    def __init__(self, ground_truth, sig_alerts, ml_alerts):
        self.ground_truth = ground_truth        # adresses des attaquants
        self.sig_alerts = sig_alerts
        self.ml_alerts = ml_alerts

    def detected(self, alerts) -> list:
        """Attaquants vus par une méthode."""
        return [ip for ip in self.ground_truth if ip in {alert.source for alert in alerts}]

    def count_false_alerts(self, alerts) -> int:
        """Nombre d'alertes sur des machines qui n'attaquent pas."""
        return sum(alert.source not in self.ground_truth for alert in alerts)

    def compute_metrics(self, alerts) -> dict:
        """Précision (alertes justes), rappel (attaques vues) et F1 d'une méthode."""
        false_alerts, detected = self.count_false_alerts(alerts), len(self.detected(alerts))
        precision = 1 - false_alerts / len(alerts) if alerts else 0
        recall = detected / len(self.ground_truth)
        f1 = 2 * precision * recall / (precision + recall) if detected else 0
        return {"detected": detected, "attacks": len(self.ground_truth),
                "false_alerts": false_alerts, "precision": round(precision, 3),
                "recall": round(recall, 3), "f1": round(f1, 3)}

    def compare_methods(self) -> dict:
        """Mesures des signatures, du Random Forest et des deux ensemble."""
        return {"Signatures": self.compute_metrics(self.sig_alerts),
                "Random Forest": self.compute_metrics(self.ml_alerts),
                "Les deux": self.compute_metrics(self.sig_alerts + self.ml_alerts)}


def replay(capture) -> list:
    """Rejoue une capture dans l'IDS et relit son journal (logs/<capture>.json)."""
    print(f"\n{capture}")
    ids = IDSController(read_pcap=CAPTURES_DIR / f"{capture}.pcap",
                        log_path=ALERTS_FILE.with_name(f"{capture}.json"))
    ids.run()
    return ids.alert_manager.read_log()


def main():
    """Rejoue le trafic normal et chaque attaque, puis enregistre la comparaison."""
    alerts = [alert for capture in ("trafic_normal", *ATTACKS) for alert in replay(capture)]
    evaluator = Evaluator(ground_truth=[attacker for _, attacker, _, _ in ATTACKS.values()],
                          sig_alerts=[alert for alert in alerts if alert.method == "signature"],
                          ml_alerts=[alert for alert in alerts if alert.method == "ml"])
    methods = evaluator.compare_methods()
    by_signatures = evaluator.detected(evaluator.sig_alerts)
    by_ml = evaluator.detected(evaluator.ml_alerts)
    attacks = [{"name": title, "signatures": attacker in by_signatures, "ml": attacker in by_ml}
               for title, attacker, _, _ in ATTACKS.values()]
    IDS_RESULTS.write_text(json.dumps({"methods": methods, "attacks": attacks},
                                      ensure_ascii=False, indent=2), encoding="utf-8")

    print("\nRésultats")
    for name, result in methods.items():
        print(f"{name:14} {result['detected']}/{result['attacks']} attaques, "
              f"{result['false_alerts']} fausse(s) alerte(s), F1 = {result['f1']}")


if __name__ == "__main__":
    main()
