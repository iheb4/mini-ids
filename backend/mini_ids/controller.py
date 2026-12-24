"""Classe IDSController : enchaîne les étapes du diagramme de séquence.

    1. charger les règles et le modèle
    2. capturer les paquets
    3. décoder chaque paquet, le donner aux deux détecteurs, émettre les alertes
    4. à l'arrêt : écrire le journal JSON et le résumé
"""

import time
from datetime import datetime

from mini_ids.alerts import AlertManager
from mini_ids.capture import PacketCapture
from mini_ids.decoder import PacketDecoder
from mini_ids.ml_detector import MLDetector
from mini_ids.paths import ALERTS_FILE, CAPTURES_DIR, RULES_FILE
from mini_ids.signature_engine import SignatureEngine


class IDSController:
    """L'IDS complet : capture + décodeur + détecteurs + alertes."""

    def __init__(self, iface=None, read_pcap=None, bpf_filter=None, rules_path=RULES_FILE,
                 log_path=ALERTS_FILE):
        self.signatures = SignatureEngine(rules_path)
        self.ml = MLDetector()
        self.ml.load_model()
        pcap_path = CAPTURES_DIR / f"capture_{datetime.now():%Y%m%d_%H%M%S}.pcap"
        self.capture = PacketCapture(iface, bpf_filter, pcap_path, read_pcap)
        self.decoder = PacketDecoder()
        self.alert_manager = AlertManager(log_path)
        self.packets = 0

    def run(self) -> dict:
        """Surveille le trafic jusqu'à stop() ou la fin du fichier, puis écrit le journal."""
        self.capture.start(self._on_packet, self._every_second)
        self._emit(self.ml.classify(self.ml.extractor.finish()))    # dernières connexions
        self.alert_manager.write_json()
        return self.summary()

    def stop(self) -> None:
        """Arrête la surveillance (Ctrl+C ou bouton « Arrêter »)."""
        self.capture.stop()

    def summary(self) -> dict:
        """Résumé : nombre de paquets et d'alertes."""
        methods = [alert.method for alert in self.alert_manager.alerts]
        return {"paquets": self.packets, "signatures": methods.count("signature"),
                "random forest": methods.count("ml")}

    def _on_packet(self, raw_pkt):
        """Appelée pour chaque paquet."""
        packet = self.decoder.decode(raw_pkt)
        if packet:
            self.packets += 1
            self._emit(self.signatures.analyze(packet) + self.ml.analyze(packet))

    def _every_second(self):
        """Appelée chaque seconde pendant une capture en direct."""
        self._emit(self.ml.classify(self.ml.extractor.finish(time.time())))
        self.signatures.reload_rules()

    def _emit(self, alerts):
        for alert in alerts:
            self.alert_manager.emit(alert)
