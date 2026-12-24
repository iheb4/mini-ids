"""Classe SignatureEngine : applique les règles de rules.yaml à chaque paquet.

    type      on surveille      on compte                              exemple
    scan      une source        les PORTS différents qu'elle vise      nmap -sS
    sweep     une source        les MACHINES différentes qu'elle vise  nmap -sn
    flood     une cible         les PAQUETS qu'elle reçoit             hping3 --flood

Quand le compteur atteint le seuil pendant la fenêtre de temps, la règle donne une alerte.
"""

from mini_ids import IDSError
from mini_ids.alerts import Alert, iso_date
from mini_ids.detector import Detector
from mini_ids.packet_info import PacketInfo
from mini_ids.rules import RuleLoader


class SignatureEngine(Detector):
    """Détection par signatures."""

    def __init__(self, rules_path):
        super().__init__("signature")
        self.loader = RuleLoader(rules_path)
        self.rules = self.loader.load()
        self.state = {}         # compteurs : (règle, machine) -> {valeur vue : date}

    def analyze(self, packet: PacketInfo) -> list[Alert]:
        """Compare le paquet à toutes les règles."""
        checks = {"scan": self._check_scan, "sweep": self._check_ping_sweep,
                  "flood": self._check_flood}
        alerts = [checks[rule.type](rule, packet) for rule in self.rules if rule.matches(packet)]
        return [alert for alert in alerts if alert]

    def _check_scan(self, rule, packet):
        """Une source essaie beaucoup de ports."""
        if self._count(rule, packet, packet.src_ip, packet.dst_port):
            return self._alert(rule, packet, packet.dst_ip)

    def _check_ping_sweep(self, rule, packet):
        """Une source cherche les machines allumées du réseau."""
        if self._count(rule, packet, packet.src_ip, packet.dst_ip):
            return self._alert(rule, packet, packet.dst_ip.rsplit(".", 1)[0] + ".0/24")

    def _check_flood(self, rule, packet):
        """Une cible reçoit trop de paquets sur le même port."""
        if self._count(rule, packet, (packet.dst_ip, packet.dst_port), packet.timestamp):
            return self._alert(rule, packet, packet.dst_ip)

    def _count(self, rule, packet, machine, value):
        """Ajoute value au compteur de la machine ; vrai si le seuil est atteint."""
        now = packet.timestamp
        seen = self.state.get((rule.id, machine), {})
        seen = {old: date for old, date in seen.items() if date > now - rule.window_s}
        seen[value] = now
        reached = len(seen) >= rule.threshold
        self.state[rule.id, machine] = {} if reached else seen
        return reached

    def _alert(self, rule, packet, target):
        return Alert(iso_date(packet.timestamp), packet.src_ip, target, rule.name,
                     rule.severity, self.name)

    def reload_rules(self):
        """Prend en compte rules.yaml s'il a été modifié pendant la capture."""
        try:
            self.rules = self.loader.reload() or self.rules
        except IDSError as error:
            print(f"Anciennes règles conservées. {error}")
