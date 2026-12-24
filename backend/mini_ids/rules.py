"""Classes Rule (une règle) et RuleLoader (lecture de rules.yaml)."""

from dataclasses import dataclass
from pathlib import Path

import yaml

from mini_ids import IDSError
from mini_ids.packet_info import PacketInfo


@dataclass
class Rule:
    """Une règle de détection (les champs sont expliqués dans rules.yaml)."""

    id: int
    name: str
    description: str
    protocol: str
    type: str
    threshold: int
    window_s: int
    severity: str
    flags: str | None = None
    max_port: int = 65535

    def matches(self, packet: PacketInfo) -> bool:
        """Vrai si le paquet est du genre surveillé par la règle."""
        if packet.protocol != self.protocol or packet.dst_port > self.max_port:
            return False
        if packet.protocol == "ICMP":
            return packet.icmp_type == 8                    # les demandes de ping seulement
        if self.flags is not None:
            return packet.tcp_flags == str(self.flags).replace("0", "")      # "0" = aucun drapeau
        return True


class RuleLoader:
    """Lit et vérifie le fichier de règles."""

    def __init__(self, yaml_path):
        self.yaml_path = Path(yaml_path)
        self.last_change = None

    def load(self) -> list[Rule]:
        """Retourne les règles du fichier."""
        try:
            self.last_change = self.yaml_path.stat().st_mtime
            content = yaml.safe_load(self.yaml_path.read_text(encoding="utf-8"))
            rules = [Rule(**fields) for fields in content["rules"]]
            wrong = [rule.name for rule in rules if not self.validate(rule)]
        except (OSError, KeyError, TypeError, yaml.YAMLError) as error:
            raise IDSError(f"{self.yaml_path.name} est incorrect : {error}") from error
        if wrong:
            raise IDSError(f"{self.yaml_path.name} est incorrect : voir {', '.join(wrong)}")
        return rules

    def validate(self, rule: Rule) -> bool:
        """Vérifie les valeurs d'une règle."""
        return (rule.protocol in ("TCP", "UDP", "ICMP")
                and rule.type in ("scan", "sweep", "flood")
                and rule.severity in ("low", "medium", "high", "critical")
                and rule.threshold > 0 and rule.window_s > 0)

    def reload(self) -> list[Rule] | None:
        """Relit le fichier s'il a été modifié (sinon None)."""
        if self.yaml_path.stat().st_mtime != self.last_change:
            return self.load()
        return None
