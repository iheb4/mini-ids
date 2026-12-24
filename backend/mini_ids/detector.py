"""Interface Detector : ce que les deux méthodes de détection ont en commun."""

from abc import ABC, abstractmethod

from mini_ids.alerts import Alert
from mini_ids.packet_info import PacketInfo


class Detector(ABC):
    """Le contrôleur utilise SignatureEngine et MLDetector de la même façon."""

    def __init__(self, name):
        self.name = name        # "signature" ou "ml"

    @abstractmethod
    def analyze(self, packet: PacketInfo) -> list[Alert]:
        """Analyse un paquet et retourne les alertes déclenchées."""
