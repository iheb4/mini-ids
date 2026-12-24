"""Classe PacketInfo : ce qu'on garde d'un paquet."""

from dataclasses import asdict, dataclass


@dataclass
class PacketInfo:
    """Un paquet décodé."""

    timestamp: float            # date de capture, en secondes
    src_ip: str
    dst_ip: str
    protocol: str = ""          # "TCP", "UDP" ou "ICMP"
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: str = ""         # "S" = SYN, "SA" = SYN+ACK, "FPU" = XMAS, "" = NULL
    length: int = 0             # octets de données
    icmp_type: int = -1         # 8 = demande de ping, 0 = réponse

    def to_dict(self) -> dict:
        """Retourne le paquet sous forme de dictionnaire."""
        return asdict(self)
