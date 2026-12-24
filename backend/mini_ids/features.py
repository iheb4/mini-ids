"""Classe FeatureExtractor : regroupe les paquets en connexions et les décrit pour le modèle.

NSL-KDD décrit des CONNEXIONS, pas des paquets. On garde 12 de ses caractéristiques :

    4 sur la connexion elle-même         protocole, état, octets envoyés, octets reçus
    4 sur les 2 dernières secondes       connexions vers la même machine : combien,
    4 sur les 256 dernières connexions   et quelle part vers le même port, sans réponse, refusées
"""

from collections import deque
from dataclasses import dataclass, field

import pandas as pd

from mini_ids.packet_info import PacketInfo

FEATURES = [
    "protocol_type", "flag", "src_bytes", "dst_bytes",
    "count", "same_srv_rate", "serror_rate", "rerror_rate",
    "dst_host_count", "dst_host_same_srv_rate", "dst_host_serror_rate", "dst_host_rerror_rate",
]
# Le modèle ne lit que des nombres
PROTOCOLS = {"tcp": 0, "udp": 1, "icmp": 2}
FLAGS = {
    "SF": 0,        # normale : ouverte, utilisée, fermée
    "S0": 1,        # SYN sans réponse
    "REJ": 2,       # SYN refusé (port fermé)
    "RST": 3,       # coupée
    "OTH": 4,       # autre cas
}


@dataclass
class Connection:
    """Les paquets échangés entre un client et un serveur."""

    protocol: str
    client: tuple                   # (adresse IP, port)
    server: tuple
    last: float = 0                 # date du dernier paquet
    sent: int = 0                   # octets envoyés par le client
    received: int = 0               # octets reçus par le client
    client_flags: set = field(default_factory=set)
    server_flags: set = field(default_factory=set)

    @property
    def flag(self):
        """État de la connexion."""
        client, server = self.client_flags, self.server_flags
        if self.protocol != "TCP" or ("F" in client and "F" in server):
            return "SF"
        if client == {"S"} and not server:
            return "S0"
        if "R" in server and "S" in client and "S" not in server:
            return "REJ"
        return "RST" if "R" in client | server else "OTH"


class FeatureExtractor:
    """Suit les connexions en cours et décrit celles qui sont terminées."""

    def __init__(self, window_s=2):
        self.window_s = window_s
        self.connections = {}               # en cours
        self.history = deque(maxlen=512)    # terminées

    def update(self, packet: PacketInfo) -> None:
        """Ajoute un paquet à sa connexion."""
        if packet.protocol == "ICMP" and packet.icmp_type != 8:
            return      # seules les demandes de ping nous intéressent
        source, target = (packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)
        # Le client est celui qui envoie le SYN ; sinon, celui qui a le plus grand port
        from_client = packet.tcp_flags == "S" or packet.src_port >= packet.dst_port
        client, server = (source, target) if from_client else (target, source)

        ping = packet.timestamp if packet.protocol == "ICMP" else 0     # 1 ping = 1 connexion
        key = (packet.protocol, client, server, ping)
        conn = self.connections.setdefault(key, Connection(packet.protocol, client, server))
        conn.last = packet.timestamp
        if from_client:
            conn.sent += packet.length
            conn.client_flags.update(packet.tcp_flags)
        else:
            conn.received += packet.length
            conn.server_flags.update(packet.tcp_flags)

    def finish(self, now=float("inf")) -> list[dict]:
        """Décrit les connexions terminées, c'est-à-dire silencieuses depuis 2 secondes.

        Une connexion encore ouverte peut se taire plus longtemps : on l'attend 30 secondes.
        """
        ended = [(conn.last, key) for key, conn in self.connections.items()
                 if now - conn.last > (30 if conn.flag == "OTH" else self.window_s)]
        return [self._describe(self.connections.pop(key)) for _, key in sorted(ended)]

    def _describe(self, conn):
        """Les 12 caractéristiques d'une connexion, et qui elle concerne."""
        flag = conn.flag
        self.history.append((conn.last, conn.server, flag))
        recent = [old for old in self.history if conn.last - old[0] <= self.window_s]
        values = [PROTOCOLS[conn.protocol.lower()], FLAGS[flag], conn.sent, conn.received,
                  *self._stats(recent, conn), *self._stats(list(self.history)[-256:], conn)]
        return {"time": conn.last, "source": conn.client[0], "target": conn.server[0],
                **dict(zip(FEATURES, values))}

    def _stats(self, connections, conn):
        """Nombre de connexions vers la même machine, puis part de celles qui sont suspectes."""
        same_host = [(server, flag) for _, server, flag in connections
                     if server[0] == conn.server[0]]
        total = len(same_host)
        return [total,
                sum(server == conn.server for server, _ in same_host) / total,
                sum(flag == "S0" for _, flag in same_host) / total,
                sum(flag == "REJ" for _, flag in same_host) / total]

    def extract(self, packets) -> pd.DataFrame:
        """Transforme une liste de paquets en tableau : une ligne par connexion."""
        for packet in packets:
            self.update(packet)
        return pd.DataFrame(self.finish())

    def align_columns(self, table) -> pd.DataFrame:
        """Garde les 12 colonnes attendues par le modèle, dans le bon ordre."""
        return table[FEATURES]
