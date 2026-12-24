"""Classe PacketDecoder : transforme un paquet Scapy en PacketInfo."""

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Padding

from mini_ids.packet_info import PacketInfo


class PacketDecoder:
    """Lit les en-têtes IP, TCP, UDP et ICMP."""

    def __init__(self):
        self.layers = [IP, IPv6]

    def decode(self, raw_pkt) -> PacketInfo | None:
        """Retourne un PacketInfo, ou None si le paquet n'est ni TCP, ni UDP, ni ICMP."""
        ip = next((raw_pkt[layer] for layer in self.layers if layer in raw_pkt), None)
        if ip is None:
            return None
        packet = PacketInfo(float(raw_pkt.time), ip.src, ip.dst)

        if self.is_tcp(raw_pkt):
            layer, packet.protocol = raw_pkt[TCP], "TCP"
            packet.tcp_flags = str(layer.flags & 0x3F)      # sans ECE et CWR (congestion)
        elif UDP in raw_pkt:
            layer, packet.protocol = raw_pkt[UDP], "UDP"
        elif self.is_icmp(raw_pkt):
            layer, packet.protocol = raw_pkt[ICMP], "ICMP"
            packet.icmp_type = layer.type
        else:
            return None

        if packet.protocol != "ICMP":
            packet.src_port, packet.dst_port = layer.sport, layer.dport
        padding = len(raw_pkt[Padding]) if Padding in raw_pkt else 0    # zéros de remplissage
        packet.length = len(layer.payload) - padding
        return packet

    def is_tcp(self, raw_pkt) -> bool:
        """Vrai si le paquet contient du TCP."""
        return TCP in raw_pkt

    def is_icmp(self, raw_pkt) -> bool:
        """Vrai si le paquet contient de l'ICMP."""
        return ICMP in raw_pkt
