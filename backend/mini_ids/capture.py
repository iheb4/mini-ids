"""Classe PacketCapture : fournit les paquets d'une carte réseau ou d'un fichier PCAP."""

from scapy.config import conf
from scapy.error import Scapy_Exception
from scapy.sendrecv import sniff
from scapy.utils import PcapReader, wrpcap

from mini_ids import IDSError


class PacketCapture:
    """Capture en direct avec Scapy, ou lecture d'un fichier .pcap."""

    def __init__(self, interface=None, bpf_filter=None, pcap_path=None, read_pcap=None):
        self.interface = interface      # carte à écouter, ex. "Wi-Fi"
        self.bpf_filter = bpf_filter    # filtre, ex. "tcp or icmp"
        self.pcap_path = pcap_path      # fichier où enregistrer la capture
        self.read_pcap = read_pcap      # fichier à lire au lieu d'écouter une carte
        self.running = True

    def start(self, callback, every_second) -> None:
        """Donne chaque paquet à callback(), jusqu'à stop() ou la fin du fichier."""
        try:
            if self.read_pcap:
                with PcapReader(str(self.read_pcap)) as packets:
                    for packet in packets:
                        if not self.running:
                            break
                        callback(packet)
            else:
                socket = conf.L2listen(iface=self.interface, filter=self.bpf_filter)
                while self.running and not socket.closed:
                    self.save_pcap(sniff(opened_socket=socket, prn=callback, timeout=1))
                    every_second()
                socket.close()
        except (OSError, ValueError, Scapy_Exception) as error:
            raise IDSError(f"Capture impossible : {error}\nVérifiez le nom de la carte ou du "
                           "fichier, et lancez le terminal en administrateur.") from error

    def stop(self) -> None:
        """Arrête la capture (au plus tard une seconde après)."""
        self.running = False

    def save_pcap(self, packets) -> None:
        """Ajoute les paquets au fichier d'enregistrement."""
        if packets:
            wrpcap(str(self.pcap_path), packets, append=True)


def list_interfaces():
    """Cartes réseau connectées : {"Wi-Fi": "192.168.1.14", …}."""
    return {card.name: card.ip for card in conf.ifaces.values()
            if card.ip and not card.ip.startswith("169.254")}       # 169.254 = non connectée
