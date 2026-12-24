"""PacketDecoder : du paquet Scapy au PacketInfo."""

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from mini_ids.decoder import PacketDecoder


def decode(packet):
    """Décode le paquet comme s'il venait du réseau."""
    return PacketDecoder().decode(Ether(bytes(Ether() / packet)))


def test_tcp():
    ip = IP(src="10.0.0.1", dst="10.0.0.2")
    packet = decode(ip / TCP(sport=1234, dport=80, flags="PA") / "abc")
    assert (packet.src_ip, packet.src_port) == ("10.0.0.1", 1234)
    assert (packet.dst_ip, packet.dst_port) == ("10.0.0.2", 80)
    assert (packet.protocol, packet.tcp_flags, packet.length) == ("TCP", "PA", 3)


def test_flags():
    assert decode(IP() / TCP(flags="FPU")).tcp_flags == "FPU"
    assert decode(IP() / TCP(flags="")).tcp_flags == ""
    assert decode(IP() / TCP(flags="SEC")).tcp_flags == "S"


def test_udp_icmp_and_ipv6():
    assert decode(IP() / UDP(dport=53) / "12345").length == 5
    assert decode(IP() / ICMP(type=8)).icmp_type == 8
    assert decode(IPv6(dst="::2") / TCP()).dst_ip == "::2"


def test_other_packets_are_ignored():
    assert PacketDecoder().decode(Ether() / ARP()) is None
