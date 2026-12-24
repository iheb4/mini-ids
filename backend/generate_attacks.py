"""Fabrique les attaques du laboratoire.

    python generate_attacks.py                              écrit les captures de test
    python generate_attacks.py scan_xmas 192.168.56.10      envoie une vraie attaque (labo)

La première commande n'envoie rien : elle écrit des fichiers .pcap dans captures/.
"""

import ipaddress
import random
import sys

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.sendrecv import send
from scapy.utils import wrpcap

from mini_ids.paths import CAPTURES_DIR

# Réseau simulé : 192.168.56.0/24, le réseau privé de VirtualBox
SERVER = "192.168.56.10"
DNS_SERVER = "192.168.56.2"
CLIENTS = [f"192.168.56.{number}" for number in range(20, 26)]
OPEN_PORTS = (22, 80, 443)
START = 1796889600      # 10 décembre 2026, 09:00 à Tunis

# Attaque : (titre, adresse de l'attaquant, nombre de paquets, paquets par seconde)
ATTACKS = {
    "scan_syn": ("Scan SYN (nmap -sS)", "192.168.56.101", 1000, 500),
    "scan_xmas": ("Scan XMAS (nmap -sX)", "192.168.56.102", 500, 400),
    "scan_null": ("Scan NULL (nmap -sN)", "192.168.56.103", 500, 400),
    "scan_fin": ("Scan FIN (nmap -sF)", "192.168.56.104", 500, 400),
    "scan_udp": ("Scan UDP (nmap -sU)", "192.168.56.105", 200, 100),
    "ping_sweep": ("Ping sweep (nmap -sn)", "192.168.56.106", 254, 100),
    "flood_icmp": ("Flood ICMP (hping3 -1)", "192.168.56.107", 1500, 750),
    "flood_syn": ("Flood SYN (hping3 -S)", "192.168.56.108", 3000, 1500),
    "scan_lent": ("Scan SYN lent (nmap -T1)", "192.168.56.109", 70, 0.5),
    "scan_ack": ("Scan ACK (nmap -sA)", "192.168.56.110", 300, 300),
}
SCAN_FLAGS = {"scan_syn": "S", "scan_lent": "S", "scan_xmas": "FPU", "scan_null": "",
              "scan_fin": "F", "scan_ack": "A"}

# Une capture sans attaque, une par attaque, et une qui les contient toutes
CAPTURES = {"trafic_normal": [], **{name: [name] for name in ATTACKS},
            "scenario_mixte": list(ATTACKS)}


# ---------------------------------------------------------------- trafic normal
def normal_traffic(start, duration):
    """Visites web, questions DNS et pings des clients : liste de (date, paquet)."""
    packets = []
    for client in CLIENTS:
        time = start + random.uniform(0, 5)
        while time < start + duration:
            packets += dns_question(time, client) + web_visit(time + 0.05, client)
            time += random.uniform(3, 20)
        packets += [(start + 10 + second, IP(src=client, dst=SERVER) / ICMP() / bytes(32))
                    for second in range(4)]
    return packets


def dns_question(time, client):
    """Une question DNS et sa réponse."""
    port, question = random.randint(49152, 65000), DNSQR(qname="intranet.lab")
    return [
        (time, IP(src=client, dst=DNS_SERVER) / UDP(sport=port, dport=53) / DNS(qd=question)),
        (time + 0.01, IP(src=DNS_SERVER, dst=client) / UDP(sport=53, dport=port)
         / DNS(qr=1, qd=question)),
    ]


def web_visit(time, client):
    """Une connexion web complète : ouverture, question, réponse, fermeture."""
    ports = {"sport": random.randint(49152, 65000), "dport": random.choice([80, 443])}
    back = {"sport": ports["dport"], "dport": ports["sport"]}
    question, answer = random.randint(250, 900), random.randint(500, 30000)
    seq, ack = random.randint(1, 10**9), random.randint(1, 10**9)
    steps = [("client", "S", 0), ("server", "SA", 0), ("client", "A", 0),
             ("client", "PA", question)]
    steps += [("server", "A", 1400)] * (answer // 1400) + [("server", "PA", answer % 1400)]
    steps += [("client", "FA", 0), ("server", "FA", 0), ("client", "A", 0)]

    packets = []
    for sender, flags, size in steps:
        if sender == "client":
            packet = IP(src=client, dst=SERVER) / TCP(**ports, flags=flags, seq=seq, ack=ack)
            seq += size + ("S" in flags or "F" in flags)
        else:
            packet = IP(src=SERVER, dst=client) / TCP(**back, flags=flags, seq=ack, ack=seq)
            ack += size + ("S" in flags or "F" in flags)
        packets.append((time, packet / bytes(size)))
        time += random.uniform(0.001, 0.02)
    return packets


# -------------------------------------------------------------------- attaques
def attack_packets(name, target, source=None):
    """Paquets envoyés par l'attaquant."""
    count = ATTACKS[name][2]
    ip, port = IP(src=source, dst=target), random.randint(40000, 60000)
    if name == "ping_sweep":
        network = target.rsplit(".", 1)[0]
        return [IP(src=source, dst=f"{network}.{number}") / ICMP() for number in range(1, 255)]
    if name == "flood_icmp":
        return [ip / ICMP(seq=number) / bytes(56) for number in range(count)]
    if name == "flood_syn":
        return [ip / TCP(sport=random.randint(1024, 65535), dport=80, flags="S")
                for _ in range(count)]
    ports = random.sample(range(1, 1025), count)
    if name == "scan_udp":
        return [ip / UDP(sport=port, dport=number) for number in ports]
    return [ip / TCP(sport=port, dport=number, flags=SCAN_FLAGS[name]) for number in ports]


def reply(packet, name):
    """Ce que répond la machine visée (None = rien)."""
    back = IP(src=packet.dst, dst=packet.src)
    if ICMP in packet:
        exists = packet.dst in (SERVER, DNS_SERVER, *CLIENTS)
        return back / ICMP(type=0, seq=packet[ICMP].seq) / packet[ICMP].payload if exists else None
    if UDP in packet or name == "flood_syn":
        return None                                     # port UDP muet, ou serveur saturé
    flags = "RA"                                        # port fermé : refus
    if name == "scan_ack":
        flags = "R"
    elif packet.dport in OPEN_PORTS:
        if SCAN_FLAGS[name] != "S":
            return None                                 # port ouvert : XMAS, NULL et FIN ignorés
        flags = "SA"
    return back / TCP(sport=packet.dport, dport=packet.sport, flags=flags, ack=packet.seq + 1)


def write_capture(name):
    """Écrit captures/<nom>.pcap : du trafic normal et les attaques demandées."""
    random.seed(name)       # même nom = toujours la même capture
    start = START + 1800 * list(CAPTURES).index(name)
    packets, time = [], start + 20
    for attack in CAPTURES[name]:
        _, attacker, _, rate = ATTACKS[attack]
        for packet in attack_packets(attack, SERVER, attacker):
            packets.append((time, packet))
            answer = reply(packet, attack)
            if answer:
                packets.append((time + 0.0005, answer))
            time += 1 / rate
        time += 35
    packets += normal_traffic(start, max(time - start, 120))

    packets.sort(key=lambda dated: dated[0])
    for date, packet in packets:
        packet.time = date
    CAPTURES_DIR.mkdir(exist_ok=True)
    wrpcap(str(CAPTURES_DIR / f"{name}.pcap"), [packet for _, packet in packets])
    print(f"{name}.pcap : {len(packets)} paquets")


def send_attack(name, target):
    """Envoie réellement une attaque, seulement vers une adresse privée."""
    try:
        private = ipaddress.ip_address(target).is_private
    except ValueError:
        private = False
    if not private:
        sys.exit("Refusé : ce n'est pas une adresse de laboratoire.")
    if input(f"{ATTACKS[name][0]} vers {target}. Machine autorisée ? [o/N] ") != "o":
        sys.exit("Annulé.")
    send(attack_packets(name, target), inter=0.005, verbose=False)
    print("Attaque envoyée.")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        for capture in CAPTURES:
            write_capture(capture)
    elif len(sys.argv) == 3 and sys.argv[1] in ATTACKS:
        send_attack(sys.argv[1], sys.argv[2])
    else:
        sys.exit(f"{__doc__}\nAttaques : {', '.join(ATTACKS)}")
