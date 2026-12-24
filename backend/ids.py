"""Mini-IDS en ligne de commande.

    python ids.py --list                                 cartes réseau de la machine
    python ids.py --iface "Wi-Fi"                        capture en direct (Ctrl+C pour arrêter)
    python ids.py --read captures/scenario_mixte.pcap    analyse d'un fichier
"""

import argparse
import signal
import sys

from mini_ids import IDSError
from mini_ids.capture import list_interfaces
from mini_ids.controller import IDSController
from mini_ids.paths import RULES_FILE


def main():
    """Lit les options, lance l'IDS et affiche le résumé."""
    parser = argparse.ArgumentParser(description="Mini-IDS : signatures + Random Forest.")
    parser.add_argument("--iface", help="carte réseau à écouter")
    parser.add_argument("--read", metavar="PCAP", help="fichier à analyser")
    parser.add_argument("--filter", help="filtre de capture, ex. \"tcp or icmp\"")
    parser.add_argument("--rules", default=RULES_FILE, help="fichier de règles")
    parser.add_argument("--list", action="store_true", help="afficher les cartes réseau")
    args = parser.parse_args()

    if args.list:
        for name, address in list_interfaces().items():
            print(f"{address:16} {name}")
        return
    try:
        ids = IDSController(args.iface, args.read, args.filter, args.rules)
        signal.signal(signal.SIGINT, lambda *_: ids.stop())     # Ctrl+C
        print("Surveillance en cours…")
        summary = ids.run()
    except IDSError as error:
        sys.exit(f"Erreur. {error}")
    print("Résumé :", ", ".join(f"{name} {count}" for name, count in summary.items()))


if __name__ == "__main__":
    main()
