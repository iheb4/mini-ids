# Mini-IDS hybride : signatures et apprentissage automatique

Un système de détection d'intrusions en Python. Chaque paquet capturé est analysé par deux méthodes :

- **signatures** : 8 règles écrites dans `rules.yaml` ;
- **Random Forest** : un modèle entraîné sur NSL-KDD, qui classe chaque connexion en `normal` ou `attaque`.

Les alertes sont écrites en JSON avec la date, la source, la cible, la règle et la gravité.

> Les attaques se lancent uniquement dans un laboratoire autorisé.

## Installation

Il faut Python 3.11 ou plus. Pour la capture en direct sous Windows, il faut aussi [Npcap](https://npcap.com).

```powershell
cd mini-ids
python -m venv .venv
.venv\Scripts\activate
cd backend
python -m pip install -r requirements.txt
```

## Utilisation

Depuis le dossier `backend` :

| Commande | Rôle |
|---|---|
| `python app.py` | interface web, sur http://127.0.0.1:5000 |
| `python ids.py --read captures/scenario_mixte.pcap` | analyser un fichier |
| `python ids.py --list` | voir les cartes réseau |
| `python ids.py --iface "Wi-Fi"` | surveiller en direct (terminal administrateur, Ctrl+C pour arrêter) |
| `python generate_attacks.py` | refaire les captures de test |
| `python generate_attacks.py scan_xmas 192.168.56.10` | lancer une vraie attaque dans le laboratoire |
| `python train_model.py` | entraîner le modèle |
| `python evaluate.py` | comparer les deux méthodes |
| `python -m pytest` | lancer les tests |

Exemple d'alerte dans `logs/alerts.json` :

```json
{"timestamp": "2026-12-10T10:00:20.005+01:00", "source": "192.168.56.102", "target": "192.168.56.10",
 "rule": "Scan XMAS", "severity": "high", "method": "signature"}
```

## Organisation

```
backend/
  ids.py, app.py          lancer l'IDS (terminal ou web)
  rules.yaml              les 8 règles
  mini_ids/               le code de l'IDS
    capture.py            1. capturer les paquets
    decoder.py            2. décoder (résultat : packet_info.py)
    rules.py, signature_engine.py     3a. comparer aux règles
    features.py, ml_detector.py       3b. classer avec le Random Forest
    alerts.py             4. donner les alertes et écrire le journal
    controller.py         enchaîne ces étapes
  generate_attacks.py     attaques du laboratoire
  train_model.py          entraînement (expliqué dans notebooks/)
  evaluate.py             comparaison des deux méthodes
  captures/, logs/        captures de test et leurs journaux d'alertes
  data/, models/, results/     NSL-KDD, modèle enregistré, mesures
  tests/                  tests unitaires
frontend/                 pages web
docs/                     diagrammes de classes et de séquence
```

## Résultats

Sur 10 attaques simulées (`python evaluate.py`) :

| Méthode | Attaques détectées | Fausses alertes | F1 |
|---|---|---|---|
| Signatures | 8 / 10 | 0 | 0,89 |
| Random Forest | 9 / 10 | 0 | 0,95 |
| Les deux | 10 / 10 | 0 | 1,00 |

Sur les données de test de NSL-KDD, le Random Forest obtient : précision 0,97, rappel 0,67, F1 0,79.

**Limites** : le trafic du laboratoire est simulé et NSL-KDD est ancien. Sur un vrai réseau, le Random Forest
peut donner de fausses alertes.
