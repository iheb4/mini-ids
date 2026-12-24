"""Mini-IDS hybride : signatures (règles YAML) + Random Forest.

Chemin d'un paquet :

    capture.py -> decoder.py -> signature_engine.py et ml_detector.py -> alerts.py

controller.py enchaîne ces étapes. Un fichier = une classe du diagramme de classes.
"""


class IDSError(Exception):
    """Erreur prévue (carte réseau, fichier, règle, modèle), expliquée à l'utilisateur."""
