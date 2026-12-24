"""Classe MLDetector : classe les connexions avec le Random Forest entraîné sur NSL-KDD."""

import joblib
import pandas as pd

from mini_ids import IDSError
from mini_ids.alerts import Alert, iso_date
from mini_ids.detector import Detector
from mini_ids.features import FeatureExtractor
from mini_ids.packet_info import PacketInfo
from mini_ids.paths import MODEL_FILE

THRESHOLD = 0.6     # probabilité d'attaque à partir de laquelle on alerte (voir le notebook)


class MLDetector(Detector):
    """Détection par apprentissage automatique."""

    def __init__(self, model_path=MODEL_FILE):
        super().__init__("ml")
        self.model_path = model_path
        self.model = None
        self.extractor = FeatureExtractor()
        self.last_check = 0

    def load_model(self) -> None:
        """Charge le modèle enregistré par train_model.py."""
        try:
            self.model = joblib.load(self.model_path)
        except OSError as error:
            raise IDSError("Modèle absent : lancez python train_model.py") from error

    def analyze(self, packet: PacketInfo) -> list[Alert]:
        """Ajoute le paquet à sa connexion ; chaque seconde, classe les connexions terminées."""
        self.extractor.update(packet)
        if packet.timestamp - self.last_check < 1:
            return []
        self.last_check = packet.timestamp
        return self.classify(self.extractor.finish(packet.timestamp))

    def classify(self, connections) -> list[Alert]:
        """Donne une alerte pour chaque connexion jugée anormale."""
        if not connections:
            return []
        labels, _ = self.predict(pd.DataFrame(connections))
        return [Alert(iso_date(conn["time"]), conn["source"], conn["target"],
                      "Connexion anormale", "medium", self.name)
                for conn, label in zip(connections, labels) if label == "attaque"]

    def predict(self, features) -> tuple:
        """Retourne la classe de chaque connexion et sa probabilité d'être une attaque."""
        table = self.extractor.align_columns(features)
        scores = self.model.predict_proba(table)[:, list(self.model.classes_).index("attaque")]
        labels = ["attaque" if score >= THRESHOLD else "normal" for score in scores]
        return labels, scores
