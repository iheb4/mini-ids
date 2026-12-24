"""Entraîne le Random Forest sur NSL-KDD et l'enregistre dans models/model.joblib.

    python train_model.py

Les mêmes étapes sont expliquées dans notebooks/entrainement.ipynb.
"""

import json

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, precision_score, recall_score

from mini_ids.features import FEATURES, FLAGS, PROTOCOLS
from mini_ids.paths import DATA_DIR, MODEL_FILE, MODEL_RESULTS

# Les colonnes de NSL-KDD que l'IDS sait calculer : numéro de colonne et nom
COLUMNS = {
    1: "protocol_type", 3: "flag", 4: "src_bytes", 5: "dst_bytes",
    22: "count", 24: "serror_rate", 26: "rerror_rate", 28: "same_srv_rate",
    31: "dst_host_count", 33: "dst_host_same_srv_rate", 37: "dst_host_serror_rate",
    39: "dst_host_rerror_rate", 41: "label",
}


class ModelTrainer:
    """Prépare les données, entraîne le modèle, le mesure et l'enregistre."""

    def __init__(self):
        self.dataset = DATA_DIR
        self.model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)

    def load_dataset(self, name) -> pd.DataFrame:
        """Lit KDDTrain+ (entraînement) ou KDDTest+ (test)."""
        table = pd.read_csv(self.dataset / f"{name}.txt.gz", header=None, usecols=list(COLUMNS))
        return table.rename(columns=COLUMNS)

    def preprocess(self, table) -> tuple:
        """Retourne les caractéristiques en nombres, et la bonne réponse de chaque ligne."""
        features = table.assign(
            protocol_type=table["protocol_type"].map(PROTOCOLS),
            flag=table["flag"].replace({"RSTO": "RST", "RSTR": "RST", "RSTOS0": "RST"})
                              .map(FLAGS).fillna(FLAGS["OTH"]))
        answers = table["label"].map(lambda label: "normal" if label == "normal" else "attaque")
        return features[FEATURES], answers

    def train(self, table) -> None:
        """Entraîne le Random Forest."""
        self.model.fit(*self.preprocess(table))

    def evaluate(self, table) -> dict:
        """Mesure la précision, le rappel et le F1 du modèle."""
        features, answers = self.preprocess(table)
        predicted = self.model.predict(features)
        return {name: round(score(answers, predicted, pos_label="attaque"), 4)
                for name, score in (("precision", precision_score), ("recall", recall_score),
                                    ("f1", f1_score))}

    def save_joblib(self, path=MODEL_FILE) -> None:
        """Enregistre le modèle."""
        joblib.dump(self.model, path, compress=3)


def main():
    """Toutes les étapes, de la lecture des données à l'enregistrement du modèle."""
    trainer = ModelTrainer()
    trainer.train(trainer.load_dataset("KDDTrain+"))
    results = trainer.evaluate(trainer.load_dataset("KDDTest+"))
    trainer.save_joblib()
    MODEL_RESULTS.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("Résultats sur KDDTest+ :", results)


if __name__ == "__main__":
    main()
