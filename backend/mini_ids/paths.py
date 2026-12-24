"""Emplacement des fichiers du projet."""

from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
FRONTEND = BACKEND.parent / "frontend"

RULES_FILE = BACKEND / "rules.yaml"
CAPTURES_DIR = BACKEND / "captures"
DATA_DIR = BACKEND / "data" / "nsl-kdd"
MODEL_FILE = BACKEND / "models" / "model.joblib"
ALERTS_FILE = BACKEND / "logs" / "alerts.json"
MODEL_RESULTS = BACKEND / "results" / "model.json"
IDS_RESULTS = BACKEND / "results" / "evaluation.json"
