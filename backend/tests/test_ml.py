"""FeatureExtractor, MLDetector et ModelTrainer."""

import pytest

from mini_ids.features import FEATURES, FLAGS, FeatureExtractor
from mini_ids.ml_detector import MLDetector
from mini_ids.packet_info import PacketInfo
from train_model import ModelTrainer

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"


def sent(time, flags, port=80, length=0):
    """Un paquet du client."""
    return PacketInfo(time, CLIENT, SERVER, "TCP", 50000, port, flags, length)


def answer(time, flags, port=80, length=0):
    """Un paquet du serveur."""
    return PacketInfo(time, SERVER, CLIENT, "TCP", port, 50000, flags, length)


WEB_VISIT = [sent(0, "S"), answer(0, "SA"), sent(0, "PA", length=300),
             answer(0, "PA", length=4000), sent(0, "FA"), answer(0, "FA")]


def predict(packets):
    """Classe donnée par le modèle à chaque connexion."""
    detector = MLDetector()
    detector.load_model()
    return set(detector.predict(detector.extractor.extract(packets))[0])


@pytest.mark.parametrize("packets, flag", [
    (WEB_VISIT, "SF"),
    ([sent(0, "S")], "S0"),
    ([sent(0, "S"), answer(0, "RA")], "REJ"),
    ([sent(0, "FPU"), answer(0, "RA")], "RST"),
    ([sent(0, "S"), answer(0, "SA")], "OTH"),
])
def test_connection_state(packets, flag):
    table = FeatureExtractor().extract(packets)
    assert table["flag"].tolist() == [FLAGS[flag]]


def test_features():
    extractor = FeatureExtractor()
    table = extractor.extract(WEB_VISIT)
    assert list(extractor.align_columns(table).columns) == FEATURES
    assert (table["src_bytes"][0], table["dst_bytes"][0], table["count"][0]) == (300, 4000, 1)


def test_server_seen_first_is_not_the_client():
    table = FeatureExtractor().extract([answer(0, "SA")])
    assert table["source"][0] == CLIENT


def test_model():
    scan = [packet for port in range(1, 100)
            for packet in (sent(port / 100, "S", port), answer(port / 100, "RA", port))]
    assert predict(WEB_VISIT) == {"normal"}
    assert "attaque" in predict(scan)


def test_training(tmp_path):
    trainer = ModelTrainer()
    trainer.train(trainer.load_dataset("KDDTrain+").sample(5000, random_state=1))
    result = trainer.evaluate(trainer.load_dataset("KDDTest+").sample(2000, random_state=1))
    assert result["precision"] > 0.9 and result["recall"] > 0.5
    trainer.save_joblib(tmp_path / "model.joblib")
    MLDetector(tmp_path / "model.joblib").load_model()
