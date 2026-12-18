
import pytest

from backend.app.services import ml_predictor


class FakeModel:

    def __init__(self, classes, probabilities, prediction):
        self.classes_ = classes
        self.probabilities = probabilities
        self.prediction = prediction

    def predict(self, input_data):
        return [self.prediction]

    def predict_proba(self, input_data):
        return [self.probabilities]


@pytest.mark.parametrize(
    "classes, probabilities",
    [
        ([-1, 1], [0.80, 0.20]),
        ([1, -1], [0.20, 0.80]),
    ],
)
def test_probabilities_are_mapped_to_correct_classes(
    monkeypatch,
    classes,
    probabilities
):

    fake_model = FakeModel(
        classes=classes,
        probabilities=probabilities,
        prediction=-1
    )

    monkeypatch.setattr(
        ml_predictor,
        "model",
        fake_model
    )

    result = ml_predictor.predict_phishing({})

    assert result["prediction"] == -1
    assert result["label"] == "phishing"

    assert result["phishing_probability"] == pytest.approx(0.80)
    assert result["legitimate_probability"] == pytest.approx(0.20)

    assert result["confidence"] == pytest.approx(0.80)


def test_legitimate_prediction_probability_mapping(monkeypatch):

    fake_model = FakeModel(
        classes=[-1, 1],
        probabilities=[0.15, 0.85],
        prediction=1
    )

    monkeypatch.setattr(
        ml_predictor,
        "model",
        fake_model
    )

    result = ml_predictor.predict_phishing({})

    assert result["prediction"] == 1
    assert result["label"] == "legitimate"

    assert result["phishing_probability"] == pytest.approx(0.15)
    assert result["legitimate_probability"] == pytest.approx(0.85)

    assert result["confidence"] == pytest.approx(0.85)
