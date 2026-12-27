
import math

import pytest

from backend.app.services import ml_predictor


class FakeModel:

    def __init__(self, classes, probabilities, prediction):
        self.classes_ = classes
        self.probabilities = probabilities
        self.prediction = prediction
        self.last_input = None

    def predict(self, input_data):
        self.last_input = input_data.copy()
        return [self.prediction]

    def predict_proba(self, input_data):
        return [self.probabilities]


def make_features():
    return {
        feature: 0
        for feature in ml_predictor.MODEL_FEATURES
    }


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
    probabilities,
):
    fake_model = FakeModel(
        classes=classes,
        probabilities=probabilities,
        prediction=-1,
    )

    monkeypatch.setattr(ml_predictor, "model", fake_model)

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
        prediction=1,
    )

    monkeypatch.setattr(ml_predictor, "model", fake_model)

    result = ml_predictor.predict_phishing({})

    assert result["prediction"] == 1
    assert result["label"] == "legitimate"
    assert result["phishing_probability"] == pytest.approx(0.15)
    assert result["legitimate_probability"] == pytest.approx(0.85)
    assert result["confidence"] == pytest.approx(0.85)


def test_model_receives_exact_30_feature_schema(monkeypatch):
    fake_model = FakeModel(
        classes=[-1, 1],
        probabilities=[0.30, 0.70],
        prediction=1,
    )

    monkeypatch.setattr(ml_predictor, "model", fake_model)

    features = make_features()
    ml_predictor.predict_phishing(features)

    assert list(fake_model.last_input.columns) == (
        ml_predictor.MODEL_FEATURES
    )
    assert len(fake_model.last_input.columns) == 30


def test_missing_features_are_reported(monkeypatch):
    fake_model = FakeModel(
        classes=[-1, 1],
        probabilities=[0.20, 0.80],
        prediction=1,
    )

    monkeypatch.setattr(ml_predictor, "model", fake_model)

    result = ml_predictor.predict_phishing({})

    assert result["input_complete"] is False
    assert result["missing_features"] == ml_predictor.MODEL_FEATURES
    assert result["invalid_features"] == []


def test_complete_feature_input_is_reported(monkeypatch):
    fake_model = FakeModel(
        classes=[-1, 1],
        probabilities=[0.70, 0.30],
        prediction=-1,
    )

    monkeypatch.setattr(ml_predictor, "model", fake_model)

    result = ml_predictor.predict_phishing(make_features())

    assert result["input_complete"] is True
    assert result["missing_features"] == []
    assert result["invalid_features"] == []


@pytest.mark.parametrize(
    "invalid_value",
    [
        None,
        "invalid",
        True,
        float("nan"),
        float("inf"),
        -float("inf"),
    ],
)
def test_invalid_feature_values_are_reported(
    monkeypatch,
    invalid_value,
):
    fake_model = FakeModel(
        classes=[-1, 1],
        probabilities=[0.60, 0.40],
        prediction=-1,
    )

    monkeypatch.setattr(ml_predictor, "model", fake_model)

    features = make_features()
    features["url_length"] = invalid_value

    result = ml_predictor.predict_phishing(features)

    assert result["input_complete"] is False
    assert "url_length" in result["invalid_features"]
    assert fake_model.last_input.iloc[0]["url_length"] == 0


def test_oversized_integer_is_rejected_without_crashing():
    assert ml_predictor._valid_numeric_value(10**10000) is False


def test_oversized_integer_feature_is_reported_and_neutralized(
    monkeypatch,
):
    fake_model = FakeModel(
        classes=[-1, 1],
        probabilities=[0.60, 0.40],
        prediction=-1,
    )

    monkeypatch.setattr(ml_predictor, "model", fake_model)

    features = make_features()
    features["url_length"] = 10**10000

    result = ml_predictor.predict_phishing(features)

    assert result["input_complete"] is False
    assert "url_length" in result["invalid_features"]
    assert fake_model.last_input.iloc[0]["url_length"] == 0


def test_known_unavailable_features_are_reported(monkeypatch):
    fake_model = FakeModel(
        classes=[-1, 1],
        probabilities=[0.40, 0.60],
        prediction=1,
    )

    monkeypatch.setattr(ml_predictor, "model", fake_model)

    result = ml_predictor.predict_phishing(make_features())

    assert (
        result["known_unavailable_features"]
        == ml_predictor.KNOWN_UNAVAILABLE_FEATURES
    )


def test_non_dictionary_input_is_rejected(monkeypatch):
    fake_model = FakeModel(
        classes=[-1, 1],
        probabilities=[0.50, 0.50],
        prediction=1,
    )

    monkeypatch.setattr(ml_predictor, "model", fake_model)

    with pytest.raises(TypeError):
        ml_predictor.predict_phishing(None)


def test_confidence_fallback_without_classes_attribute(monkeypatch):
    class ModelWithoutClasses:

        def predict(self, input_data):
            return [-1]

        def predict_proba(self, input_data):
            return [[0.85, 0.15]]

    monkeypatch.setattr(
        ml_predictor,
        "model",
        ModelWithoutClasses(),
    )

    result = ml_predictor.predict_phishing(make_features())

    assert result["prediction"] == -1
    assert result["label"] == "phishing"
    assert result["confidence"] == pytest.approx(0.85)
    assert result["phishing_probability"] is None
    assert result["legitimate_probability"] is None


def test_explainability_shares_loaded_model_instance():
    from backend.app.services import explainability

    assert explainability.model is ml_predictor.model


def test_production_model_accepts_unmeasured_features_as_nan():
    features = {feature: 1 for feature in ml_predictor.MODEL_FEATURES}
    result = ml_predictor.predict_phishing(
        features,
        unmeasured_features=ml_predictor.KNOWN_UNAVAILABLE_FEATURES,
        raw_url="https://paypal.com.evil.xyz/login",
    )
    assert result["label"] == "phishing"
    assert 0.5 <= result["phishing_probability"] <= 0.995
    assert result["confidence"] <= 0.995


@pytest.mark.parametrize(
    "phishing_url",
    [
        "https://paypal.com.evil.xyz/login",
        "https://paypa1.top/verify",
        "https://login.microsoft.attacker.tk/password",
        "https://secure-paypal-login.xyz/verify",
        "https://xk9z2m4p7q1w.trycloudflare.com/urgent-login",
        "http://192.0.2.1/login",
        "https://0000000000c0.x9xcax2a.workers.dev",
    ],
)
def test_worldwide_model_detects_real_phishing_urls(phishing_url):
    features = {feature: 1 for feature in ml_predictor.MODEL_FEATURES}
    result = ml_predictor.predict_phishing(features, raw_url=phishing_url)
    assert result["label"] == "phishing"
    assert result["confidence"] < 1.0


@pytest.mark.parametrize(
    "legit_url",
    [
        "https://google.com",
        "https://support.google.com/accounts/login",
        "https://www.amazon.in/gp/css/homepage.html",
        "https://docs.python.org/3/",
        "https://www.usa.gov",
        "https://example.com",
    ],
)
def test_worldwide_model_accepts_legitimate_urls(legit_url):
    features = {feature: 1 for feature in ml_predictor.MODEL_FEATURES}
    result = ml_predictor.predict_phishing(features, raw_url=legit_url)
    assert result["label"] == "legitimate"
    assert result["confidence"] < 1.0


def test_local_feature_contributions_explain_single_url():
    features = {feature: 1 for feature in ml_predictor.MODEL_FEATURES}
    contributions = ml_predictor.explain_local_contributions(
        features,
        unmeasured_features=ml_predictor.KNOWN_UNAVAILABLE_FEATURES,
        raw_url="https://paypal.com.evil.xyz/login",
    )
    assert isinstance(contributions, list)
    assert len(contributions) > 0
    assert all(
        "feature" in item and "impact" in item and item["direction"] in {"phishing", "legitimate"}
        for item in contributions
    )
