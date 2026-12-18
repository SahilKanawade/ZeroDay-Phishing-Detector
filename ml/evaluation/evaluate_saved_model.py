from pathlib import Path
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    roc_auc_score
)

BASE_DIR = Path(__file__).resolve().parents[1]

DATASET = BASE_DIR / "dataset" / "phishing_dataset.csv"
MODEL = BASE_DIR / "models" / "phishing_model.pkl"

print("Loading dataset...")
data = pd.read_csv(DATASET)

X = data.drop(columns=["result"])
y = data["result"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("Loading existing saved model...")
model = joblib.load(MODEL)

print("\nFEATURE VALIDATION")
print("Dataset features:", len(X.columns))
print("Model expected features:", getattr(model, "n_features_in_", "Unknown"))

if hasattr(model, "feature_names_in_"):
    print("Feature names match:", list(model.feature_names_in_) == list(X.columns))

print("\nEVALUATING SAVED MODEL")
predictions = model.predict(X_test)

print("Accuracy:", round(accuracy_score(y_test, predictions), 4))

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    labels=[-1, 1],
    target_names=["Phishing", "Legitimate"],
    zero_division=0
))

print("Confusion Matrix (rows=actual, columns=predicted)")
print("Order: Phishing (-1), Legitimate (+1)")
print(confusion_matrix(y_test, predictions, labels=[-1, 1]))

if hasattr(model, "predict_proba"):
    probabilities = model.predict_proba(X_test)
    classes = list(model.classes_)

    if -1 in classes:
        phishing_index = classes.index(-1)
        phishing_probabilities = probabilities[:, phishing_index]

        print(
            "\nPhishing ROC-AUC:",
            round(roc_auc_score(
                (y_test == -1).astype(int),
                phishing_probabilities
            ), 4)
        )

print("\nEvaluation complete. The saved model was not retrained.")
