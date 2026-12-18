"""Pipeline step 3: train the classifier on the built features."""
import joblib
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from cve_triage.features import build_transformer


def fit_features(train_df, spec, cfg):
    """Fit the transformer on the training split. Returns (transformer, feature matrix)."""
    transformer = build_transformer(spec, cfg["model"].get("tfidf"))
    return transformer, transformer.fit_transform(train_df)


def fit_classifier(transformer, matrix, labels, cfg):
    """Fit the classifier and join it to the transformer, so the model takes raw rows."""
    m = cfg["model"]
    clf = LogisticRegression(random_state=m.get("random_state", 42), **m["params"])
    clf.fit(matrix, labels)
    return Pipeline([("features", transformer), ("clf", clf)])


def train_model(train_df, spec, cfg):
    transformer, matrix = fit_features(train_df, spec, cfg)
    return fit_classifier(transformer, matrix, train_df[spec["label"]], cfg)


def predict_proba(model, df):
    """Return (P(CRITICAL), P(HIGH)) for every row."""
    proba = model.predict_proba(df)
    classes = list(model.classes_)
    return proba[:, classes.index("CRITICAL")], proba[:, classes.index("HIGH")]


def save_model(model, path):
    joblib.dump(model, path)


def load_model(path):
    return joblib.load(path)