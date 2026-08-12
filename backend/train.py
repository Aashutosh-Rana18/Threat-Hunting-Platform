"""Shared training utilities and legacy CICIDS 2017 comparison. See day_model.py."""
import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from app.analytics.features import FEATURES
# Keep the legacy comparison separate from the deployed day-calibrated bundle.
VERSION = "cicids2017-v1"
MODEL = Path(__file__).resolve().parent / "models" / "legacy-comparison.joblib"

SEED = 2017


def read_csv(path, labels=False):
    df = pd.read_csv(path, encoding="latin1", skipinitialspace=True,
                     usecols=lambda c: c.strip() in (*FEATURES, "Label"))
    df.columns = df.columns.str.strip()
    x = df[list(FEATURES)].apply(pd.to_numeric, errors="coerce").astype("float32")
    x["attack"] = df.Label.str.strip().str.upper().ne("BENIGN")
    if labels:
        x["family"] = df.Label.str.strip().str.replace(r"[^a-zA-Z0-9]+", " ", regex=True).str.strip()
    return x.loc[df.Label.notna() & (x[list(FEATURES)] >= 0).all(axis=1) &
                 np.isfinite(x[list(FEATURES)]).all(axis=1) & (x["Destination Port"] <= 65535)]


def evaluate(y, predictions):
    tn, fp, fn, tp = confusion_matrix(y, predictions, labels=[False, True]).ravel()
    p, r, f, _ = precision_recall_fscore_support(y, predictions, average="binary", zero_division=0)
    return dict(precision=p, recall=r, f1=f, false_positive_rate=fp / (fp + tn),
                confusion_matrix=[[int(tn), int(fp)], [int(fn), int(tp)]])


def train(folder, replay):
    paths = sorted(folder.glob("*.csv"))
    if not paths:
        raise SystemExit("No CICIDS CSV files")
    df = pd.concat([read_csv(p) for p in paths], ignore_index=True)
    # Split on feature identity to prevent duplicate vectors crossing partitions.
    x = df[list(FEATURES)]
    test = pd.util.hash_pandas_object(x, index=False).mod(5).eq(0)
    train_rows = df[~test].sample(frac=1, random_state=SEED).head(300000)
    held = df[test]
    features = train_rows[list(FEATURES)].to_numpy()
    labels = train_rows.attack.to_numpy()
    xt, yt = held[list(FEATURES)].to_numpy(), held.attack.to_numpy()
    if len(set(labels)) < 2 or len(set(yt)) < 2:
        raise ValueError("Both partitions require benign and attack flows")
    iso = IsolationForest(n_estimators=80, contamination=0.02, random_state=SEED)
    iso.fit(np.log1p(features[~labels]))
    results = {"isolation_forest": evaluate(yt, iso.predict(np.log1p(xt)) == -1)}
    rf = RandomForestClassifier(n_estimators=64, min_samples_leaf=3, max_depth=16, n_jobs=2, random_state=SEED)
    rf.fit(features, labels)
    scores = (100 * rf.predict_proba(xt)[:, 1]).round(4)
    results["random_forest"] = evaluate(yt, scores >= 50)
    rf.n_jobs = 1
    MODEL.parent.mkdir(exist_ok=True)
    joblib.dump(dict(model=rf, features=FEATURES, version=VERSION), MODEL, compress=3)
    metrics = dict(version=VERSION, features=FEATURES, valid_rows=len(df), training=len(labels),
                   benign_training=int(sum(~labels)), held_out=len(yt), held_out_attacks=int(sum(yt)),
                   sources={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}, results=results)
    MODEL.with_suffix(".json").write_text(json.dumps(metrics, indent=2) + "\n")
    print(json.dumps(metrics, indent=2))
    if replay:
        held.assign(expected_score=scores).groupby("attack").sample(n=50, random_state=SEED).to_csv(replay, index=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    train(args.directory, args.replay)
