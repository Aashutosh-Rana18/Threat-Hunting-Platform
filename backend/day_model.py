"""Fit and calibrate on Mon-Wed only. Score later dates after freezing."""
import json
import hashlib
from pathlib import Path
import sys

from train import read_csv, evaluate, np, pd, joblib, SEED, FEATURES, RandomForestClassifier

VERSION = "cicids2017-days-v4"
ROOT = Path("/data")
ARTIFACT = Path("/result") / (VERSION+".joblib")
FOLDS = [(("Tuesday", "Wednesday"), "Monday")]
SCHEMAS = {"all": list(range(len(FEATURES))), "no-port": list(range(1,len(FEATURES))),
           "shape": [2,3,4,5,6,7,8,9,12,13]}
FPR_LIMIT=.008


def read_day(day):
    paths=sorted(ROOT.glob(day+"*.csv"))
    if not paths:
        raise ValueError(day)
    return pd.concat([read_csv(f, labels=True) for f in paths],ignore_index=True)


def fit(data, columns):
    rows=data.sample(n=min(len(data),300000),random_state=SEED)
    model=RandomForestClassifier(n_estimators=64,max_depth=16,min_samples_leaf=3,
                                 n_jobs=3,class_weight=None,random_state=SEED)
    model.fit(rows[list(FEATURES)].to_numpy()[:,columns],rows.attack.to_numpy())
    return model, rows


def score(model, columns, frame):
    return np.round(model.predict_proba(frame[list(FEATURES)].to_numpy()[:,columns])[:,1]*100,4)


def develop():
    # Both available attack-bearing development days are needed. Keep Monday
    # entirely independent to estimate the benign tail without reusing training rows.
    days=[read_day(day) for day in ("Tuesday","Wednesday")]
    calibration=read_day("Monday")
    if calibration.attack.any():
        raise ValueError("Unexpected attacks in benign calibration set")
    columns=SCHEMAS["all"]
    model,rows=fit(pd.concat(days,ignore_index=True),columns)
    validation_scores=score(model,columns,calibration)
    cutoff=float(np.quantile(validation_scores,1-FPR_LIMIT,method="higher"))
    threshold=round(cutoff+.0001,4)
    candidates=[dict(schema="all", threshold=threshold, calibration_day="Monday",
                     calibration_rows=len(calibration), benign_fpr=float(np.mean(validation_scores>=threshold)))]
    print("calibration",candidates,flush=True)
    model.n_jobs=1
    ARTIFACT.parent.mkdir(parents=True,exist_ok=True)
    joblib.dump(dict(model=model,version=VERSION,features=FEATURES,columns=columns,threshold=threshold),ARTIFACT,compress=3)
    hashes=pd.util.hash_pandas_object(rows[list(FEATURES)],index=False)
    np.save("/result/overlap.npy",hashes.to_numpy())
    manifest=dict(version=VERSION,folds=FOLDS,selection=candidates,features=FEATURES,columns=columns,threshold=threshold,
                  training_rows=len(rows),sha256=hashlib.sha256(ARTIFACT.read_bytes()).hexdigest())
    ARTIFACT.with_suffix(".json").write_text(json.dumps(manifest,indent=2))


def holdout():
    manifest=json.loads(ARTIFACT.with_suffix(".json").read_text())
    assert manifest["sha256"]==hashlib.sha256(ARTIFACT.read_bytes()).hexdigest()
    bundle=joblib.load(ARTIFACT)
    held=pd.concat([read_day(day) for day in ("Thursday","Friday")],ignore_index=True)
    scores=score(bundle["model"],bundle["columns"],held)
    predicted=scores>=bundle["threshold"]
    sample=held.assign(expected_score=scores,expected_model=VERSION,expected_threshold=bundle["threshold"])
    sample.groupby("attack").sample(n=50,random_state=SEED).to_csv("/result/replay.csv",index=False)
    y=held.attack.to_numpy()
    shared=pd.util.hash_pandas_object(held[list(FEATURES)],index=False).isin(np.load("/result/overlap.npy")).to_numpy()
    families={}
    for label in sorted(held[y].family.unique()):
        selected=~y | (held.family==label).to_numpy()
        families[label]=evaluate(y[selected],predicted[selected])
    report=dict(**manifest,holdout=["Thursday","Friday"],held_out=len(y),overlap=int(shared.sum()),
                pooled=evaluate(y,predicted),without_shared=evaluate(y[~shared],predicted[~shared]),families=families,
                source_sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(ROOT.glob("*.csv"))})
    Path("/result/A01-v4.json").write_text(json.dumps(report,indent=2))
    print(report["pooled"])


if __name__=="__main__":
    {"develop":develop,"holdout":holdout}[sys.argv[1]]()
