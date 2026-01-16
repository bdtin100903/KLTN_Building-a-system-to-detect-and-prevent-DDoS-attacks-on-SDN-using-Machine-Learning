import joblib, json
import pandas as pd
import numpy as np

MODEL_PATH="/home/kaiz/Desktop/KLTN-Kaiz/model1.pkl"
FEAT_JSON="/home/kaiz/Desktop/KLTN-Kaiz/feature_names.json"

clf = joblib.load(MODEL_PATH)
feature_names = json.load(open(FEAT_JSON))

df = pd.read_csv("/home/kaiz/Desktop/KLTN-Kaiz/dataset_merged.csv")
# lấy 1 mẫu bất kỳ (nhớ drop Class/Label giống train)
X = df.drop(columns=["Class","Label"], errors="ignore")
X = X[feature_names]  # ép đúng thứ tự
x1 = X.iloc[[0]].values.astype(float)

proba = clf.predict_proba(x1)[0,1]
pred  = clf.predict(x1)[0]
print("pred:", pred, "proba:", proba)
