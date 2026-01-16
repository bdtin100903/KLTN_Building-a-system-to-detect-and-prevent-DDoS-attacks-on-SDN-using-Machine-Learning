import json, joblib

MODEL = "/home/kaiz/Desktop/KLTN-Kaiz/modeltest.pkl"
FEATS = "/home/kaiz/Desktop/KLTN-Kaiz/feature_names.json"  # hoặc feature_name.js

clf = joblib.load(MODEL)
feature_names = json.load(open(FEATS, "r"))

print("Model loaded:", type(clf))
print("Num features:", len(feature_names))
print("First 5 features:", feature_names[:5])
