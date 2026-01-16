import os
import time
from datetime import timedelta
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")  # dùng backend không cần GUI
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.tree import DecisionTreeClassifier, plot_tree
from sklearn.metrics import (
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    roc_curve,
)

import joblib


# ===================== CẤU HÌNH =====================

DATA_CSV = "/home/kaiz/Desktop/KLTN-Kaiz/dataset_merged.csv"  

# Thư mục lưu hình
FIG_DIR = "/home/kaiz/Desktop/KLTN-Kaiz/figs_test"

# Đường dẫn lưu model
MODEL_PATH = "/home/kaiz/Desktop/KLTN-Kaiz/modeltest111.pkl"

# Random seed cố định cho reproducibility
RANDOM_STATE = 42


# ===================== HÀM HỖ TRỢ =====================

def ensure_dir(path: str):
    """Tạo thư mục nếu chưa tồn tại."""
    if path and not os.path.exists(path):
        os.makedirs(path, exist_ok=True)


def detect_label_column(df: pd.DataFrame) -> str:
    """
    Tự động tìm cột nhãn. Ưu tiên: 'Class', 'Label', 'label', 'class'
    Nếu không tìm thấy thì raise error.
    """
    candidates = ["Class", "Label", "label", "class", "Attack_label", "attack_label"]
    for col in candidates:
        if col in df.columns:
            print(f"[INFO] Detected label column: {col}")
            return col
    raise ValueError(
        f"[ERROR] Could not detect label column. "
        f"Tried: {candidates}. Current columns: {list(df.columns)[:10]} ..."
    )


def map_labels(y_raw: pd.Series) -> np.ndarray:
    """
    Map nhãn raw sang 0/1.
    - Attack/Benign (string)
    - 0/1 (int) thì giữ nguyên
    - Nếu có nhãn khác, cảnh báo & loại bỏ.
    """
    print("[CHECK] Unique raw labels (sample up to 10):", y_raw.unique()[:10])

    # Nếu là số và chỉ có 0/1 -> giữ nguyên
    if pd.api.types.is_numeric_dtype(y_raw):
        uniq = sorted(y_raw.unique())
        if set(uniq).issubset({0, 1}):
            print("[INFO] Numeric labels detected (0/1). Keeping as-is.")
            return y_raw.astype(np.int8).values

    # Map Attack/Benign
    raw = y_raw.astype(str).str.strip().str.lower()
    attack_aliases = {"attack", "ddos", "malicious", "0"}
    benign_aliases = {"benign", "normal", "legit", "1"}

    mapped = []
    dropped = 0
    for v in raw:
        if v in attack_aliases:
            mapped.append(1)
        elif v in benign_aliases:
            mapped.append(0)
        else:
            mapped.append(None)
            dropped += 1

    mapped = pd.Series(mapped, index=y_raw.index)
    if dropped > 0:
        print(f"[WARN] Found {dropped} rows with unmapped labels. They will be dropped.")
        mapped = mapped.dropna()
    else:
        print("[CHECK] Dropped (unmapped) rows: 0")

    return mapped.astype(np.int8).values


def load_and_preprocess(csv_path: str):
    """Đọc CSV, tiền xử lý, trả về X, y, feature_names."""
    print("Loading dataset ...")
    df = pd.read_csv(csv_path)

    # Detect label column
    label_col = detect_label_column(df)
    y_raw = df[label_col]
    print("[CHECK] Raw label value counts (top 10):")
    print(y_raw.value_counts().head(10))

    # Map labels -> 0/1
    y_mapped = map_labels(y_raw)

    # Loại bỏ các dòng bị drop nhãn (nếu có)
    if len(y_mapped) != len(df):
        df = df.loc[y_mapped.index]
    print(f"[CHECK] Mapped label counts: {dict(pd.Series(y_mapped).value_counts())}")

    # Xóa cột nhãn khỏi X
    df_features = df.drop(columns=[label_col])

    # Xóa cột kiểu object (không phải số) – trừ khi bạn muốn one-hot
    non_numeric_cols = [
        c for c in df_features.columns
        if not pd.api.types.is_numeric_dtype(df_features[c])
    ]
    if non_numeric_cols:
        print(f"[INFO] Dropping non-numeric columns: {non_numeric_cols}")
        df_features = df_features.drop(columns=non_numeric_cols)

    # Xoá cột index rác nếu có
    junk_cols = [c for c in df_features.columns if c.lower().startswith("unnamed")]
    if junk_cols:
        print(f"[INFO] Dropping junk columns: {junk_cols}")
        df_features = df_features.drop(columns=junk_cols)

    X = df_features.values.astype(float)
    feature_names = list(df_features.columns)

    print(f"[INFO] Final rows kept: {X.shape[0]} | features: {X.shape[1]}")

    return X, y_mapped, feature_names


def plot_confusion_matrix(cm, classes, out_path: str):
    ensure_dir(os.path.dirname(out_path))
    plt.figure(figsize=(5, 4))
    plt.imshow(cm, interpolation="nearest", cmap=plt.cm.Blues)
    plt.title("Confusion Matrix")
    plt.colorbar()
    tick_marks = np.arange(len(classes))
    plt.xticks(tick_marks, classes)
    plt.yticks(tick_marks, classes)

    thresh = cm.max() / 2.0
    for i, j in np.ndindex(cm.shape):
        plt.text(
            j,
            i,
            format(cm[i, j], "d"),
            horizontalalignment="center",
            color="white" if cm[i, j] > thresh else "black",
        )

    plt.tight_layout()
    plt.ylabel("True label")
    plt.xlabel("Predicted label")
    plt.savefig(out_path, bbox_inches="tight")
    plt.close()
    print(f"Saved: {out_path}")


def plot_roc(y_true, y_score, out_path: str):
    ensure_dir(os.path.dirname(out_path))

    fpr, tpr, _ = roc_curve(y_true, y_score)
    auc = roc_auc_score(y_true, y_score)

    plt.figure(figsize=(5, 4))
    plt.plot(fpr, tpr, label=f"ROC curve (AUC = {auc:.4f})")
    plt.plot([0, 1], [0, 1], "k--")
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("Receiver Operating Characteristic")
    plt.legend(loc="lower right")
    plt.grid(True, linestyle="--", alpha=0.4)
    plt.savefig(out_path, bbox_inches="tight")
    plt.close()
    print(f"Saved: {out_path}")


def plot_tree_preview(model, feature_names, out_path: str, max_depth=3):
    ensure_dir(os.path.dirname(out_path))

    plt.figure(figsize=(16, 9))
    plot_tree(
        model,
        feature_names=feature_names,
        class_names=["Benign", "Attack"],
        filled=True,
        max_depth=max_depth,
        fontsize=6,
    )
    plt.title("Decision Tree (preview)")
    plt.savefig(out_path, bbox_inches="tight")
    plt.close()
    print(f"Saved: {out_path}")


# ===================== MAIN FLOW =====================

def main():
    start_time = time.time()

    # 1) Load & preprocess
    X, y, feature_names = load_and_preprocess(DATA_CSV)
    import json

    with open("/home/kaiz/Desktop/KLTN-Kaiz/feature_names.json", "w") as f:
        json.dump(feature_names, f, indent=2)

    print("Saved feature_names.json")

    print(f"Loaded shape (after sampling & filtering): {X.shape}")

    # 2) Train/Test split
    print("Flow Training ...")
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    print(f"[STATS] Train size: {len(X_train)} | Test size: {len(X_test)}")
    print("[STATS] Train counts:", {k: int(v) for k, v in pd.Series(y_train).value_counts().items()})
    print("[STATS] Test  counts:", {k: int(v) for k, v in pd.Series(y_test).value_counts().items()})

    # 3) Train model – Decision Tree
    clf = DecisionTreeClassifier(
        max_depth=None,          # hoặc 25 nếu bạn muốn cố định
        min_samples_split=2,
        min_samples_leaf=1,
        random_state=RANDOM_STATE,
        class_weight=None,       # hoặc "balanced" nếu data lệch nhiều
    )
    clf.fit(X_train, y_train)

    # 4) Evaluate
    y_pred = clf.predict(X_test)

    # Nếu model có predict_proba và y_test có đủ 2 lớp: tính AUC
    auc_score = None
    if hasattr(clf, "predict_proba") and len(np.unique(y_test)) == 2:
        y_proba = clf.predict_proba(X_test)[:, 1]
        try:
            auc_score = roc_auc_score(y_test, y_proba)
        except Exception as e:
            print("[WARN] Could not compute AUC:", e)
            auc_score = None
    else:
        print("[INFO] AUC skipped (model không có predict_proba hoặc y_test chỉ có 1 lớp).")

    cm = confusion_matrix(y_test, y_pred)
    print("-" * 78)
    print("confusion matrix")
    print(cm)

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)

    print(f"success accuracy = {acc * 100:.2f} %")
    print(f"Precision score = {prec * 100:.2f} %")
    print(f"Recall score = {rec * 100:.2f} %")
    print(f"F1 score = {f1 * 100:.2f} %")

    # 5) Cross-validation
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    cv_scores = cross_val_score(clf, X, y, cv=skf, scoring="accuracy")
    print(f"cross-validation score = {np.mean(cv_scores) * 100:.2f} %")

    if auc_score is not None:
        print(f"AUC score = {auc_score * 100:.2f} %")
    else:
        print("AUC score = N/A")

    print("-" * 78)
    print("Train class 0: ", int((y_train == 0).sum()))
    print("Train class 1: ", int((y_train == 1).sum()))
    print("Test class 0:  ", int((y_test == 0).sum()))
    print("Test class 1:  ", int((y_test == 1).sum()))

    # 6) Vẽ & lưu hình
    ensure_dir(FIG_DIR)
    cm_path = os.path.join(FIG_DIR, "confusion_matrix.png")
    plot_confusion_matrix(cm, classes=["Benign", "Attack"], out_path=cm_path)

    if auc_score is not None:
        roc_path = os.path.join(FIG_DIR, "roc_curve.png")
        plot_roc(y_test, y_proba, out_path=roc_path)

    tree_path = os.path.join(FIG_DIR, "decision_tree_preview.png")
    plot_tree_preview(clf, feature_names, out_path=tree_path, max_depth=3)

    # 7) In depth + leaves + feature importance
    print("Tree depth: ", clf.get_depth())
    print("Number of leaves: ", clf.get_n_leaves())

    importances = clf.feature_importances_
    idx_sorted = np.argsort(importances)[::-1]
    print("[Top feature importances]")
    for idx in idx_sorted[:15]:
        print(f"{feature_names[idx]} {importances[idx]:.6f}")

    # 8) Save model
    joblib.dump(clf, MODEL_PATH)
    print(f"Saved model to {os.path.abspath(MODEL_PATH)}")

    end_time = time.time()
    elapsed = timedelta(seconds=end_time - start_time)
    print(f"Training time: {elapsed}")


if __name__ == "__main__":
    main()
