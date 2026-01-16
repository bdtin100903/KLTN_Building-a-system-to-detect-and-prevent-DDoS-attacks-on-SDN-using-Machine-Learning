import pandas as pd

# ====== CONFIG ======
INPUT_CSV  = "/home/kaiz/Desktop/KLTN-Kaiz/datacollect/cic_data_icmp.csv"         # file gốc
OUTPUT_CSV = "/home/kaiz/Desktop/KLTN-Kaiz/datacollect/cic_data_icmp_clean.csv"    # file sau khi làm sạch

# ====== LOAD DATA ======
df = pd.read_csv(INPUT_CSV)
print("Original rows:", len(df))

# ====== DROP BAD ROWS ======

bad_cond = (
    ((df["Total Fwd Packets"] == 0) & (df["Total Backward Packets"] == 0)) |
    (df["Flow Duration"] <= 1e-5) |
    ((df["Flow Packets/s"] == 0) & (df["Flow Bytes/s"] == 0)) |
    ((df["Packet Length Max"] == 0) & (df["Packet Length Mean"] == 0))
)

bad_rows = df[bad_cond]
print("Bad rows detected:", len(bad_rows))

# ====== REMOVE ======
df_clean = df[~bad_cond].reset_index(drop=True)

print("Rows after cleaning:", len(df_clean))

# ====== SAVE ======
df_clean.to_csv(OUTPUT_CSV, index=False)
print("Saved cleaned dataset to:", OUTPUT_CSV)
