import pandas as pd

files = [
    "/home/kaiz/Desktop/KLTN-Kaiz/datacollect/cic_data_icmp.csv",
    "/home/kaiz/Desktop/KLTN-Kaiz/datacollect/cis_clean.csv",

]

dfs = []

for f in files:
    print("Đang đọc:", f)
    df = pd.read_csv(f)
    dfs.append(df)

# Gộp theo chiều dọc
merged = pd.concat(dfs, ignore_index=True)

# Lưu lại
merged.to_csv("dataset_merged.csv", index=False)

print("Đã gộp xong! File mới: dataset_merged.csv")
print("Tổng số dòng:", merged.shape[0])
print("Tổng số cột:", merged.shape[1])
