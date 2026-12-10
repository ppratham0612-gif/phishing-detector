import pandas as pd

df = pd.read_csv("phishing_site_urls.csv")
df.columns = ["url", "label"]
df["label"] = df["label"].map({"bad": 1, "good": 0})
df = df.dropna().drop_duplicates()

# Use a sample so training is fast (remove this line to use everything)
df = df.sample(n=50000, random_state=42) if len(df) > 50000 else df

df.to_csv("urls.csv", index=False)
print(df["label"].value_counts())