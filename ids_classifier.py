import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

print("Generating NSL-KDD style Network Traffic Dataset...")
np.random.seed(42)
n_samples = 5000

# Create realistic network traffic features (Normal vs DoS, Probe, Brute-Force attacks)
protocols = np.random.choice(['tcp', 'udp', 'icmp'], n_samples, p=[0.7, 0.2, 0.1])
services = np.random.choice(['http', 'private', 'domain_u', 'smtp', 'ftp', 'ssh'], n_samples)
flags = np.random.choice(['SF', 'S0', 'REJ', 'RSTR'], n_samples, p=[0.6, 0.25, 0.1, 0.05])
duration = np.random.exponential(scale=5.0, size=n_samples).astype(int)
src_bytes = np.random.exponential(scale=500, size=n_samples).astype(int)
dst_bytes = np.random.exponential(scale=1200, size=n_samples).astype(int)
failed_logins = np.random.choice([0, 1, 2, 3, 5], n_samples, p=[0.90, 0.04, 0.03, 0.02, 0.01])
count = np.random.randint(1, 511, size=n_samples)
serror_rate = np.round(np.random.uniform(0, 1, size=n_samples), 2)

# Label traffic based on realistic intrusion patterns
labels = []
for i in range(n_samples):
    if flags[i] == 'S0' and serror_rate[i] > 0.7 and count[i] > 100:
        labels.append('DoS_Attack')
    elif failed_logins[i] >= 2:
        labels.append('BruteForce_Attack')
    elif services[i] == 'private' and count[i] > 250 and dst_bytes[i] == 0:
        labels.append('Probe_Scan')
    else:
        labels.append('normal')

df = pd.DataFrame({
    'duration': duration,
    'protocol_type': protocols,
    'service': services,
    'flag': flags,
    'src_bytes': src_bytes,
    'dst_bytes': dst_bytes,
    'failed_logins': failed_logins,
    'count': count,
    'serror_rate': serror_rate,
    'label': labels
})

# Save dataset to CSV so you can submit/inspect it with your project
df.to_csv('network_traffic_dataset.csv', index=False)
print("Saved dataset to 'network_traffic_dataset.csv' (5000 records).")

# Binary Target: 0 = Normal, 1 = Intrusion
df['target'] = df['label'].apply(lambda x: 0 if x == 'normal' else 1)

# Encode categorical columns
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col])

X = df.drop(['label', 'target'], axis=1)
y = df['target']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

print("Training Decision Tree Classifier (CART)...")
clf = DecisionTreeClassifier(criterion='gini', max_depth=6, random_state=42)
clf.fit(X_train, y_train)

y_pred = clf.predict(X_test)

print("\n--- MODEL EVALUATION RESULTS ---")
print(f"Accuracy Score: {accuracy_score(y_test, y_pred) * 100:.2f}%\n")
print("Confusion Matrix:")
print(confusion_matrix(y_test, y_pred))
print("\nClassification Report:")
print(classification_report(y_test, y_pred, target_names=['Normal', 'Intrusion']))

print("\nDecision Tree Rules:")
print(export_text(clf, feature_names=list(X.columns), max_depth=3))
