import pandas as pd
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.tree import DecisionTreeClassifier, plot_tree
from sklearn.metrics import accuracy_score, ConfusionMatrixDisplay

# 1. Load your generated dataset
df = pd.read_csv('network_traffic_dataset.csv')
df['target'] = df['label'].apply(lambda x: 0 if x == 'normal' else 1)

encoders = {}
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col])
    encoders[col] = le

X = df.drop(['label', 'target'], axis=1)
y = df['target']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# 2. Train CART Decision Tree
clf = DecisionTreeClassifier(criterion='gini', max_depth=4, random_state=42)
clf.fit(X_train, y_train)
y_pred = clf.predict(X_test)

print(f"Model Trained Successfully! Accuracy: {accuracy_score(y_test, y_pred)*100:.2f}%")

# 3. Save Confusion Matrix Image for Report
disp = ConfusionMatrixDisplay.from_predictions(y_test, y_pred, display_labels=['Normal', 'Intrusion'], cmap='Blues')
plt.title("Network Intrusion Confusion Matrix")
plt.savefig('confusion_matrix.png', dpi=300, bbox_inches='tight')
plt.close()

# 4. Save Visual Decision Tree Diagram for Report
plt.figure(figsize=(18, 9))
plot_tree(clf, feature_names=list(X.columns), class_names=['Normal', 'Intrusion'], filled=True, rounded=True, fontsize=9)
plt.title("CART Decision Tree for Network Intrusion Detection")
plt.savefig('decision_tree_diagram.png', dpi=300, bbox_inches='tight')
plt.close()

print("Saved 'confusion_matrix.png' and 'decision_tree_diagram.png' in your folder!")

# 5. Interactive Live Prediction Demo
print("\n=== LIVE NETWORK PACKET INTRUSION TESTER ===")
while True:
    choice = input("\nTest a new network packet? (y/n): ").strip().lower()
    if choice != 'y':
        break
    try:
        proto = input("Protocol (tcp / udp / icmp): ").strip().lower()
        serv = input("Service (http / private / domain_u / smtp / ftp / ssh): ").strip().lower()
        flg = input("TCP Flag (SF / S0 / REJ / RSTR): ").strip().upper()
        dur = int(input("Duration in seconds (e.g., 2): "))
        s_bytes = int(input("Source bytes (e.g., 300): "))
        d_bytes = int(input("Destination bytes (e.g., 1200): "))
        f_logins = int(input("Failed login attempts (0 to 5): "))
        cnt = int(input("Connection count (1 to 500): "))
        serr = float(input("SYN error rate (0.0 to 1.0): "))

        sample = pd.DataFrame([{
            'duration': dur,
            'protocol_type': encoders['protocol_type'].transform([proto])[0],
            'service': encoders['service'].transform([serv])[0],
            'flag': encoders['flag'].transform([flg])[0],
            'src_bytes': s_bytes,
            'dst_bytes': d_bytes,
            'failed_logins': f_logins,
            'count': cnt,
            'serror_rate': serr
        }])

        pred = clf.predict(sample)[0]
        if pred == 1:
            print("\n[ALERT] >>> INTRUSION DETECTED! Suspicious network activity.")
        else:
            print("\n[SAFE]  >>> NORMAL TRAFFIC. Connection allowed.")
    except Exception as e:
        print(f"Invalid input ({e}). Please enter valid values from the prompts.")
