# 🛡️ Decision Tree-Based Network Intrusion Classification System

An interpretable Artificial Intelligence & Cybersecurity project built using the **Classification and Regression Trees (CART)** supervised machine learning algorithm in Python on **Kali Linux**. The system analyzes network connection features to classify live or batch traffic as **Normal (`[SAFE]`)** or **Intrusion (`[ALERT]`)** with up to **99.60% accuracy**.

---

## 👨‍💻 Author & Academic Details
* **Name:** Yuhana Nayak
* **Roll Number:** 202568100
* **Program:** Master of Computer Applications (MCA — 3rd Semester)
* **Institution:** NIST University, Berhampur, Odisha

---

## 🎯 Project Objectives
1. Preprocess a structured dataset of **5,000 labeled network traffic records** modeled on NSL-KDD attributes.
2. Train a depth-pruned **CART Decision Tree** classifier using **Gini Impurity** splitting criteria to prevent overfitting.
3. Extract transparent, human-readable `If-Then` security rules for **Brute-Force** and **SYN-Flood DoS** attack detection.
4. Provide a real-time interactive CLI packet evaluator (`[SAFE]` vs. `[ALERT]`).

---

## 📊 Dataset & Feature Architecture (`network_traffic_dataset.csv`)
* **Total Records:** 5,000 (`4,428` Normal, `306` DoS Attacks, `266` Brute-Force Attacks)
* **Train / Test Split:** 80% Training (`4,000` rows) | 20% Testing (`1,000` rows)
* **9 Input Features Analyzed:**
  * **Connection Basics:** `duration`, `protocol_type` (`tcp`, `udp`, `icmp`), `service` (`http`, `private`, `ssh`, `ftp`, `smtp`, `domain_u`), `flag` (`SF`, `S0`, `REJ`, `RSTR`)
  * **Data Volume:** `src_bytes`, `dst_bytes`
  * **Attack Indicators:** `failed_logins`, `count` (2-sec connection volume), `serror_rate` (`SYN` error rate)

---

## 📈 Experimental Results
* **Testing Accuracy:** **98.20%** (`max_depth=4`) to **99.60%** (`max_depth=6`)
* **Confusion Matrix (1,000 Unseen Test Packets):**
  * **870 True Negatives:** Normal traffic allowed
  * **112 True Positives:** Cyberattacks accurately caught
  * **15 False Positives** | **3 False Negatives**
* **Top Rules Learned Automatically:**
  * `failed_logins > 1.5` → Immediately isolates Brute-Force credential attacks (`Gini = 0.0`).
  * `serror_rate > 0.715` & `flag == S0` → Isolates SYN-Flood Denial-of-Service attacks.

### Visual Outputs
![Confusion Matrix](confusion_matrix.png)
![Decision Tree Flowchart](decision_tree_diagram.png)

---

## ⚙️ How to Run Locally
1. Install required Python libraries:
   ```bash
   pip install pandas numpy scikit-learn matplotlib
   ```
2. Run the full training, visualization, and interactive packet tester:
   ```bash
   python3 ids_full_project.py
   ```
