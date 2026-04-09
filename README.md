# Fraud Detection System — Demo Setup
### Aryan Rajput | 0251CSE023 | NIET | DSA-I

---

## Files
| File | Purpose |
|------|---------|
| `fraud_detection_backend.cpp` | C++ HTTP server — all data structures & algorithms |
| `fraud_dashboard.html` | Standalone frontend — open directly in browser |

---

## Step 1 — Build & Run the C++ Backend

```bash
# Compile (Linux/macOS)
g++ -std=c++17 -O2 -pthread -o fraud_server fraud_detection_backend.cpp

# Run
./fraud_server
# Output:
# [NIET DSA-I] Fraud Detection Server seeded with demo data.
# [NIET DSA-I] Server running on http://localhost:8080
```

> **Windows (MinGW):**  
> `g++ -std=c++17 -O2 -pthread -o fraud_server.exe fraud_detection_backend.cpp -lws2_32`

---

## Step 2 — Open the Frontend

Just open `fraud_dashboard.html` in any browser. No build step needed.

```
double-click  fraud_dashboard.html
```

The dashboard auto-connects to `localhost:8080` and polls every 3 seconds.

---

## Demo Scenarios to Show in Presentation

### 1. Normal Transaction (CLEAN)
- Account: ACC001, Amount: ₹1200, Merchant: M_AMAZON
- Expected: ✓ APPROVED

### 2. Blacklisted Merchant
- Account: ACC001, Amount: ₹500, Merchant: **M_BAD001**
- Expected: ⚠ BLACKLISTED_MERCHANT  
- DS used: **Sorted Array + Binary Search** O(log m)

### 3. High-Value Fraud
- Click **HIGH-VALUE ATTACK (₹50,000)**
- Expected: ⚠ HIGH_VALUE (ACC001 threshold is ₹15,000)  
- DS used: **Hash Table** lookup → threshold compare

### 4. Velocity Fraud (Card-Testing Attack)
- Click **SIMULATE VELOCITY**
- Sends 7 transactions in <1 second
- Expected: ⚠ VELOCITY_FRAUD after 5th txn  
- DS used: **Deque** sliding window, O(1) amortized

### 5. Geographic Anomaly
- Click **SIMULATE GEO ANOMALY**
- Delhi → London in 10 minutes (~40,000 km/h)
- Expected: ⚠ GEO_ANOMALY  
- Algorithm: **Haversine formula**

### 6. Batch Forensic Sort
- Submit 3-4 clean transactions with different amounts
- Click **RUN MERGE SORT**
- Shows transactions sorted descending by amount  
- Algorithm: **Merge Sort** O(n log n), stable

### 7. Admin Undo Stack
- After triggering fraud alerts, click **UNDO LAST**
- Shows LIFO behaviour of the stack  
- DS used: **Stack** — LIFO admin undo buffer

---

## API Reference (for examiner walkthrough)

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/transaction` | Process a transaction through the fraud pipeline |
| GET  | `/alerts` | Fetch all fraud alerts (linked list traversal) |
| GET  | `/accounts` | Fetch all account states (hash table dump) |
| POST | `/undo` | Pop from admin undo stack |
| GET  | `/batch_sort` | Merge-sort all clean transactions by amount |
| POST | `/add_account` | Add a new account to the hash table |
| POST | `/add_merchant` | Add merchant to blacklist (re-sorts array) |

---

## Data Structure ↔ Code Mapping (for viva)

| Report Section | Data Structure | C++ Type | Line in backend |
|---------------|----------------|----------|-----------------|
| §3.1 | Hash Table | `unordered_map<string, AccountRecord>` | ~70 |
| §3.2 | Queue/Deque | `deque<time_t>` inside AccountRecord | ~60 |
| §3.3 | Sorted Array | `vector<string> blacklist` | ~80 |
| §3.4 | Linked List | `AlertNode* head/tail` | ~85 |
| §3.5 | Stack | `stack<pair<string,string>>` | ~90 |
