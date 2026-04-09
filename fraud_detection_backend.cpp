/*
 * ============================================================
 *  Fraud Detection Data Handling System
 *  Aryan Rajput | 0251CSE023 | NIET | DSA-I
 * ============================================================
 *  Data Structures used (as per report):
 *    - Hash Table   : unordered_map for account & merchant lookup
 *    - Queue/Deque  : sliding window velocity check
 *    - Sorted Array : blacklist with binary search
 *    - Linked List  : alert log (append-only)
 *    - Stack        : admin undo buffer
 *
 *  Algorithms used:
 *    - Binary Search  : blacklist lookup  O(log m)
 *    - Merge Sort     : batch forensic sort by amount
 *    - Haversine      : geographic anomaly check
 *
 *  Build:
 *    g++ -std=c++17 -O2 -o fraud_server fraud_detection_backend.cpp
 *
 *  Run:
 *    ./fraud_server
 *    Server listens on http://localhost:8080
 *
 *  API Endpoints (simple HTTP, no external libraries):
 *    POST /transaction   { "accountId":"A1","amount":5000,
 *                          "merchantId":"M1","lat":28.6,"lon":77.2,
 *                          "timestamp":1700000000 }
 *    GET  /alerts        returns all fraud alerts (JSON array)
 *    GET  /accounts      returns account states (JSON)
 *    POST /undo          undo last admin action
 *    GET  /batch_sort    returns last batch sorted by amount desc
 *    POST /add_account   { "accountId":"A1","threshold":10000,
 *                          "lat":28.6,"lon":77.2 }
 * ============================================================
 */

#include <iostream>
#include <unordered_map>
#include <deque>
#include <stack>
#include <vector>
#include <string>
#include <sstream>
#include <cmath>
#include <ctime>
#include <algorithm>
#include <thread>
#include <mutex>
#include <netinet/in.h>
#include <unistd.h>
#include <cstring>

// ─── Constants ────────────────────────────────────────────────────────────────
static const int    PORT              = 8080;
static const double EARTH_RADIUS_KM  = 6371.0;
static const int    VELOCITY_WINDOW  = 60;   // seconds
static const int    VELOCITY_LIMIT   = 5;    // max txns per window
static const double MAX_SPEED_KMH    = 900.0; // approx flight speed

// ─── Data Structures ──────────────────────────────────────────────────────────

struct Location {
    double lat, lon;
    bool   valid;
};

struct AccountRecord {
    std::string          account_id;
    double               amount_threshold;
    std::deque<time_t>   timestamps;         // sliding window queue
    Location             last_location;
    time_t               last_ts;
    bool                 active;
};

struct AlertNode {
    std::string  account_id;
    std::string  fraud_type;
    double       amount;
    time_t       ts;
    std::string  detail;
    AlertNode*   next;
};

struct Transaction {
    std::string account_id;
    double      amount;
    std::string merchant_id;
    Location    location;
    time_t      timestamp;
};

// ─── Global State ─────────────────────────────────────────────────────────────
std::unordered_map<std::string, AccountRecord>  accounts;
std::unordered_map<std::string, std::string>    merchant_risk; // merchant_id → "blacklisted"/"ok"
std::vector<std::string>                        blacklist;     // sorted array
AlertNode*                                      alert_head = nullptr;
AlertNode*                                      alert_tail = nullptr;
int                                             alert_count = 0;
std::stack<std::pair<std::string,std::string>>  admin_stack;
std::vector<Transaction>                        batch_buffer;
std::mutex                                      g_mutex;

// ─── Utility: Haversine Distance ──────────────────────────────────────────────
double haversine(double lat1, double lon1, double lat2, double lon2) {
    auto toRad = [](double d){ return d * M_PI / 180.0; };
    double dLat = toRad(lat2 - lat1);
    double dLon = toRad(lon2 - lon1);
    double a = sin(dLat/2)*sin(dLat/2)
             + cos(toRad(lat1))*cos(toRad(lat2))
             * sin(dLon/2)*sin(dLon/2);
    return EARTH_RADIUS_KM * 2.0 * atan2(sqrt(a), sqrt(1.0-a));
}

// ─── Binary Search on Sorted Blacklist ────────────────────────────────────────
bool isBlacklisted(const std::string& merchant_id) {
    int lo = 0, hi = (int)blacklist.size() - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (blacklist[mid] == merchant_id) return true;
        if (blacklist[mid] < merchant_id)  lo = mid + 1;
        else                                hi = mid - 1;
    }
    return false;
}

// ─── Alert Linked List: Append ────────────────────────────────────────────────
void appendAlert(const std::string& acc, const std::string& type,
                 double amount, time_t ts, const std::string& detail) {
    AlertNode* node  = new AlertNode{acc, type, amount, ts, detail, nullptr};
    if (!alert_head) { alert_head = alert_tail = node; }
    else             { alert_tail->next = node; alert_tail = node; }
    ++alert_count;
    admin_stack.push({acc, type});
}

// ─── Merge Sort for Batch Analysis ───────────────────────────────────────────
void merge(std::vector<Transaction>& arr, int l, int m, int r) {
    std::vector<Transaction> left(arr.begin()+l, arr.begin()+m+1);
    std::vector<Transaction> right(arr.begin()+m+1, arr.begin()+r+1);
    int i=0, j=0, k=l;
    while (i<(int)left.size() && j<(int)right.size()) {
        if (left[i].amount >= right[j].amount) arr[k++] = left[i++];
        else                                    arr[k++] = right[j++];
    }
    while (i<(int)left.size())  arr[k++] = left[i++];
    while (j<(int)right.size()) arr[k++] = right[j++];
}
void mergeSort(std::vector<Transaction>& arr, int l, int r) {
    if (l < r) {
        int m = (l+r)/2;
        mergeSort(arr, l, m);
        mergeSort(arr, m+1, r);
        merge(arr, l, m, r);
    }
}

// ─── Core: Process Transaction ────────────────────────────────────────────────
struct FraudResult {
    bool        is_fraud;
    std::string fraud_type;
    std::string detail;
};

FraudResult processTransaction(const Transaction& tx) {
    // 1. Account lookup — hash table O(1)
    auto it = accounts.find(tx.account_id);
    if (it == accounts.end()) {
        return {false, "", "unknown account"};
    }
    AccountRecord& acc = it->second;

    // 2. Blacklist check — binary search O(log m)
    if (isBlacklisted(tx.merchant_id)) {
        appendAlert(tx.account_id, "BLACKLISTED_MERCHANT",
                    tx.amount, tx.timestamp,
                    "Merchant " + tx.merchant_id + " is blacklisted");
        return {true, "BLACKLISTED_MERCHANT",
                "Merchant " + tx.merchant_id + " flagged"};
    }

    // 3. High-value check — O(1)
    if (tx.amount > acc.amount_threshold) {
        appendAlert(tx.account_id, "HIGH_VALUE",
                    tx.amount, tx.timestamp,
                    "Amount " + std::to_string((int)tx.amount)
                    + " exceeds threshold " + std::to_string((int)acc.amount_threshold));
        return {true, "HIGH_VALUE",
                "₹" + std::to_string((int)tx.amount)
                + " > threshold ₹" + std::to_string((int)acc.amount_threshold)};
    }

    // 4. Velocity check — deque, O(1) amortized
    time_t window_start = tx.timestamp - VELOCITY_WINDOW;
    while (!acc.timestamps.empty() && acc.timestamps.front() < window_start)
        acc.timestamps.pop_front();
    acc.timestamps.push_back(tx.timestamp);
    if ((int)acc.timestamps.size() > VELOCITY_LIMIT) {
        appendAlert(tx.account_id, "VELOCITY_FRAUD",
                    tx.amount, tx.timestamp,
                    std::to_string(acc.timestamps.size())
                    + " txns in " + std::to_string(VELOCITY_WINDOW) + "s");
        return {true, "VELOCITY_FRAUD",
                std::to_string(acc.timestamps.size())
                + " txns in last " + std::to_string(VELOCITY_WINDOW) + "s"};
    }

    // 5. Geographic anomaly — Haversine O(1)
    if (tx.location.valid && acc.last_location.valid && acc.last_ts > 0) {
        double dist_km  = haversine(acc.last_location.lat, acc.last_location.lon,
                                    tx.location.lat, tx.location.lon);
        double hours    = (double)(tx.timestamp - acc.last_ts) / 3600.0;
        if (hours > 0) {
            double speed = dist_km / hours;
            if (speed > MAX_SPEED_KMH) {
                appendAlert(tx.account_id, "GEO_ANOMALY",
                            tx.amount, tx.timestamp,
                            "Speed " + std::to_string((int)speed) + " km/h impossible");
                return {true, "GEO_ANOMALY",
                        std::to_string((int)dist_km)
                        + " km in " + std::to_string((int)(hours*60))
                        + " min (" + std::to_string((int)speed) + " km/h)"};
            }
        }
    }

    // Update location & timestamp
    if (tx.location.valid) acc.last_location = tx.location;
    acc.last_ts = tx.timestamp;

    // Add to batch buffer for forensic sort
    batch_buffer.push_back(tx);

    return {false, "CLEAN", "Transaction approved"};
}

// ─── JSON Helpers ─────────────────────────────────────────────────────────────
std::string escapeJson(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else out += c;
    }
    return out;
}

std::string alertsToJson() {
    std::ostringstream oss;
    oss << "[";
    AlertNode* cur = alert_head;
    bool first = true;
    while (cur) {
        if (!first) oss << ",";
        oss << "{\"accountId\":\"" << escapeJson(cur->account_id) << "\","
            << "\"fraudType\":\"" << escapeJson(cur->fraud_type) << "\","
            << "\"amount\":" << cur->amount << ","
            << "\"timestamp\":" << cur->ts << ","
            << "\"detail\":\"" << escapeJson(cur->detail) << "\"}";
        first = false;
        cur = cur->next;
    }
    oss << "]";
    return oss.str();
}

std::string accountsToJson() {
    std::ostringstream oss;
    oss << "[";
    bool first = true;
    for (auto& [id, acc] : accounts) {
        if (!first) oss << ",";
        oss << "{\"accountId\":\"" << escapeJson(id) << "\","
            << "\"threshold\":" << acc.amount_threshold << ","
            << "\"recentTxns\":" << acc.timestamps.size() << ","
            << "\"lastLat\":" << (acc.last_location.valid ? acc.last_location.lat : 0) << ","
            << "\"lastLon\":" << (acc.last_location.valid ? acc.last_location.lon : 0) << "}";
        first = false;
    }
    oss << "]";
    return oss.str();
}

std::string batchSortedToJson() {
    std::vector<Transaction> sorted = batch_buffer;
    if (!sorted.empty()) mergeSort(sorted, 0, (int)sorted.size()-1);
    std::ostringstream oss;
    oss << "[";
    for (int i = 0; i < (int)sorted.size(); ++i) {
        if (i) oss << ",";
        oss << "{\"accountId\":\"" << escapeJson(sorted[i].account_id) << "\","
            << "\"amount\":" << sorted[i].amount << ","
            << "\"merchantId\":\"" << escapeJson(sorted[i].merchant_id) << "\","
            << "\"timestamp\":" << sorted[i].timestamp << "}";
    }
    oss << "]";
    return oss.str();
}

// ─── Minimal JSON Parser helpers ──────────────────────────────────────────────
std::string extractJson(const std::string& body, const std::string& key) {
    std::string search = "\"" + key + "\"";
    auto pos = body.find(search);
    if (pos == std::string::npos) return "";
    pos = body.find(':', pos);
    if (pos == std::string::npos) return "";
    ++pos;
    while (pos < body.size() && (body[pos]==' '||body[pos]=='\t'||body[pos]=='\n')) ++pos;
    if (pos >= body.size()) return "";
    if (body[pos] == '"') {
        ++pos;
        std::string val;
        while (pos < body.size() && body[pos] != '"') val += body[pos++];
        return val;
    }
    std::string val;
    while (pos < body.size() && body[pos]!=',' && body[pos]!='}' && body[pos]!='\n')
        val += body[pos++];
    // trim
    while (!val.empty() && (val.back()==' '||val.back()=='\r')) val.pop_back();
    return val;
}

// ─── HTTP Request Parser + Response ──────────────────────────────────────────
void handleClient(int client_fd) {
    char buf[8192] = {};
    int  n = recv(client_fd, buf, sizeof(buf)-1, 0);
    if (n <= 0) { close(client_fd); return; }

    std::string req(buf, n);
    std::string method, path;
    std::istringstream ss(req);
    ss >> method >> path;

    // Extract body
    std::string body;
    auto hdr_end = req.find("\r\n\r\n");
    if (hdr_end != std::string::npos) body = req.substr(hdr_end + 4);

    std::string resp_body;
    int status = 200;

    std::lock_guard<std::mutex> lock(g_mutex);

    // ── CORS helper ──
    auto send_resp = [&](const std::string& rb, int st = 200) {
        std::string status_str = (st == 200) ? "200 OK" : "400 Bad Request";
        std::string resp =
            "HTTP/1.1 " + status_str + "\r\n"
            "Content-Type: application/json\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
            "Access-Control-Allow-Headers: Content-Type\r\n"
            "Content-Length: " + std::to_string(rb.size()) + "\r\n"
            "\r\n" + rb;
        send(client_fd, resp.c_str(), resp.size(), 0);
    };

    if (method == "OPTIONS") { send_resp("{}"); close(client_fd); return; }

    // ─────────────────────────────────────────────────────────────
    if (method == "POST" && path == "/transaction") {
        Transaction tx;
        tx.account_id   = extractJson(body, "accountId");
        tx.merchant_id  = extractJson(body, "merchantId");
        tx.amount       = std::stod(extractJson(body, "amount").empty() ? "0" : extractJson(body, "amount"));
        double lat      = std::stod(extractJson(body, "lat").empty() ? "0" : extractJson(body, "lat"));
        double lon      = std::stod(extractJson(body, "lon").empty() ? "0" : extractJson(body, "lon"));
        tx.location     = {lat, lon, (lat != 0 || lon != 0)};
        std::string ts_str = extractJson(body, "timestamp");
        tx.timestamp    = ts_str.empty() ? (time_t)time(nullptr) : (time_t)std::stoll(ts_str);

        FraudResult res = processTransaction(tx);
        std::ostringstream out;
        out << "{\"isFraud\":" << (res.is_fraud ? "true" : "false")
            << ",\"fraudType\":\"" << escapeJson(res.fraud_type) << "\""
            << ",\"detail\":\"" << escapeJson(res.detail) << "\""
            << ",\"alertCount\":" << alert_count << "}";
        send_resp(out.str());

    // ─────────────────────────────────────────────────────────────
    } else if (method == "GET" && path == "/alerts") {
        send_resp(alertsToJson());

    // ─────────────────────────────────────────────────────────────
    } else if (method == "GET" && path == "/accounts") {
        send_resp(accountsToJson());

    // ─────────────────────────────────────────────────────────────
    } else if (method == "GET" && path == "/batch_sort") {
        send_resp(batchSortedToJson());

    // ─────────────────────────────────────────────────────────────
    } else if (method == "POST" && path == "/undo") {
        if (admin_stack.empty()) {
            send_resp("{\"status\":\"nothing to undo\"}");
        } else {
            auto top = admin_stack.top(); admin_stack.pop();
            send_resp("{\"status\":\"undone\",\"account\":\""
                      + escapeJson(top.first) + "\",\"action\":\""
                      + escapeJson(top.second) + "\"}");
        }

    // ─────────────────────────────────────────────────────────────
    } else if (method == "POST" && path == "/add_account") {
        std::string id = extractJson(body, "accountId");
        double thresh  = std::stod(extractJson(body, "threshold").empty() ? "10000"
                                   : extractJson(body, "threshold"));
        double lat     = std::stod(extractJson(body, "lat").empty() ? "0" : extractJson(body, "lat"));
        double lon     = std::stod(extractJson(body, "lon").empty() ? "0" : extractJson(body, "lon"));
        AccountRecord rec;
        rec.account_id       = id;
        rec.amount_threshold = thresh;
        rec.last_location    = {lat, lon, (lat != 0 || lon != 0)};
        rec.last_ts          = 0;
        rec.active           = true;
        accounts[id]         = rec;
        send_resp("{\"status\":\"created\",\"accountId\":\"" + escapeJson(id) + "\"}");

    // ─────────────────────────────────────────────────────────────
    } else if (method == "POST" && path == "/add_merchant") {
        std::string id     = extractJson(body, "merchantId");
        std::string status = extractJson(body, "status"); // "blacklisted" or "ok"
        merchant_risk[id]  = status;
        if (status == "blacklisted") {
            blacklist.push_back(id);
            std::sort(blacklist.begin(), blacklist.end());
        }
        send_resp("{\"status\":\"added\",\"merchantId\":\"" + escapeJson(id)
                  + "\",\"risk\":\"" + escapeJson(status) + "\"}");

    } else {
        send_resp("{\"error\":\"not found\"}", 400);
    }

    close(client_fd);
}

// ─── Seed Demo Data ───────────────────────────────────────────────────────────
void seedDemoData() {
    // Accounts
    AccountRecord a1{"ACC001", 15000.0, {}, {28.6139, 77.2090, true}, 0, true};
    AccountRecord a2{"ACC002", 8000.0,  {}, {19.0760, 72.8777, true}, 0, true};
    AccountRecord a3{"ACC003", 25000.0, {}, {12.9716, 77.5946, true}, 0, true};
    accounts["ACC001"] = a1;
    accounts["ACC002"] = a2;
    accounts["ACC003"] = a3;

    // Blacklist
    blacklist = {"M_BAD001", "M_BAD002", "M_SCAM99"};
    std::sort(blacklist.begin(), blacklist.end());

    // Merchant risk
    merchant_risk["M_BAD001"] = "blacklisted";
    merchant_risk["M_BAD002"] = "blacklisted";
    merchant_risk["M_SCAM99"] = "blacklisted";
    merchant_risk["M_AMAZON"] = "ok";
    merchant_risk["M_FLIPKT"] = "ok";

    std::cout << "[NIET DSA-I] Fraud Detection Server seeded with demo data.\n";
    std::cout << "  Accounts: ACC001 (Delhi), ACC002 (Mumbai), ACC003 (Bengaluru)\n";
    std::cout << "  Blacklisted merchants: M_BAD001, M_BAD002, M_SCAM99\n";
}

// ─── Main ─────────────────────────────────────────────────────────────────────
int main() {
    seedDemoData();

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(PORT);

    if (bind(server_fd, (sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cerr << "Bind failed on port " << PORT << "\n";
        return 1;
    }
    listen(server_fd, 128);
    std::cout << "[NIET DSA-I] Server running on http://localhost:" << PORT << "\n";

    while (true) {
        sockaddr_in client_addr{};
        socklen_t   client_len = sizeof(client_addr);
        int client_fd = accept(server_fd, (sockaddr*)&client_addr, &client_len);
        if (client_fd < 0) continue;
        std::thread(handleClient, client_fd).detach();
    }

    close(server_fd);
    return 0;
}
