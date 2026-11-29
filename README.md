# ModSecurity WAF & Monitoring Dashboard

A standalone Web Application Firewall (WAF) system powered by **Nginx + ModSecurity v3 + OWASP Core Rule Set (CRS)**, integrated with a real-time traffic monitoring and alert analysis dashboard.

---

## 1. System Architecture & Traffic Flow

The system is containerized into 4 independent Docker services designed to protect the **DVWA (Damn Vulnerable Web Application)** target application:

1. **Traffic Interception & Inspection (`waf-proxy` - Nginx + ModSecurity v3):**
   * All inbound HTTP requests arriving at port `80` undergo **100% inspection** by ModSecurity  against the **OWASP CRS**.
   * Vulnerability scanning (`913xxx`), path traversal (`930xxx`), and protocol splitting (`921xxx`) rules are configured with **Early-Blocking** (`deny,status:403`) to immediately drop malicious connections and optimize performance.
2. **Reverse Proxy to Target Application (`dvwa` - Damn Vulnerable Web Application):**
   * Legitimate requests that pass ModSecurity inspection are safely forwarded via reverse proxy to the DVWA web application.
3. **Real-Time Log Ingestion & Parsing (`backend` - FastAPI + SQLite):**
   * The `log_tailer` service continuously monitors ModSecurity's JSON audit log (`modsec_audit.log`).
   * It parses transaction details (source IP, URI, payload, triggered CRS rule IDs, and `BLOCK`/`ALLOW` actions) and persists them into an SQLite database (`waf_logs.db`).
4. **Monitoring Dashboard (`frontend` - Web UI):**
   * Provides real-time traffic analytics, attack distribution charts, and searchable audit log tables at port `8080`.

---

## 2. Installation & Quick Deployment

### Prerequisites
* Linux / Ubuntu operating system with **Docker** and **Docker Compose v2** (`docker compose`) installed.
* Ensure host ports `80`, `8000`, and `8080` are available.

### One-Command Deployment (`deploy.sh`)
```bash
# 1. Clone the repository
git clone https://github.com/MinhNguyen2715/WAF-ModSecurity.git
cd WAF-ModSecurity

# 2. Make the deployment script executable and run it
chmod +x deploy.sh
./deploy.sh
```

Once deployment completes, access the services at:
* **Protected Web Application (DVWA via WAF):** `http://localhost`
* **WAF Monitoring Dashboard:** `http://localhost:8080`

---

## 3. Initial DVWA Setup & Session Cookie Retrieval

Unlike stateless APIs, DVWA requires a one-time database initialization and an authenticated session cookie (`PHPSESSID`) before testing vulnerability endpoints:

1. **Initialize the DVWA Database:**
   * Open `http://localhost/setup.php` in your browser and click **Create / Reset Database**.
   * *(Note: If ModSecurity blocks this setup request with `403`, temporarily set `SecRuleEngine DetectionOnly` in `nginx/modsec/modsecurity.conf`, run `docker compose restart waf-proxy`, create the database, and switch back to `SecRuleEngine On`.)*
2. **Log In & Lower Security Level:**
   * Navigate to `http://localhost/login.php` and log in using the default credentials:
     * **Username:** `admin`
     * **Password:** `password`
   * Go to **DVWA Security** in the left menu, select **Low**, and click **Submit**.
3. **Copy Your `PHPSESSID` Cookie:**
   * Open Browser DevTools (**F12** $\rightarrow$ **Application** $\rightarrow$ **Cookies** $\rightarrow$ `http://localhost`) and copy the value of **`PHPSESSID`**.
   * Replace `<YOUR_PHPSESSID>` in the `curl` commands below with your copied cookie value.

---

## 4. Attack Verification Commands (WAF Testing)

Use the following `curl` commands to verify ModSecurity OWASP CRS detection and blocking capabilities. Every test payload below should return **`HTTP/1.1 403 Forbidden`** and appear in the monitoring dashboard.

### 4.1. SQL Injection (SQLi — CRS Rules `942xxx`)
* **Tautology / Boolean-based SQLi:**
  ```bash
  curl -i -H "Cookie: PHPSESSID=<YOUR_PHPSESSID>; security=low" \
    "http://localhost/vulnerabilities/sqli/?id=1'%20OR%201=1--&Submit=Submit"
  ```

### 4.2. Cross-Site Scripting (XSS — CRS Rules `941xxx`)
* **Reflected XSS using `<script>` tag:**
  ```bash
  curl -i -H "Cookie: PHPSESSID=<YOUR_PHPSESSID>; security=low" \
  "http://localhost/vulnerabilities/xss_r/?name=%3Cscript%3Ealert('XSS')%3C/script%3E"
  ```

### 4.3. Local File Inclusion / Path Traversal (LFI — CRS Rules `930xxx`)
* **Directory Traversal via URI path (using `--path-as-is` to prevent client-side normalization):**
  ```bash
  curl --path-as-is -i -H "Cookie: PHPSESSID=<YOUR_PHPSESSID>; security=low" \
  "http://localhost/vulnerabilities/fi/?page=../../../../etc/passwd"
  ```


### 4.4. OS Command Injection / RCE (CRS Rules `932xxx`)
* **Command Chaining using `;`:**
  ```bash
  curl -i -X POST -H "Cookie: PHPSESSID=<YOUR_PHPSESSID>; security=low" \
  -d "ip=127.0.0.1;cat%20/etc/passwd&Submit=Submit" \
  "http://localhost/vulnerabilities/exec/"
  ```

### 4.5. Legitimate Traffic Verification (Expected 200 OK)
```bash
curl -i -H "Cookie: PHPSESSID=<YOUR_PHPSESSID>; security=low" \
  "http://localhost/vulnerabilities/sqli/?id=1&Submit=Submit"
```
---

## 5. Stopping & Cleaning Up

```bash
# Stop containers while preserving database and log volumes
docker compose down

# Stop containers and remove all volumes/logs for a clean reset
docker compose down -v
```