# Database Security & Vulnerability Linking — Maximum Hardening Guide

## Purpose

Make it **impossible** for hackers to infiltrate your database by linking vulnerabilities. This document covers a **defense-in-depth** approach — from the network layer down to the data layer.

---

## 1. DATABASE SECURITY FUNDAMENTALS

### 1.1 Authentication & Authorization

| Control | Implementation | Rationale |
|---------|---------------|-----------|
| **Multi-Factor Authentication (MFA)** | FIDO2 hardware keys, TOTP, biometrics | Even if passwords are stolen, the attacker cannot log in |
| **Least Privilege Principle** | Per-application and per-service accounts; avoid `sa` / `root` | Limits blast radius if an application is compromised |
| **Role-Based Access Control (RBAC)** | `SELECT` only for read-only; separate accounts for admin, read, write, deploy | A read-only user cannot execute `DROP TABLE` |
| **Row-Level Security (RLS)** | PostgreSQL RLS, SQL Server row-level security | Each user can only see their own data |
| **Dynamic Data Masking** | Mask sensitive columns (CC#, SSN) from unauthorized users | Even if the attacker gains access, the actual data remains hidden |

### 1.2 Encryption — Everywhere

```
┌────────────────────────────────────────────┐
│            DATABASE ENCRYPTION              │
├────────────────────────────────────────────┤
│ 1. Data at Rest → AES-256 (TDE/FDE)        │
│ 2. Data in Transit → TLS 1.3 / mTLS        │
│ 3. Data in Use → Confidential Computing    │
│ 4. Column-Level → Deterministic + Random   │
│ 5. Backup Encryption → AES-256             │
│ 6. WAL/Transaction Log Encryption          │
└────────────────────────────────────────────┘
```

**Key Management:**
- Do not store encryption keys inside the database itself
- Use an **HSM (Hardware Security Module)** or **Vault** (HashiCorp, AWS KMS, Azure Key Vault)
- Rotate keys every **30–90 days**
- **Split knowledge** — no single individual should possess the master key alone

### 1.3 Network Security

```
┌──────────┐     ┌──────────────┐     ┌────────────┐
│  Client   │────▶│  API Gateway  │────▶│  App Server │
└──────────┘     │  (WAF + DDoS) │     └──────┬─────┘
                  └──────────────┘            │
                                              │ mTLS / TLS 1.3
                                              ▼
                                       ┌──────────────┐
                                       │   Database    │
                                       │  (Private VPC │
                                       │   only)       │
                                       └──────────────┘
```

- **Private subnet only** — the database must never be directly internet-accessible
- **IP whitelisting** — only specific application server IPs may connect
- **Security Groups / Firewall Rules** — deny-by-default
- **Network segmentation** — a dedicated VPC / VLAN for the database
- **No public endpoints** — disable public access entirely

---

## 2. HTTPS / TLS — THE FOUNDATION OF SECURE COMMUNICATION

HTTPS (HTTP over TLS) is the **critical first line of defense** that protects all data in transit between clients, application servers, and databases. Without HTTPS, every other database security control can be bypassed through network-level attacks.

### 2.1 Why HTTPS Matters for Database Security

```
┌──────────┐    HTTP (unencrypted)     ┌──────────┐    Unencrypted DB conn    ┌──────────┐
│  Client   │─────────────────────────▶│  App     │──────────────────────────▶│ Database  │
│          │    ✗ Data is plaintext    │  Server  │    ✗ SQL in plaintext     │          │
└──────────┘                           └──────────┘                           └──────────┘
       │                                    │                                      │
       │◀── Attacker sees everything ───────┴────────── Attacker sees SQL ────────▶│
       │    (passwords, tokens, API         (queries, data, credentials)           │
       │     keys, personal data)                                                   │
```

**Without HTTPS, an attacker on the same network can:**
1. **Sniff credentials** — capture login/password in plaintext
2. **Steal session tokens** — hijack authenticated sessions without needing a password
3. **Modify data in transit** — inject malicious payloads (SQLi, XSS) into the request stream
4. **Capture API keys** — steal database connection strings and keys sent to the app server
5. **Perform man-in-the-middle (MITM)** — intercept and alter responses (e.g., change bank transfer amounts)

### 2.2 HTTPS in the Vulnerability Chain

```
Chain: [MITM] → [Steal Session] → [Access App] → [SQLi] → [Dump Database]

HTTPS breaks the chain at the FIRST link:
       ✗                              ✗                              ✗
[MTIM blocked]   [No session to steal]   [No app access]   [No DB dump]
   ↑
HTTPS + HSTS + Certificate Pinning
```

| Vulnerability | How HTTPS Blocks It |
|---------------|---------------------|
| **Credential Sniffing** | All traffic is encrypted; passwords cannot be read in transit |
| **Session Hijacking** | Session cookies are transmitted over encrypted channel (plus `Secure` + `HttpOnly` flags) |
| **Man-in-the-Middle** | TLS certificate validation prevents impersonation |
| **Request Tampering** | TLS integrity checks detect any modification |
| **DNS Spoofing / SSL Stripping** | HSTS preloading forces HTTPS-only; prevents downgrade attacks |
| **Reverse Proxy Bypass** | mTLS ensures only authenticated clients/proxies can connect |
| **API Key Leakage** | Database credentials transmitted over encrypted channel |

### 2.3 HTTPS Configuration — Hardened Standards

```
┌─────────────────────────────────────────────────────────┐
│              TLS HARDENING CHECKLIST                      │
├─────────────────────────────────────────────────────────┤
│                                                           │
│  ☐  TLS 1.3 ONLY (fallback to TLS 1.2 if necessary)      │
│  ☐  Disable TLS 1.0, TLS 1.1, SSL 2.0, SSL 3.0          │
│  ☐  Disable all weak ciphers (RC4, DES, 3DES, CBC)      │
│  ☐  Enable only AEAD ciphers: TLS_AES_256_GCM_SHA384     │
│  ☐  ECDHE key exchange (forward secrecy)                 │
│  ☐  HSTS: max-age=31536000; includeSubDomains; preload   │
│  ☐  Certificate: RSA-4096 or ECDSA P-384 minimum        │
│  ☐  OCSP Stapling — must be enabled                      │
│  ☐  HTTP → 301 redirect to HTTPS (no exceptions)         │
│  ☐  Content-Security-Policy header                       │
│  ☐  X-Content-Type-Options: nosniff                      │
│  ☐  X-Frame-Options: DENY                                │
│  ☐  Certificate Transparency (CT) logs                   │
│                                                           │
└─────────────────────────────────────────────────────────┘
```

### 2.4 Certificate Management

| Practice | Implementation | Why |
|----------|---------------|-----|
| **Use a trusted CA** | Let's Encrypt, DigiCert, GlobalSign, AWS Certificate Manager | Browsers and clients trust these by default |
| **Automate renewal** | certbot, acme.sh, AWS Cert Manager auto-renewal | Expired certificates cause outages and security warnings |
| **Wildcard certificates** | `*.yourdomain.com` for subdomains | Simplifies management; use with caution (broad scope) |
| **Certificate Pinning** | HPKP (deprecated) → use Expect-CT header instead | Prevents rogue CA from issuing certificates for your domain |
| **Private CA** | For internal services; deploy root CA to all internal clients | Used for internal TLS / mTLS between services |
| **Short-lived certs** | 90 days or less (Let's Encrypt default) | Limits blast radius if a private key is compromised |
| **Revocation** | OCSP must be reachable; CRL as fallback | Ensures compromised certificates are rejected promptly |

### 2.5 mTLS (Mutual TLS) for Database Connections

mTLS ensures **both** the client and server authenticate each other. This is critical for database connections.

```
┌────────────┐                          ┌────────────┐
│ App Server │                          │  Database   │
│            │──── 1. Present Cert ────▶│             │
│            │◀─── 2. Verify + Auth ────│             │
│            │──── 3. Verify DB Cert ──▶│             │
│            │◀─── 4. Encrypted Tunnel ─│             │
└────────────┘                          └────────────┘
```

**mTLS Advantages for Database Security:**

| Benefit | Description |
|---------|-------------|
| **Certificate-based authentication** | No passwords to steal; compromised passwords are irrelevant |
| **Automatic client identity** | Database knows exactly which application is connecting |
| **No credential storage on disk** | Certificates can be stored in TPM/HSM; no `.env` file exposure |
| **Revocation** | Compromised certificate → revoke immediately; all database connections blocked |
| **Perfect forward secrecy** | Even if the private key is compromised, past sessions remain secure |

### 2.6 TLS Termination & Reverse Proxy

```
┌──────────┐   HTTPS    ┌──────────────┐   HTTP (internal)   ┌──────────┐
│  Client   │───────────▶│  Reverse     │────────────────────▶│  App     │
│          │            │  Proxy       │                      │  Server  │
└──────────┘            │  (TLS term)  │                      └──────────┘
                        │  Nginx,      │                           │
                        │  HAProxy,    │                      mTLS │
                        │  Cloudflare  │                           ▼
                        │  AWS ALB     │                      ┌──────────┐
                        └──────────────┘                      │ Database │
                                                               └──────────┘
```

**Best Practices:**
- TLS termination at the **edge** (load balancer / reverse proxy) for performance
- **Re-encrypt** between proxy and application server (never forward plain HTTP internally)
- **mTLS** between application server and database
- **HSTS** configured at the edge to ensure all clients use HTTPS
- **WAF** at the edge to inspect decrypted traffic before it reaches the application

### 2.7 Common HTTPS Misconfigurations (Attack Vectors)

| Misconfiguration | Attack | Remediation |
|-----------------|--------|-------------|
| **SSL/TLS disabled** | Full MITM; all traffic readable | Enforce TLS 1.3 for all connections |
| **Self-signed certificates** | MITM (no trust chain validation) | Use a trusted CA or properly deployed private CA |
| **Weak ciphers enabled** | Downgrade attack; RC4/BEAST/POODLE | Allow only TLS_AES_256_GCM_SHA384 |
| **HSTS missing** | SSL stripping attack | HSTS header with `preload` directive |
| **Expired certificate** | Connection warning; users bypass | Automate renewal (certbot, acme.sh) |
| **Wildcard cert misuse** | Subdomain takeover | Limit wildcard scope; monitor for rogue subdomains |
| **OCSP not configured** | Revoked certs still accepted | Enable OCSP stapling |
| **No certificate pinning** | Rogue CA can issue valid certs | Use Expect-CT header; monitor CT logs |

### 2.8 HTTPS Vulnerability Chaining Examples

**Chain #4: SSL Stripping → Session Hijack → DB Access**
```
1. SSL Stripping attack ──▶ 2. Intercept HTTP cookies in plaintext
   (HTTPS misconfig:          (vulnerability: no HSTS,
    no HSTS)                    no Secure flag on cookie)
                                  │
                               3. Replay session cookie ──▶ 4. Access admin panel
                                  (vulnerability:           (vulnerability:
                                   no IP binding              no MFA on admin)
                                   on session)
                                                            │
                                                         5. SQL injection via admin
                                                            (vulnerability:
                                                             no parameterized queries)
                                                            │
                                                         6. Dump entire database
                                                            (vulnerability: no TDE)
```

**Chain #5: MITM → API Key Leak → Direct DB Access**
```
1. MITM on public WiFi ──▶ 2. Capture API request with DB credentials
   (no HTTPS)                 (vulnerability: credentials in URL/headers)
                                │
                             3. Direct DB connection
                                (vulnerability: DB exposed to internet / no IP whitelist)
                                │
                             4. SELECT * FROM credit_cards
                                (vulnerability: no column encryption)
```

**Breaking These Chains:**

| Link | Control |
|------|---------|
| **SSL Stripping** | HSTS preloading; HTTPS redirect (301); HTTP → HTTPS redirect |
| **Weak ciphers** | TLS 1.3 only; disable TLS 1.0/1.1; disable weak ciphers |
| **Session hijack** | `Secure` + `HttpOnly` + `SameSite=Strict` cookie flags; IP binding |
| **MITM prevention** | Certificate validation; certificate pinning (Expect-CT) |
| **No MFA** | MFA for ALL admin accounts |
| **DB exposed** | Private subnet; IP whitelist; mTLS; firewall |

### 2.9 Hardened TLS Configuration Examples

**Nginx (Reverse Proxy):**
```nginx
server {
    listen 443 ssl http2;
    ssl_protocols TLSv1.3;
    ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache shared:SSL:50m;
    ssl_session_tickets off;
    
    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    
    ssl_stapling on;
    ssl_stapling_verify on;
    resolver 8.8.8.8 1.1.1.1 valid=300s;
    resolver_timeout 5s;
    
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload";
    add_header X-Content-Type-Options nosniff;
    add_header X-Frame-Options DENY;
    add_header Content-Security-Policy "default-src 'self'";
}
```

**PostgreSQL (TLS Configuration):**
```conf
# postgresql.conf
ssl = on
ssl_cert_file = '/etc/ssl/certs/server.crt'
ssl_key_file = '/etc/ssl/private/server.key'
ssl_ca_file = '/etc/ssl/certs/ca.crt'
ssl_min_protocol_version = 'TLSv1.3'
ssl_ciphers = 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256'
ssl_prefer_server_ciphers = on
password_encryption = 'scram-sha-256'
```

**MySQL (TLS Configuration):**
```conf
# my.cnf
[mysqld]
require_secure_transport = ON
ssl_ca = /etc/ssl/certs/ca.crt
ssl_cert = /etc/ssl/certs/server.crt
ssl_key = /etc/ssl/private/server.key
tls_version = TLSv1.3
ssl_cipher = TLS_AES_256_GCM_SHA384
```

---

## 3. COMMON DATABASE VULNERABILITIES & DEFENSE

### 3.1 SQL Injection (SQLi) — Public Enemy #1

| Type | Example | Defense |
|------|---------|---------|
| **Classic SQLi** | `' OR 1=1 --` | **Parameterized queries / prepared statements ONLY** |
| **Blind SQLi** | `' AND SLEEP(5) --` | Parameterized queries + WAF + rate limiting |
| **Out-of-Band SQLi** | `'; EXEC xp_cmdshell...` | Disable extended stored procedures; enforce least privilege |
| **Second-Order SQLi** | Stored data containing SQL payloads | Validate and output-encode all data retrieved from the database |
| **NoSQL Injection** | `{ "$gt": "" }` | Input validation, ORM sanitization, NoSQL-specific libraries |

**Hardened Query Pattern:**
```sql
-- CORRECT: Parameterized (ALWAYS USE THIS)
PREPARE stmt FROM 'SELECT * FROM users WHERE email = ? AND status = ?';
EXECUTE stmt USING @email, @status;

-- INCORRECT: String concatenation (NEVER USE THIS)
SELECT * FROM users WHERE email = '' OR 1=1 --';
```

**Additional Layers Against SQLi:**
- **WAF (Web Application Firewall)** — detects suspicious query patterns (ModSecurity, Cloudflare, AWS WAF)
- **RASP (Runtime Application Self-Protection)** — blocks SQLi at runtime
- **Database Firewall** — Imperva, Guardium — monitors SQL traffic in real-time
- **Least Privilege DB Account** — even if SQLi succeeds, the attacker cannot read other tables

### 3.2 Privilege Escalation

| Vector | Attack | Prevention |
|--------|--------|------------|
| **Weak Passwords** | Brute force / credential stuffing | Password complexity (16+ characters, mixed case, symbols, digits); account lockout after 3 attempts |
| **Default Credentials** | `sa:sa`, `root:root`, `admin:admin` | **IMMEDIATELY** replace all default credentials upon deployment |
| **Privilege Creep** | Users accumulate excessive permissions over time | Quarterly access reviews; Just-In-Time (JIT) access |
| **Stored Procedures** | `EXECUTE AS` abuse | Sign stored procedures; restrict `EXECUTE AS` scope |
| **Database Link Exploit** | Cross-database privilege escalation | Limit linked servers; disallow automatic local impersonation |

### 3.3 Insecure Direct Object Reference (IDOR)

**Scenario:** `GET /api/users/12345`

```
┌───────────────┐
│  IDOR Attack   │
├───────────────┤
│  A. user=123  │──▶ Attacker changes to 124
│  B. No authz  │──▶ Accesses another user's data
│  C. Data leak │──▶ Mass enumeration
└───────────────┘
```

**Prevention:**
- **Authorization check on EVERY request** — authentication alone is insufficient
- **UUID/GUID instead of sequential IDs** — unpredictable identifiers
- **Indirect object references** — user-specific tokens instead of direct database IDs
- **Rate limiting** — prevents mass enumeration

### 3.4 Data Exposure — Unauthorized Access

| Attack Vector | Defense |
|---------------|---------|
| **Exposed backup files** (`dump.sql`, `backup.zip`) | Never store backups in the web root; encrypt all backups |
| **Error messages leaking schema** | Custom error handling; never expose SQL errors to end users |
| **Debug endpoints left open** | Remove or lock down `debug.php`, `/actuator/health`, `/console` |
| **Exposed .env / config files** | Block access via web server configuration (.htaccess, nginx config) |
| **Snapshot/AMI exposure** | Encrypt snapshots; restrict snapshot sharing |
| **Git history containing credentials** | Use `git-secrets`, `.gitignore`, and BFG Repo-Cleaner |

### 3.5 Insecure Direct Database Access

| Vector | Prevention |
|--------|------------|
| **Open ports (1433, 3306, 5432, 27017)** | Firewall: close all ports except those required by specific application servers |
| **Public DB endpoint** | Private subnet only; VPN or Bastion host for administrative access |
| **Adminer/phpMyAdmin exposed** | Remove entirely; if absolutely necessary, require VPN + MFA + IP whitelist |
| **Unencrypted connections** | TLS 1.3 mandatory; disable SSL downgrade |
| **Connection pooling abuse** | Limit maximum connections per user; implement connection leak detection |

---

## 4. VULNERABILITY LINKING — How Attackers Chain Exploits

### 4.1 The Attack Chain (Kill Chain)

Attackers do **NOT** rely on a single vulnerability. They chain multiple exploits to compromise the database.

```
┌─────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────────┐
│ Recon    │───▶| Initial  │───▶| Privilege│───▶| Lateral  │───▶| Data         │
│ (Info    │    | Access   │    | Escalate │    | Move     │    | Exfiltration │
│  Gathering)│   | (Foot in │    | (Gain    │    | (DB Pivot)│    | (Steal Data) │
│          │    |  Door)   │    | Control) │    |          │    |              │
└─────────┘    └──────────┘    └──────────┘    └──────────┘    └──────────────┘
```

### 4.2 How Vulnerabilities Are Chained

**Example Chain #1: SQLi → Data Exfiltration**
```
1. SQL Injection in login form ──▶ 2. Can read `users` table
   (vulnerability #1)                (vulnerability #2: no WAF, no parameterized query)
                                        │
                                     3. Read `credit_cards` table
                                        (vulnerability #3: no column encryption)
                                        │
                                     4. Download 1M records
                                        (vulnerability #4: no rate limiting, no DLP)
```

**Example Chain #2: XSS → Session Hijack → DB Access**
```
1. XSS in comment section ──▶ 2. Steal admin session cookie
   (vulnerability #1)            (vulnerability #2: no HttpOnly, no Secure flag)
                                     │
                                  3. Access admin panel ──▶ 4. SQLi via admin export
                                     (vulnerability #3:     (vulnerability #4:
                                      weak admin password)   no parameterized query)
                                                               │
                                                            5. Dump entire database
                                                               (vulnerability #5: no TDE)
```

**Example Chain #3: SSRF → Internal DB Access**
```
1. SSRF in image upload ──▶ 2. Scan internal network
   (vulnerability #1)          (vulnerability #2: no network segmentation)
                                   │
                                3. Connect to internal DB
                                   (vulnerability #3: no authentication on DB)
                                   │
                                4. Execute commands via xp_cmdshell
                                   (vulnerability #4: xp_cmdshell enabled)
```

### 4.3 Breaking the Chain — Defense-in-Depth

**Principle:** If any single link in the chain is broken, the attack fails.

```
Chain:  [A] → [B] → [C] → [D] → [E]
         │     │     │     │     │
Block:  WAF    MFA   RBAC  Encrypt DLP
        │     │     │     │     │
Result: ✗     ✗     ✗     ✗     ✗   ← Chain broken, attack fails
```

**In the database context:**
| Chain Link | How to Break It |
|---------------|---------------|
| **Initial Access** (SQLi, XSS, SSRF) | WAF + RASP + Input validation + Parameterized queries |
| **Persistence** (backdoor, webshell) | File integrity monitoring; read-only filesystem |
| **Privilege Escalation** | Least privilege; JIT access; no `sa`/`root` application accounts |
| **Lateral Movement** (DB pivoting) | Network segmentation; micro-segmentation; private subnet |
| **Data Exfiltration** | DLP; column encryption; rate limiting; activity monitoring |

### 4.4 Misconfiguration Vulnerabilities (Frequently Overlooked)

| Misconfiguration | Risk | Remediation |
|-----------------|------|-------------|
| **`xp_cmdshell` enabled (MSSQL)** | Remote code execution via SQL injection | Disable if not required: `EXEC sp_configure 'xp_cmdshell', 0` |
| **`local_infile` enabled (MySQL)** | File read via `LOAD DATA LOCAL INFILE` | Disable: `SET GLOBAL local_infile = 0` |
| **`super` privilege (PostgreSQL)** | Filesystem access via `COPY` | Remove super from application accounts: `ALTER USER app_user NOSUPERUSER` |
| **MongoDB without authentication** | Full database access | Enable authentication: `security.authorization: enabled` |
| **Redis without `requirepass`** | Remote code execution via cron/FLUSHALL | Set `requirepass` + `rename-command FLUSHALL ""` |
| **Default ports** | Easy target for automated scanners | Change ports (defense-in-depth — this is an additional layer, not a standalone solution) |

---

## 5. DATABASE HARDENING CHECKLISTS

### 5.1 MySQL / MariaDB Hardening

```
☐                  Execute mysql_secure_installation
☐        Remove the default 'test' database
☐        Rename or remove anonymous accounts
☐        Set bind-address to the application server IP (not 0.0.0.0)
☐        Disable LOAD DATA LOCAL INFILE
☐        Enable SSL/TLS: require_secure_transport = ON
☐        Use validate_password plugin (enforce complexity)
☐        Restrict connection_max_limit
☐        Revoke SYSDATE() privilege from application accounts
☐        Audit all DDL changes (general_log or audit_log)
☐        Rotate logs regularly
☐        Set max_user_connections per application account
☐        Disable symbolic links: symbolic_links = 0
☐        Enable firewall: iptables / security groups
```

### 5.2 PostgreSQL Hardening

```
☐        Edit pg_hba.conf: use scram-sha-256; do not use trust/md5
☐        listen_addresses = 'app_server_ip' (not '*')
☐        Revoke superuser access from application: NOSUPERUSER
☐        Enable SSL: ssl = on, ssl_cert_file, ssl_key_file
☐        Set password_encryption = scram-sha-256
☐        Disable public schema if possible
☐        row_level_security = on
☐        Install and configure pg_audit
☐        Limit max_connections per user
☐        Enable fail2ban for PostgreSQL
☐        Set statement_timeout / idle_in_transaction_session_timeout
☐        Encrypt data-at-rest: LUKS / TDE
```

### 5.3 Microsoft SQL Server Hardening

```
☐        Rename the 'sa' account; disable if not required
☐        Disable xp_cmdshell: sp_configure 'xp_cmdshell', 0
☐        Enable TDE (Transparent Data Encryption)
☐        Enable CLR strict security
☐        Disable mixed mode authentication (Windows Authentication only)
☐        Enable Audit: server audit + database audit specification
☐        Restrict server permissions for application accounts
☐        Enable SSL/TLS: Force Encryption = Yes
☐        Disable cross-database ownership chaining
☐        Set maximum degree of parallelism (MAXDOP)
☐        Regularly update statistics
```

### 5.4 MongoDB Hardening

```
☐        Enable authentication: security.authorization: enabled
☐        Disable HTTP interface: net.http.enabled: false
☐        Set bindIp to internal IP only
☐        Enable TLS/SSL: net.ssl.mode: requireTLS
☐        Enable auditing
☐        Rest explicitly disabled: rest: false
☐        Enterprise: Field Level Encryption (FLE)
☐        Enable IP whitelist
☐        Use SCRAM-SHA-256 authentication mechanism
```

### 5.5 Redis Hardening

```
☐        Set requirepass (strong password)
☐        rename-command FLUSHALL ""
☐        rename-command FLUSHDB ""
☐        rename-command CONFIG ""
☐        rename-command EVAL "" (if not in use)
☐        Disable public access: bind 127.0.0.1
☐        Enable TLS
☐        Disable protected-mode
☐        Disable debug commands in production
```

---

## 6. ADVANCED DATABASE SECURITY

### 6.1 Database Activity Monitoring (DAM)

| Feature | Benefit |
|---------|---------|
| **Real-time SQL monitoring** | Detect anomalous queries (e.g., `SELECT * FROM credit_cards` by a standard user) |
| **User behavior analytics** | Flag when a normal employee suddenly executes `DROP TABLE` |
| **Privileged user monitoring** | All DBA actions are recorded and audited |
| **Alerting** | Notify the SOC team of suspicious activity |
| **Query fingerprinting** | Detect SQL injection attempts |

**Tools:** Imperva SecureSphere, IBM Guardium, SolarWinds SEM, pg_audit (open-source)

### 6.2 Data Classification & Labeling

| Classification | Example | Required Controls |
|----------------|---------|-------------------|
| **Public** | Product catalog | No special controls |
| **Internal** | Employee directory | Access control + encryption at rest |
| **Confidential** | Financial reports | Encryption + RBAC + audit logging |
| **Restricted** | PII, credit cards | Column encryption + masking + access logging + tokenization |
| **Critical** | Encryption keys, passwords | HSM + split knowledge + air-gapped backup |

### 6.3 Tokenization vs Encryption

| Feature | Tokenization | Encryption |
|---------|-------------|------------|
| **Approach** | Replace sensitive data with tokens | Transform data using cipher + key |
| **Reversibility** | Via token vault only | Via decryption key |
| **Format preservation** | Yes | Typically no |
| **Performance** | Faster (no cryptographic overhead) | Slower (computational overhead) |
| **Regulatory** | PCI DSS compliant (reduces scope) | PCI DSS compliant (with proper key management) |
| **Use case** | Credit cards, SSN | General data protection |

### 6.4 Database Firewall

```
┌──────────┐     ┌───────────────┐     ┌──────────┐
│  Client   │────▶│ DB Firewall    │────▶│ Database  │
└──────────┘     │ (positive sec  │     └──────────┘
                  │  model: allow- │
                  │  list only)    │
                  └───────────────┘
```

**Rules:**
- **Allow-list** — only specific SQL patterns may be executed
- **Block-list** — block `DROP`, `TRUNCATE`, `ALTER` from application accounts
- **Rate limiting** — maximum queries per second per user
- **Context-aware** — only allow queries originating from authorized application servers

### 6.5 Secrets Management

| Practice | Implementation |
|----------|---------------|
| **Never hardcode credentials** | Use Vault / AWS Secrets Manager / Azure Key Vault |
| **Dynamic secrets** | Generate database credentials on-the-fly with expiration |
| **Auto-rotation** | Rotate credentials every 24–72 hours |
| **Zero-trust credentials** | Credentials are requested per session, never stored on disk |
| **Audit trail** | Who requested credentials? When? Why? |

---

## 7. INCIDENT RESPONSE — DATABASE BREACH

### 7.1 Detection

| Indicator | Action |
|-----------|--------|
| **Unexpected large SELECT queries** | Alert; investigate data exfiltration |
| **Multiple failed login attempts** | Account lockout; investigate credential stuffing |
| **DROP/ALTER commands from application account** | Block; revoke session; investigate |
| **New user created without change request** | Alert; verify with change management |
| **Unusual query patterns** | Alert; analyze query log |
| **Connection from unexpected IP address** | Block; add to deny list; investigate |

### 7.2 Containment Steps

1. **Isolate the database** — remove from the network if necessary
2. **Revoke compromised credentials** — rotate all passwords and keys
3. **Take forensic snapshot** — capture evidence before cleanup
4. **Kill active sessions** — terminate all suspicious connections
5. **Enable read-only mode** — prevent further data modification

### 7.3 Recovery

1. **Restore from clean backup** — from a point in time prior to the compromise
2. **Apply security patches** — close the vulnerability that was exploited
3. **Rotate all secrets** — passwords, API keys, encryption keys
4. **Verify no backdoors remain** — check triggers, stored procedures, scheduled jobs
5. **Gradual reconnection** — reconnect application servers one at a time

### 7.4 Post-Mortem

| Question | Purpose |
|--------|---------|
| How did the attacker gain entry? | Fix the root vulnerability |
| Why was the breach not detected sooner? | Improve monitoring coverage |
| What data was exposed? | Notify stakeholders and regulatory bodies |
| How long did the attacker have access? | Determine the scope of the breach |
| Which controls were bypassed? | Add compensating controls |

---

## 8. REGULATORY COMPLIANCE

| Regulation | Database Requirements |
|------------|----------------------|
| **PCI DSS v4.0** | Encryption of cardholder data; access control; audit logging; quarterly scans |
| **HIPAA** | Encryption of PHI (ePHI); access logs; audit controls; integrity controls |
| **GDPR** | Pseudonymization; right to erasure; data portability; breach notification (72 hours) |
| **SOX** | Audit trails; access controls; segregation of duties; change management |
| **ISO 27001** | A.10 (Cryptography); A.9 (Access Control); A.12 (Operations Security) |
| **NIST SP 800-53** | AC (Access Control); AU (Audit); SC (System & Communications Protection); SI (System & Information Integrity) |
| **Data Privacy Act of 2012 (Philippines)** | Encryption; access control; breach notification to NPC |

---

## 8. TOOLS & RESOURCES

### 8.1 Database Security Scanners

| Tool | Purpose |
|------|---------|
| **sqlmap** | Automated SQL injection detection and exploitation |
| **jSQL Injection** | GUI-based SQL injection tool |
| **Scuba** | Database vulnerability scanner (DISA) |
| **Nmap NSE scripts** | Database service detection and vulnerability scanning |
| **AppDetectivePRO** | Commercial database security scanner |
| **DbProtect** | Application and database vulnerability assessment |
| **pgBadger** | PostgreSQL log analyzer (anomaly detection) |
| **MongoDB Audit** | Built-in MongoDB audit logging |

### 8.2 Monitoring & Protection

| Tool | Type |
|------|------|
| **ModSecurity** | WAF (open-source) |
| **Fail2ban** | Brute force protection |
| **Wazuh** | SIEM and HIDS (open-source) |
| **pg_audit** | PostgreSQL audit extension |
| **MariaDB Audit Plugin** | MySQL/MariaDB audit |
| **SQL Server Audit** | Built-in MSSQL auditing |
| **Imperva SecureSphere** | Database firewall + DAM |
| **IBM Guardium** | Database activity monitoring |

### 8.3 Encryption Tools

| Tool | Purpose |
|------|---------|
| **Vault (HashiCorp)** | Secrets management + dynamic database credentials |
| **AWS KMS / Azure Key Vault** | Cloud HSM + key management |
| **certbot (Let's Encrypt)** | TLS certificates |
| **OpenSSL** | Certificate generation + encryption |
| **LUKS** | Full disk encryption (Linux) |
| **BitLocker** | Full disk encryption (Windows) |
| **Acra** | Database security suite (encryption + masking + firewall) |

---

## 9. EMERGENCY RESPONSE CHEAT SHEET

```
🚨 DATABASE BREACH DETECTED! IMMEDIATE ACTIONS:

1️⃣  ISOLATE IMMEDIATELY
      iptables -A INPUT -s 0.0.0.0/0 -j DROP   (Linux firewall)
      AWS: Modify security group — remove all inbound rules
      Azure: Set NSG to deny all
      
2️⃣  ROTATE ALL CREDENTIALS
      ALTER USER compromised_user WITH PASSWORD 'new_strong_password';
      Revoke and regenerate all API keys and connection strings
      
3️⃣  KILL ACTIVE SESSIONS
      MySQL:  SHOW PROCESSLIST; KILL id;
      PG:     SELECT pg_terminate_backend(pid);
      MSSQL:  KILL spid;
      
4️⃣  TAKE FORENSIC SNAPSHOT
      pg_dump -h server -U admin --format=custom dbname > forensics.dump
      
5️⃣  ENABLE READ-ONLY
      ALTER DATABASE dbname SET READ_ONLY = ON;
      
6️⃣  INVESTIGATE LOGS
      Review: query logs, connection logs, audit logs, WAF logs, system logs
      
7️⃣  NOTIFY STAKEHOLDERS
      DPO, Legal, SOC, Management — within 72 hours (GDPR requirement)
      NPC (Philippines) — if covered by the Data Privacy Act
```

---

## 10. SUMMARY: The Golden Rules

```
┌─────────────────────────────────────────────────────────────┐
│  THE 10 GOLDEN RULES OF DATABASE SECURITY                    │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  1. PARAMETERIZED QUERIES ONLY — never use string concat     │
│  2. LEAST PRIVILEGE — application accounts need only what    │
│     they use                                                  │
│  3. ENCRYPT EVERYTHING — at rest, in transit, and in backups│
│  4. NO PUBLIC ACCESS — private subnet + firewall             │
│  5. ROTATE CREDENTIALS — regularly; use dynamic if possible │
│  6. AUDIT EVERYTHING — who, when, where, what                │
│  7. MONITOR ANOMALIES — DAM + SIEM + UEBA                   │
│  8. PATCH PROMPTLY — update database, OS, and libraries     │
│  9. BACKUP + TEST RESTORE — encrypted backups, verified      │
│ 10. BREAK THE CHAIN — one control is never enough            │
│                                                              │
│  "Security is not a product, but a process." — Bruce Schneier│
└─────────────────────────────────────────────────────────────┘
```

---

*Document Version: 1.1 | Language: English | Classification: Internal | Review: Quarterly*
