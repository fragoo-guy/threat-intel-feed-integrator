# 🚀 Zero-Cost Live Deployment Plan (`$0/Month`, No Credit Card)

This guide walks step-by-step through deploying **Threat Intelligence Feed Integrator & SOC Platform** from `localhost` to a **100% free, publicly accessible live web application** using free-forever / no-credit-card cloud tiers.

---

## 1. Zero-Cost Live Architecture Overview

Instead of paying for a single VPS or PaaS container, we split the decoupled architecture across **three free-tier cloud providers**:

```mermaid
flowchart TD
    User["SOC Analyst / Recruiter Browser"]

    subgraph StreamlitCloud["Frontend: Streamlit Community Cloud (Free Forever)"]
        UI["Streamlit SOC Dashboard (dashboard/app.py)"]
        Secret["Streamlit Secrets (API_URL)"]
    end

    subgraph RenderFree["Backend: Render Web Service (Free Tier - No Card)"]
        API["FastAPI REST API (app.main:app)"]
        Sched["APScheduler Background Sync"]
        Fallback[("In-Memory Demo Fallback Cache")]
    end

    subgraph MongoAtlas["Database: MongoDB Atlas (M0 Free Forever - 512MB)"]
        DB[("Cluster: iocs collection + indexes")]
    end

    subgraph ExternalFeeds["Free Threat Feeds (Quota-Limited)"]
        OTX["AlienVault OTX API"]
        AIP["AbuseIPDB API"]
        VT["VirusTotal Public API"]
    end

    User -- "HTTPS (Public URL)" --> UI
    Secret -. "Injects Backend URL" .-> UI
    UI -- "HTTPS REST Calls (/api/v1/*)" --> API
    API <--> DB
    API -. "Automatic Fallback if DB Offline" .-> Fallback
    Sched --> OTX
    Sched --> AIP
    Sched --> VT
    Sched --> DB
```

### Free-Tier Stack Comparison

| Layer | Provider | Tier & Cost | Credit Card Required? | Public URL / Role |
|---|---|---|---|---|
| **Frontend UI** | **Streamlit Community Cloud** | Free Forever (`$0/mo`) | ❌ No | `https://<your-app>.streamlit.app` |
| **Backend API** | **Render** *(or Koyeb / Hugging Face)* | Free Web Service (`$0/mo`) | ❌ No | `https://<your-api>.onrender.com` |
| **Database** | **MongoDB Atlas** | `M0` Sandbox (`$0/mo`, 512 MB) | ❌ No | Persistent cloud storage (`mongodb+srv://...`) |
| **CI/CD Pipeline** | **GitHub Actions** | Free Public Repo (`$0/mo`) | ❌ No | Automated `pytest` check on every push |

> **Alternative 100% Free Option (Single Service):** If you want both UI and API in a single host, **Hugging Face Spaces (Docker SDK, Free CPU Basic)** gives 2 vCPU + 16 GB RAM without sleeping as aggressively as Render — it just runs a combined startup script (`uvicorn` on `127.0.0.1:8000` + `streamlit` on port `7860`). The **Render + Streamlit Cloud** split below is cleaner because it matches your existing decoupled architecture.

---

## 2. Deployment Lifecycle & Request Flow

```mermaid
sequenceDiagram
    actor User as Recruiter / Analyst
    participant SC as Streamlit Cloud UI
    participant GH as GitHub (main)
    participant RD as Render FastAPI Backend
    participant MDB as MongoDB Atlas (M0)

    Note over GH,SC: Automated GitOps Deployment
    GH->>RD: Push triggers Docker/Python build
    GH->>SC: Push auto-updates dashboard/app.py

    Note over User,MDB: Live Public Request Flow
    User->>SC: Opens https://threat-intel-soc.streamlit.app
    SC->>RD: GET /api/v1/metrics & /api/v1/iocs
    RD->>MDB: Query normalized IOCs & aggregations
    alt MongoDB Atlas Online
        MDB-->>RD: Returns persisted IOC documents
    else Atlas Temporarily Unreachable
        RD-->>RD: Falls back to 10-IOC demo store
    end
    RD-->>SC: JSON Response (HTTP 200)
    SC-->>User: Renders dark-mode SOC charts, MITRE TTPs & Suricata rules
```

---

## 3. Step-by-Step Implementation Roadmap

```mermaid
flowchart LR
    S0["Step 0: Code & Security Prep"] --> S1["Step 1: MongoDB Atlas M0"]
    S1 --> S2["Step 2: Render FastAPI API"]
    S2 --> S3["Step 3: Streamlit Cloud UI"]
    S3 --> S4["Step 4: Live Verification & Keep-Alive"]
```

---

### Step 0: Pre-Deployment Code & Security Hardening (In Repo — ✅ Completed)

All repository-level code and security preparations are already implemented and pushed:

- [x] **Pin `requests` in `requirements.txt`** so Streamlit Cloud and clean containers explicitly install it (`dashboard/api_client.py` imports `requests`).
- [x] **Enforce Dark Theme globally** via `.streamlit/config.toml` so visitors with light-mode OS settings still get the SOC dark theme.
- [x] **Support Dynamic `$PORT` in `Dockerfile`** (`--port ${PORT:-8000}` + `HEALTHCHECK`) because Render/Koyeb inject a dynamic `PORT` environment variable.
- [x] **Protect `POST /api/v1/feeds/{provider}/sync`** with `ADMIN_SYNC_KEY` (`X-Admin-Key` header verification via `hmac.compare_digest`) so public visitors cannot drain OTX/VirusTotal/AbuseIPDB quotas.
- [x] **Support `CORS_ORIGINS` & Streamlit `st.secrets`** in `app/main.py` and `dashboard/api_client.py`.
- [x] **Restore `.github/workflows/ci.yml`** so automated CI (`pytest -v`) runs on every push and PR.

<details>
<summary><strong>Click to expand exact snippets for Step 0</strong></summary>

1. **Create `.streamlit/config.toml`** (forces dark SOC styling across all browsers):
   ```toml
   [theme]
   base = "dark"
   primaryColor = "#00C4FF"
   backgroundColor = "#0E1117"
   secondaryBackgroundColor = "#1E222D"
   textColor = "#FAFAFA"
   ```

2. **Add `requests` to `requirements.txt`**:
   ```text
   requests==2.32.3
   ```

3. **Update `Dockerfile` final `CMD`** (shell form expands `$PORT` provided by Render/Koyeb):
   ```dockerfile
   CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
   ```

4. **Restrict CORS origins via environment variable (`app/main.py`)**:
   Read `CORS_ORIGINS` (comma-separated, defaulting to `*` for local dev) so production only accepts requests from your Streamlit Cloud URL and Swagger UI.

5. **Protect manual feed sync (`app/api/endpoints.py`)**:
   Require header `X-Admin-Key` matching `os.getenv("ADMIN_SYNC_KEY")` when `ADMIN_SYNC_KEY` is configured in production, preventing anonymous callers from burning third-party API quotas.

</details>

---

### Step 1: Provision Free MongoDB Atlas (`M0` Cluster)

Your current `.env` Atlas hostname (`cluster0.zmqdnrz.mongodb.net`) fails DNS SRV resolution, meaning the database was deleted, paused, or misconfigured. Create a fresh free cluster:

- [ ] Sign up / log in at [https://www.mongodb.com/atlas](https://www.mongodb.com/atlas) (Google sign-in works; **no credit card needed**).
- [ ] Create a **M0 Free** deployment (AWS / `us-east-1` or nearest region to your Render region).
- [ ] Under **Database Access**, create a database user (e.g., `cti_app`) with **Read and write to any database** and save the password.
- [ ] Under **Network Access**, click **Add IP Address** $\to$ **Allow Access from Anywhere** (`0.0.0.0/0`). *(Required because Render’s free tier uses dynamic outbound IPs.)*
- [ ] Click **Connect** $\to$ **Drivers (Python)** and copy the SRV URI:
  `mongodb+srv://cti_app:<PASSWORD>@cluster0.<id>.mongodb.net/?retryWrites=true&w=majority`

<details>
<summary><strong>Tip: Verify the connection string before deploying</strong></summary>

Test the new URI locally first inside `.env` (without committing `.env`!) and start `uvicorn app.main:app`—you should see:
`INFO:threat_intel.api:MongoDB connected and collection indexes verified.`
instead of `MongoDB initial connection deferred or unavailable`.

</details>

---

### Step 2: Deploy FastAPI Backend on Render (Free Tier)

- [ ] Create a free account at [https://render.com](https://render.com) using **Sign in with GitHub**.
- [ ] Click **New +** $\to$ **Web Service** $\to$ connect **`fragoo-guy/threat-intel-feed-integrator`**.
- [ ] Configure the service:
  - **Name**: `threat-intel-api`
  - **Branch**: `main`
  - **Runtime**: `Python 3` *(faster deploys than Docker)* **or** `Docker`
  - **Build Command** *(if Python 3)*: `pip install -r requirements.txt`
  - **Start Command**: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
  - **Instance Type**: **Free** (`$0 / month`)
- [ ] Open **Advanced** $\to$ **Health Check Path**: `/health`
- [ ] Add **Environment Variables** in Render:

| Variable Key | Value / Source |
|---|---|
| `MONGODB_URI` | Your MongoDB Atlas `mongodb+srv://...` URI from Step 1 |
| `MONGODB_DATABASE` | `threat_intel` |
| `OTX_API_KEY` | Your AlienVault OTX API key |
| `ABUSEIPDB_API_KEY` | Your AbuseIPDB API key |
| `VIRUSTOTAL_API_KEY` | Your VirusTotal public API key |
| `ADMIN_SYNC_KEY` | Any strong random string to lock `/sync` |
| `LOG_LEVEL` | `INFO` |

- [ ] Click **Create Web Service** and wait 2–4 minutes.
- [ ] Copy your live backend URL (e.g., `https://threat-intel-api.onrender.com`) and verify `https://threat-intel-api.onrender.com/docs` loads Swagger UI!

---

### Step 3: Deploy Frontend on Streamlit Community Cloud (Free Forever)

- [ ] Go to [https://share.streamlit.io](https://share.streamlit.io) and sign in with **GitHub**.
- [ ] Click **Create app** $\to$ **Deploy a public app from GitHub**.
- [ ] Fill in app settings:
  - **Repository**: `fragoo-guy/threat-intel-feed-integrator`
  - **Branch**: `main`
  - **Main file path**: `dashboard/app.py`
  - **App URL (optional custom subdomain)**: e.g., `threat-intel-soc.streamlit.app`
- [ ] Click **Advanced settings** $\to$ select **Python 3.11** and paste into **Secrets (TOML)**:
  ```toml
  API_URL = "https://threat-intel-api.onrender.com"
  ```
- [ ] Click **Deploy!**

> **Important Note on Streamlit Cloud Secrets:** `dashboard/api_client.py` checks `os.getenv("API_URL")`. On Streamlit Community Cloud, variables placed in the **Secrets** editor are automatically exposed via `st.secrets` AND for top-level TOML keys we should make sure `dashboard/api_client.py` checks `os.getenv("API_URL") or st.secrets.get("API_URL")` (or set `os.environ` safely) so the backend URL always resolves!

---

### Step 4: Live Verification, Anti-Sleep & Portfolio Integration

- [ ] Open your live URL `https://threat-intel-soc.streamlit.app` in an **Incognito browser window**.
- [ ] Confirm sidebar shows `FastAPI Backend: Online` (green), metrics load, charts render, MITRE ATT&CK® cards appear, Suricata rules generate, and CSV/STIX downloads work.
- [ ] **Keep Backend Warm (Optional Free)**: Render free tier spins down after 15 minutes of no traffic (taking ~30–45s to wake up). You can set up a free **UptimeRobot** ([https://uptimerobot.com](https://uptimerobot.com)) HTTP monitor pinging `https://threat-intel-api.onrender.com/health` every 14 minutes (`$0/mo`), OR simply note in your README that initial cold start takes ~30s.
- [ ] Update your GitHub repository **About $\to$ Website** field and add a **Live Demo** badge at the top of `README.md`!

---

## 4. Verification Matrix Before Calling It "Live"

| Check | Expected Result |
|---|---|
| `GET https://<render-url>/health` | Returns `{"status": "ok", ...}` with HTTP 200 |
| `GET https://<render-url>/api/v1/metrics` | Returns live counts from MongoDB Atlas |
| `POST https://<render-url>/api/v1/feeds/otx/sync` (no key) | Rejected with HTTP 401/403 once sync guard is enabled |
| `https://<app>.streamlit.app` (Incognito) | Renders dark-mode SOC dashboard without errors |
| Resume / LinkedIn Link | Direct 1-click access for any recruiter or hiring manager |
