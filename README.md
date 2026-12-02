# Threat Intelligence Feed Integrator & SOC Platform

[![CI](https://github.com/fragoo-guy/threat-intel-feed-integrator/actions/workflows/ci.yml/badge.svg)](https://github.com/fragoo-guy/threat-intel-feed-integrator/actions/workflows/ci.yml)
![Python Version](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-Atlas%20Free%20Tier-47A248?logo=mongodb&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.41+-FF4B4B?logo=streamlit&logoColor=white)
![STIX 2.1](https://img.shields.io/badge/CTI-OASIS%20STIX%202.1-red)
![License](https://img.shields.io/badge/License-MIT-green)

An enterprise-grade Cyber Threat Intelligence (CTI) Aggregation, Normalization, Deduplication, and SOC Dashboard platform. Built to tackle security operations alert fatigue by collecting observables from multiple open-source feeds, resolving duplicate indicators, applying multi-source confidence corroboration boosts, mapping MITRE ATT&CK® techniques, and generating ready-to-deploy Suricata NIDS detection rules.

---

## Live SOC Dashboard Showcase

![Threat Intelligence SOC Dashboard Walkthrough](.github/assets/demo.gif)

### Visual Walkthrough

| Executive Telemetry & Distribution | Live Threat Filtering & Triage | Deep-Dive MITRE ATT&CK & Suricata Rules |
| :---: | :---: | :---: |
| ![Executive Dashboard Overview](.github/assets/dashboard-overview.png) | ![Filtered Investigation Grid](.github/assets/filtered-search.png) | ![Indicator Inspector and NIDS Rule](.github/assets/indicator-inspector.png) |
| *SOC metrics, threat tag breakdown, and full observable grid* | *Real-time sidebar filtering by threat tag, provider, and confidence* | *Corroborating sources, ATT&CK® TTPs, Suricata rules, and STIX 2.1 exports* |

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph Feeds["1. External Threat Intelligence Feeds"]
        OTX["AlienVault OTX"]
        VT["VirusTotal Public API"]
        AIP["AbuseIPDB"]
    end

    subgraph Pipeline["2. Asynchronous Ingestion & Normalization Engine"]
        Sched["APScheduler (Periodic Background Jobs)"]
        Adapters["Async HTTP Adapters (httpx)"]
        Norm["Pydantic Normalization Service"]
        Tagging["Regex Threat Classification Engine"]
        Dedup["Deduplication & Multi-Source Merge Engine"]
    end

    subgraph Storage["3. Persistence Layer"]
        DB[("MongoDB Atlas (Unique dedup_key Index)")]
        Memory[("Resilient In-Memory Demo Cache")]
    end

    subgraph Interface["4. Presentation & Integration Boundaries"]
        API["FastAPI REST API (/api/v1)"]
        UI["Streamlit SOC Operations Dashboard"]
        STIX["OASIS STIX 2.1 JSON Bundle Export"]
        CSV["Analyst CSV Triage Export"]
        NIDS["Suricata / Snort Rule Generator"]
    end

    Feeds --> Adapters
    Sched --> Adapters
    Adapters --> Norm --> Tagging --> Dedup
    Dedup --> DB
    Dedup -. fallback .-> Memory
    DB & Memory --> API
    API --> UI
    API --> STIX
    API --> CSV
    API --> NIDS
```

---

## Key Features

1. **Multi-Feed Asynchronous Ingestion**:
   - Collects threat observables periodically from **AlienVault OTX**, **VirusTotal**, and **AbuseIPDB** while strictly respecting free-tier API quotas.
2. **Deterministic Deduplication & Evidence Merging**:
   - Computes canonical hash keys (`type:indicator`) to eliminate duplicates across feeds.
   - Combines provider evidences, expands observation time bounds (`first_seen` / `last_seen`), and calculates an automatic **+10% corroboration confidence boost** per independent source.
3. **Automated Threat Tagging & MITRE ATT&CK® Enterprise Mapping**:
   - Categorizes observables into 6 core threat tags: `malware`, `phishing`, `c2`, `botnet`, `exploit`, and `suspicious`.
   - Maps tags to MITRE ATT&CK Enterprise techniques (`T1071`, `T1566`, `T1190`, `T1204`, `T1584`, `T1583`) with direct reference links.
4. **Active Defense: Suricata / Snort NIDS Rule Generation**:
   - Generates actionable, copy-pasteable network intrusion detection rules for high-confidence indicators.
5. **Standardized SIEM / SOAR Exports**:
   - **OASIS STIX 2.1 JSON Bundles**: Ready for ingestion into Splunk, Microsoft Sentinel, or Cortex XSOAR.
   - **Analyst CSV Spreadsheets**: Flattened indicator tables for rapid triage and ticketing.
6. **Dark-Mode Streamlit SOC Dashboard**:
   - Real-time telemetry cards, interactive distribution charts, filterable investigation grid, and deep-dive evidence inspection drawers.
7. **Resilient Offline / Demo Mode**:
   - Operates smoothly out-of-the-box with pre-seeded realistic threat intelligence even if external databases or API keys are unavailable.
8. **Decoupled Enterprise Architecture**:
   - The operator-facing Streamlit dashboard strictly interacts through validated FastAPI REST endpoints with zero direct database coupling.


---

## Quickstart Guide

### Option A: 1-Command Run with Docker (Recommended)

Make sure you have Docker installed, then run:

```bash
docker compose up -d
```

- **SOC Dashboard**: [http://localhost:8501](http://localhost:8501)
- **FastAPI REST API**: [http://127.0.0.1:8000](http://127.0.0.1:8000)
- **Interactive Swagger Docs**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

---

### Option B: Local Python Setup

1. **Clone the repository and enter the project folder**:
   ```powershell
   git clone https://github.com/fragoo-guy/threat-intel-feed-integrator.git
   cd threat-intel-feed-integrator
   ```

2. **Create and activate a virtual environment**:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```

4. **Configure your `.env` file**:
   Copy `.env.example` to `.env` and fill in your keys (optional for demo mode):
   ```powershell
   cp .env.example .env
   ```

5. **Start the FastAPI backend (Terminal 1)**:
   ```powershell
   uvicorn app.main:app --reload
   ```

6. **Start the Streamlit dashboard (Terminal 2)**:
   ```powershell
   streamlit run dashboard/app.py
   ```

### Option C: Zero-Cost Cloud Deployment (`$0/Month`)

Want to host the API and dashboard publicly on free tiers (MongoDB Atlas `M0` + Render + Streamlit Community Cloud)? Follow the step-by-step guide in [`docs/DEPLOYMENT_PLAN.md`](docs/DEPLOYMENT_PLAN.md).

---

## API Endpoints Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Application status and per-feed sync telemetry |
| `GET` | `/api/v1/metrics` | High-level SOC telemetry (total IOCs, high-confidence counts, distributions) |
| `GET` | `/api/v1/iocs` | Filterable, paginated search (regex, indicator type, threat tag, provider, min confidence) |
| `GET` | `/api/v1/iocs/{deduplication_key}` | Detailed inspection view showing corroborating evidence and metadata |
| `POST` | `/api/v1/feeds/{provider}/sync` | Trigger an immediate manual ingestion run for a specific provider |
| `GET` | `/api/v1/export/csv` | Download filtered indicators as an analyst CSV spreadsheet |
| `GET` | `/api/v1/export/stix` | Download filtered indicators as a standardized STIX 2.1 JSON bundle |

---

## Automated Testing

The platform includes a comprehensive test suite (48 unit and integration tests) verifying domain models, adapters, normalization, deduplication, tagging, API routes, and dashboard utilities with zero live API quota consumption:

```powershell
pytest -v
```

---

## Project Structure

```text
├── .github/
│   ├── assets/          # Demo walkthrough GIF and SOC dashboard screenshots
│   └── workflows/       # Automated CI/CD GitHub Actions pipeline
├── .streamlit/          # Enforced dark SOC theme configuration
├── app/
│   ├── api/             # FastAPI routers, endpoints, and dependency injection
│   ├── db/              # Motor async client, MongoDB repository & indexes
│   ├── exports/         # CSV and STIX 2.1 JSON bundle serializers
│   ├── feeds/           # Feed adapters (OTX, AbuseIPDB, VirusTotal) & normalizer
│   ├── fixtures/        # Realistic CTI sample observables for demo mode
│   ├── models/          # Pydantic 2 canonical IOC domain contract
│   ├── services/        # Deduplication, regex tagging, and scheduler orchestration
│   └── main.py          # FastAPI application entrypoint & lifespan management
├── dashboard/
│   ├── api_client.py    # Decoupled HTTP API client
│   ├── mitre.py         # MITRE ATT&CK® mapping and Suricata NIDS rule generator
│   └── app.py           # Streamlit SOC Analyst operations dashboard
├── docs/
│   ├── ARCHITECTURE.md    # System data flow, IOC contract, and boundaries
│   ├── DEPLOYMENT_PLAN.md # Zero-cost live cloud deployment roadmap
│   ├── PROGRESS.md        # 6-phase engineering lifecycle and review gates
│   └── TECH_STACK.md      # Technology choices and API quota rules
├── tests/               # 48 isolated pytest unit and integration tests
├── docker-compose.yml   # Multi-service container orchestration
├── Dockerfile           # Optimized Python 3.11 container definition
├── LICENSE              # MIT open-source license
├── pytest.ini           # Pytest configuration
└── requirements.txt     # Pinned production dependencies
```

---

## Project Documentation

- [**Architecture Guide**](docs/ARCHITECTURE.md) — Pipeline design, IOC Pydantic schema, MongoDB indexes, and component boundaries.
- [**Technology Stack**](docs/TECH_STACK.md) — Tooling decisions, free-tier constraints, and security rules.
- [**Cloud Deployment Plan**](docs/DEPLOYMENT_PLAN.md) — `$0/Month` production hosting guide (MongoDB Atlas + Render + Streamlit Cloud).
- [**Engineering Progress**](docs/PROGRESS.md) — Iterative phase validation logs and completion status.

---

## Security & Ethics Notice

- All API keys and MongoDB connection secrets are kept strictly in `.env` and are excluded from Git version control.
- Indicators collected are security threat intelligence data. Ensure proper authorization when collecting or querying observables.

---

## License

This project is licensed under the [MIT License](LICENSE).
