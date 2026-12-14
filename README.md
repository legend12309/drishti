<div align="center">

# DRISHTI // Sovereign Attack Surface & Attack-Graph Defense Platform

[![CI](https://github.com/legend12309/drishti/actions/workflows/ci.yml/badge.svg)](https://github.com/legend12309/drishti/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![React 18 + TypeScript](https://img.shields.io/badge/Frontend-React%2018%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Docker + PostgreSQL 16](https://img.shields.io/badge/Stack-Docker%20%2B%20PostgreSQL%2016%20%2B%20Redis%207-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![STIX 2.1](https://img.shields.io/badge/Threat%20Intel-OASIS%20STIX%202.1-00A86B)](https://oasis-open.github.io/cti-documentation/)
[![Red Team Audit](https://img.shields.io/badge/Red%20Team%20Audit-43%2F43%20(100%25)-10B981)](tests/red_team_full_audit.py)

**One unified, open-source platform for Authorized Attack Surface Discovery, 5-Engine Vulnerability Orchestration, Dijkstra Attack-Graph Pathfinding, AI Remediation, and STIX 2.1 Threat Intelligence.**

[60-Second Quickstart](#-quickstart) · [Architecture](#-architecture) · [7 Operational Engines](#-core-capabilities-7-operational-engines) · [Security & Guardrails](#-security-by-design) · [Contributing](CONTRIBUTING.md)

</div>

---

## Why DRISHTI?

Security teams normally stitch together 6+ disconnected CLI tools, custom scripts, spreadsheets, and paid SaaS dashboards just to answer one question: **"How can an attacker actually reach our crown-jewel database, and what single rule blocks the path?"**

**DRISHTI** unifies the entire defensive loop into a single self-hosted stack:
- **5 Scanners, 1 Orchestrator:** Coordinates **Nmap**, **ProjectDiscovery HTTPX**, **OWASP ZAP**, **Nuclei**, and **Aqua Trivy**—with automatic **pure-Python async fallbacks** when native binaries aren't installed.
- **Mathematical Attack Paths (NetworkX Dijkstra):** Models exposed ports, services, and CVEs as a weighted directed graph and computes the lowest-friction adversary path to critical assets.
- **Zero-Trust Scope & SSRF Guardrails:** Enforces DNS TXT / HTTP `.well-known` / LOA authorization before scanning, pins/validates resolved IPs against RFC 1918 & cloud metadata SSRF (`169.254.169.254`), and blocks `follow_redirects` pivoting.
- **Bring Your Own Key (BYOK) AI + Offline Mode:** Works 100% offline out of the box, or unlocks cloud reasoning with your own **Groq**, **Gemini**, **NVIDIA NIM**, or **Hugging Face** key protected by Unicode-normalized **Prompt Guard** middleware.

---

## Architecture

```mermaid
flowchart LR
    UI["React 18 + TypeScript Console"] -->|HTTPS / JWT + RBAC| API["FastAPI Security Gateway"]
    API --> Guard["Scope, LOA & SSRF Guardrails"]
    Guard --> Orch["Unified 5-Engine Orchestrator"]
    Orch --> S1["Nmap / Socket Prober"]
    Orch --> S2["HTTPX / Async HTTP"]
    Orch --> S3["OWASP ZAP / DAST"]
    Orch --> S4["Nuclei / CVE Probes"]
    Orch --> S5["Trivy / Supply Chain"]
    Orch --> Graph["NetworkX Dijkstra Attack Graph"]
    Graph --> Intel["MSF Correlation + Defense Rules + STIX 2.1"]
    API --> PG[("PostgreSQL 16 / SQLite WAL")]
    API --> RD[("Redis 7 Rate-Limit & Cache")]
```

---

## Core Capabilities (7 Operational Engines)

| Module | Capability |
|---|---|
| **01_ COCKPIT** | Tri-pane command center with live perimeter telemetry, pipeline health, and 1-click defense posture |
| **02_ RECON** | Passive Certificate Transparency (`crt.sh`) + multi-engine active discovery (`nmap`, `httpx`, `zap`, `nuclei`, `trivy`) |
| **03_ INTEL** | CVE/CWE correlation, Rapid7 Metasploit `.rc` feasibility mapping, and BYOK Multi-LLM Copilot |
| **04_ GRAPH** | NetworkX directed multigraph with weighted Dijkstra shortest-path risk scoring & counterfactual mitigation |
| **05_ GUARD** | ACME-style DNS TXT (`drishti-verify=...`), HTTP `.well-known`, LOA management, and anti-SSRF IP filtering |
| **06_ REPORTS** | Signed ASCII Tactical Dossiers (SHA-256), PDF/HTML reports, and OASIS STIX 2.1 JSON bundles |
| **07_ CONFIG** | Runtime BYOK key management (`GROQ_API_KEY`, `GEMINI_API_KEY`, `NVIDIA_API_KEY`, `HUGGINGFACE_API_KEY`) |

---

## Quickstart

### Option 1: Docker + PostgreSQL 16 + Redis 7 (Recommended)

Launches **FastAPI + React**, **PostgreSQL 16**, **Redis 7** (authenticated), and SHA256-verified **Nmap, HTTPX, Nuclei, and Trivy** scanners in one command:

```bash
# 1. Clone the repository
git clone https://github.com/legend12309/drishti.git
cd drishti

# 2. Create .env and set strong POSTGRES_PASSWORD, REDIS_PASSWORD, and JWT_SECRET
cp .env.example .env
# (Optional) Add your own GROQ_API_KEY, GEMINI_API_KEY, NVIDIA_API_KEY, or HUGGINGFACE_API_KEY

# 3. Build and launch
docker compose up -d --build
```

Open **http://127.0.0.1:8000** in your browser.

### Option 2: Local Python + SQLite + Unified CLI (Zero-Container)

```bash
cp .env.example .env
# Set FORCE_LOCAL_MODE=true and DRISHTI_PUBLIC_SAAS_MODE=false in .env

python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cd frontend && npm ci && npm run build && cd ..

# Start the web platform
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

# Or run all 5 scanners directly from the CLI
python drishti_cli.py example.com --tools nmap,httpx,zap,nuclei,trivy
```

---

## Security by Design

> [!IMPORTANT]
> **Authorized Use Only:** DRISHTI is built strictly for authorized security assessments, defensive attack-graph modeling, and educational research. Non-sandbox domains require explicit ownership verification (DNS TXT, `.well-known`, or LOA) before active scanning.

- **Router-Level RBAC (`DRISHTI_PUBLIC_SAAS_MODE=true`):** HS256 JWT authentication, role guards (`admin` / `operator` / `analyst`), Redis-backed login/register rate limiting, and fail-closed secret checks.
- **SSRF & Redirect Defense:** Validates resolved IPs via `validate_destination_ip()`, blocks RFC 1918 / loopback / `169.254.169.254`, and disables `follow_redirects` in scanner probes.
- **Path Traversal & Prompt Guard:** Enforces canonical `Path.is_relative_to()` containment on report/Trivy paths and Unicode NFKC prompt sanitization.
- **Supply-Chain & Container Hardening:** Non-root container (`UID 10001`), `no-new-privileges:true`, minimal `NET_RAW` capability, and SHA256-verified scanner binary downloads.

---

## Verification & Testing

```bash
# 134-test backend unit & integration suite
pytest tests/ -q

# 28-endpoint API contract suite
python backend/verify_all_endpoints.py

# 43-vector Red Team security audit (CWE-22, CWE-538, CWE-918, STIX 2.1, Dijkstra)
python tests/red_team_full_audit.py
```

---

## Repository Structure

```text
drishti/
├── .github/workflows/ci.yml   # Automated pytest + Vite build + Docker CI
├── backend/
│   ├── main.py                # FastAPI entrypoint, SPA serving & security middleware
│   ├── api/                   # RBAC-protected REST routers (auth, scans, graph, llm, reports, monitors)
│   ├── db/                    # Dual PostgreSQL 16 (asyncpg) + SQLite WAL persistence layer
│   ├── middleware/            # JWT/RBAC guards & Unicode-normalized Prompt Guard
│   └── services/              # 5 scanner adapters, orchestrator, Dijkstra graph, STIX 2.1, PDF/text reports
├── frontend/
│   └── src/                   # React 18 + TypeScript tactical interface
├── tests/                     # 134 pytest tests + 43-vector Red Team audit suite
├── Dockerfile                 # Multi-stage non-root build with SHA256-verified scanners
├── docker-compose.yml         # FastAPI + PostgreSQL 16 + Redis 7 production stack
├── drishti_cli.py             # Standalone unified multi-scanner CLI
├── SECURITY.md                # Responsible vulnerability disclosure policy
└── CONTRIBUTING.md            # Contributor setup & PR guidelines
```

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) before opening a Pull Request.

Released under the [MIT License](LICENSE).
