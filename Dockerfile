# =============================================================================
# DRISHTI Multi-Stage Production Dockerfile
# Stage 1: Build React/Vite frontend -> frontend/dist
# Stage 2: Python 3.12 runtime + CLI scanners (nmap, httpx, nuclei, trivy)
# =============================================================================

# -----------------------------------------------------------------------------
# Stage 1: Frontend Builder
# -----------------------------------------------------------------------------
FROM node:20-alpine AS frontend-builder

WORKDIR /frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

# -----------------------------------------------------------------------------
# Stage 2: Runtime
# -----------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ARG INSTALL_SCANNERS=true
ARG HTTPX_VERSION=1.6.10
ARG NUCLEI_VERSION=3.3.7
ARG TRIVY_VERSION=0.58.1

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/usr/local/bin:${PATH}"

# System packages, nmap, and WeasyPrint runtime libraries
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    curl \
    ca-certificates \
    unzip \
    libcap2-bin \
    libcairo2 \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libgdk-pixbuf-2.0-0 \
    libgobject-2.0-0 \
    libglib2.0-0 \
    libfontconfig1 \
    libfreetype6 \
    fonts-dejavu-core \
    fonts-liberation2 \
    && rm -rf /var/lib/apt/lists/*

# Multi-arch CLI scanner binaries (httpx, nuclei, trivy)
# Skips gracefully if INSTALL_SCANNERS=false or in offline build environments.
RUN if [ "${INSTALL_SCANNERS}" = "true" ]; then \
      ARCH="$(dpkg --print-architecture)"; \
      case "${ARCH}" in \
        amd64) PD_ARCH="amd64"; TRIVY_ARCH="64bit" ;; \
        arm64) PD_ARCH="arm64"; TRIVY_ARCH="ARM64" ;; \
        *) echo "Unsupported arch ${ARCH} for optional scanner binaries"; PD_ARCH=""; TRIVY_ARCH="" ;; \
      esac; \
      if [ -n "${PD_ARCH}" ]; then \
        (curl -fsSL "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_${PD_ARCH}.zip" -o /tmp/httpx.zip \
          && unzip -o /tmp/httpx.zip -d /usr/local/bin/ httpx \
          && chmod +x /usr/local/bin/httpx \
          && rm -f /tmp/httpx.zip) || echo "Warning: httpx binary install skipped"; \
        (curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${PD_ARCH}.zip" -o /tmp/nuclei.zip \
          && unzip -o /tmp/nuclei.zip -d /usr/local/bin/ nuclei \
          && chmod +x /usr/local/bin/nuclei \
          && rm -f /tmp/nuclei.zip) || echo "Warning: nuclei binary install skipped"; \
        (curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" -o /tmp/trivy.tar.gz \
          && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin/ trivy \
          && chmod +x /usr/local/bin/trivy \
          && rm -f /tmp/trivy.tar.gz) || echo "Warning: trivy binary install skipped"; \
      fi; \
    else \
      echo "Skipping optional scanner binary downloads (INSTALL_SCANNERS=${INSTALL_SCANNERS})"; \
    fi

# Allow non-root SYN/OS-detection scans via raw-socket capabilities
RUN setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap || true

WORKDIR /app

# Python dependencies
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Non-root runtime user
RUN groupadd -g 10001 drishti \
    && useradd -u 10001 -g drishti -m -s /bin/bash drishti \
    && mkdir -p /app/data/migrations /app/data/reports \
    && chown -R drishti:drishti /app

# Backend source, migrations, and built frontend SPA
COPY --chown=drishti:drishti backend/ ./backend/
COPY --chown=drishti:drishti data/migrations/ ./data/migrations/
COPY --chown=drishti:drishti --from=frontend-builder /frontend/dist ./frontend/dist

USER 10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -fsS http://localhost:8000/api/health || exit 1

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
