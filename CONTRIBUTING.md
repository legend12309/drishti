# Contributing to DRISHTI

Thank you for helping improve DRISHTI! This project is open-source under the [MIT License](LICENSE).

## Local Development Setup

### Option A: Docker Stack (Recommended)
1. Copy `.env.example` to `.env` and set strong values for `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, and `JWT_SECRET` (plus any optional BYOK AI/NVD keys).
2. Start the full stack:
   ```bash
   docker compose up -d --build
   ```
3. Open `http://127.0.0.1:8000`.

### Option B: Local Python + Node
1. Backend:
   ```bash
   python -m venv .venv
   # Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
   pip install -r requirements.txt
   ```
2. Frontend:
   ```bash
   cd frontend
   npm ci
   npm run build
   ```

## Running Tests

Before opening a Pull Request, verify that the backend tests and frontend build pass:

```bash
pytest tests/ -q
cd frontend && npm run build
```

## Pull Request Guidelines

- Keep changes focused and modular.
- Never commit `.env` files, API keys, passwords, or database dumps.
- Preserve SSRF protections, domain scope validation, and parameterized SQL queries across both SQLite and PostgreSQL.
- Add or update tests in `tests/` for any bug fix or new feature.
