"""
Pytest session bootstrap for fresh-clone / CI runs.
Initializes SQLite schema and seeds legacy test-domain authorizations
so tests run deterministically without requiring pre-populated local DB files.
"""

import asyncio
from datetime import datetime, timedelta, timezone
import pytest

from backend.db.database import init_db, db_queue


@pytest.fixture(scope="session", autouse=True)
def bootstrap_test_database():
    async def _setup():
        await init_db()
        now = datetime.now(timezone.utc).isoformat()
        expires = (datetime.now(timezone.utc) + timedelta(days=365)).isoformat()
        demo_domains = [
            "company.com",
            "security-target.io",
            "cancel-demo.net",
            "sse-reconnect.org",
        ]
        for idx, dom in enumerate(demo_domains, start=1):
            await db_queue.execute_write(
                """
                INSERT OR IGNORE INTO authorizations (
                    id, target_domain, permitted_scope, operator_id, status,
                    verification_method, verification_token, challenge_record_name,
                    created_at, verified_at, expires_at
                ) VALUES (?, ?, 'FULL_ACTIVE', 'pytest-fixture', 'verified', 'loa', ?, 'none', ?, ?, ?)
                """,
                (f"auth-pytest-seed-{idx}", dom, f"pytest-seed-{dom}", now, now, expires),
            )
        if db_queue._queue is not None and db_queue._worker_task is not None and not db_queue._worker_task.done():
            await db_queue._queue.put(None)
            try:
                await asyncio.wait_for(db_queue._worker_task, timeout=3.0)
            except Exception:
                db_queue._worker_task.cancel()
            db_queue._worker_task = None
            db_queue._queue = None

    asyncio.run(_setup())
