"""Shared pytest fixtures using isolated temporary SQLite DB and temp directories."""

import os
import sys
from pathlib import Path

import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

# Ensure backend and repo root are importable
BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent
for p in (str(BACKEND_DIR), str(REPO_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-minimum-32-characters-long-123456")
os.environ.setdefault("GITHUB_CLIENT_ID", "test-gh-client-id")
os.environ.setdefault("GITHUB_CLIENT_SECRET", "test-gh-client-secret")
os.environ.setdefault("OWNER_GITHUB_LOGIN", "fatehali-abbasali")
os.environ.setdefault("OWNER_GITHUB_ID", "42000")
os.environ.setdefault("REQUIRE_LINKEDIN_CONFIRM", "true")

from app.config import get_settings
from app.database import get_db
from app.main import create_app
from app.models import Base
from app.services.oauth_state import oauth_state_store
from app.services.security import rate_limiter


@pytest_asyncio.fixture()
async def test_env(tmp_path: Path):
    db_file = tmp_path / "test_codeshield.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    os.environ["DATABASE_URL"] = db_url
    os.environ["UPLOADS_DIR"] = str(tmp_path / "uploads")
    os.environ["SCANNER_INBOX_DIR"] = str(tmp_path / "inbox")
    os.environ["SCANNER_OUTBOX_DIR"] = str(tmp_path / "outbox")
    os.environ["REPORTS_DIR"] = str(tmp_path / "reports")
    os.environ["BACKUPS_DIR"] = str(tmp_path / "backups")

    get_settings.cache_clear()
    rate_limiter.reset()
    oauth_state_store.reset_memory()

    engine = create_async_engine(db_url, future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    app = create_app()

    async def override_get_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield {
            "client": client,
            "session_factory": session_factory,
            "tmp_path": tmp_path,
            "app": app,
            "settings": get_settings(),
        }

    await engine.dispose()
    get_settings.cache_clear()
