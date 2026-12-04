import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import database as app_database
from app.config import settings
from app.main import app
from app.models import User
from app.services.auth import hash_password


@pytest.fixture()
def test_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_trustvault.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    monkeypatch.setattr(settings, "database_url", db_url)
    monkeypatch.setattr(settings, "environment", "test")
    monkeypatch.setattr(settings, "cookie_secure", False)
    monkeypatch.setattr(settings, "audit_signing_secret", "test-audit-secret")

    engine = create_engine(db_url, connect_args={"check_same_thread": False}, future=True)

    # Enable SQLite FK enforcement on test engine
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    monkeypatch.setattr(app_database, "engine", engine)
    monkeypatch.setattr(app_database, "SessionLocal", TestingSessionLocal)

    # Run real Alembic migrations so triggers and partial indexes are tested
    backend_dir = Path(__file__).resolve().parents[1]
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)

    prev_cwd = os.getcwd()
    try:
        os.chdir(backend_dir)
        command.upgrade(alembic_cfg, "head")
    finally:
        os.chdir(prev_cwd)

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[app_database.get_db] = _override_get_db
    yield TestingSessionLocal, engine
    app.dependency_overrides.clear()
    engine.dispose()


@pytest.fixture()
def make_client(test_db):
    clients: list[TestClient] = []

    def _factory() -> TestClient:
        c = TestClient(app)
        clients.append(c)
        return c

    yield _factory
    for c in clients:
        c.close()


@pytest.fixture()
def create_admin(test_db):
    SessionMaker, _ = test_db

    def _create(email: str = "admin@trustvault.test", password: str = "AdminPass123!") -> User:
        with SessionMaker() as db:
            user = User(
                email=email,
                full_name="Vault Admin",
                password_hash=hash_password(password),
                role="admin",
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            return user

    return _create
