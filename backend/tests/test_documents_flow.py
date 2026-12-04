from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.config import settings
from app.models import UserSession
from app.services.audit import verify_audit_chain


def _signup(client, email: str, name: str = "User"):
    r = client.post(
        "/api/auth/signup",
        json={"email": email, "full_name": name, "password": "Password123!"},
    )
    assert r.status_code == 201
    return r.json()


def test_upload_validation_and_share_edge_cases(make_client, monkeypatch):
    alice = make_client()
    _signup(alice, "alice@edge.test", "Alice")

    # Empty upload rejected
    empty_resp = alice.post(
        "/api/documents",
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty_resp.status_code == 400

    # Oversized upload rejected
    monkeypatch.setattr(settings, "max_upload_bytes", 16)
    big_resp = alice.post(
        "/api/documents",
        files={"file": ("big.txt", b"0123456789abcdef0", "text/plain")},
    )
    assert big_resp.status_code == 413

    monkeypatch.setattr(settings, "max_upload_bytes", 10 * 1024 * 1024)
    doc = alice.post(
        "/api/documents",
        files={"file": ("ok.txt", b"hello trustvault", "text/plain")},
    ).json()

    # Cannot share with self or unknown user
    assert (
        alice.post(
            f"/api/documents/{doc['id']}/shares",
            json={"email": "alice@edge.test", "permission": "view"},
        ).status_code
        == 400
    )
    assert (
        alice.post(
            f"/api/documents/{doc['id']}/shares",
            json={"email": "nobody@edge.test", "permission": "view"},
        ).status_code
        == 404
    )
    assert alice.delete(f"/api/documents/{doc['id']}/shares/nonexistent-id").status_code == 404


def test_expired_session_is_rejected_and_chain_stays_valid(make_client, test_db):
    SessionMaker, _ = test_db
    alice = make_client()
    _signup(alice, "alice@expiry.test", "Alice")
    assert alice.get("/api/auth/me").status_code == 200

    # Expire session in DB
    with SessionMaker() as db:
        sess = db.execute(select(UserSession)).scalar_one()
        sess.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()

    assert alice.get("/api/auth/me").status_code == 401

    # Chain remains valid
    with SessionMaker() as db:
        assert verify_audit_chain(db).valid is True
