import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, OperationalError

from app.models import AuditLog
from app.services.audit import verify_audit_chain


def _signup(client, email: str, name: str = "User"):
    r = client.post(
        "/api/auth/signup",
        json={"email": email, "full_name": name, "password": "Password123!"},
    )
    assert r.status_code == 201
    return r.json()


def test_g5_every_action_writes_exact_audit_entry_and_survives_delete(make_client, test_db):
    SessionMaker, _ = test_db
    alice = make_client()
    bob = make_client()

    _signup(alice, "alice@audit.test", "Alice")
    bob_user = _signup(bob, "bob@audit.test", "Bob")

    # Upload
    up = alice.post(
        "/api/documents",
        files={"file": ("report.txt", b"audit me", "text/plain")},
        data={"title": "Audit Report"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # Share -> View -> Download -> Revoke -> Delete
    assert alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@audit.test", "permission": "download"},
    ).status_code == 200

    # Metadata fetch must NOT create a duplicate 'view' entry
    assert bob.get(f"/api/documents/{doc_id}").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200
    assert alice.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}").status_code == 204
    assert alice.delete(f"/api/documents/{doc_id}").status_code == 204

    # Audit trail must still be readable by owner even after document deletion
    trail_resp = alice.get(f"/api/documents/{doc_id}/audit")
    assert trail_resp.status_code == 200
    entries = trail_resp.json()
    actions_chrono = [e["action"] for e in reversed(entries)]
    assert actions_chrono == ["upload", "share", "view", "download", "revoke", "delete"]

    # Verify each entry has required fields
    for entry in entries:
        assert entry["actor_email"]
        assert entry["document_id"] == doc_id
        assert entry["document_title"] == "Audit Report"
        assert entry["created_at_iso"]
        assert entry["entry_hash"]

    # Bob cannot read Alice's audit trail or Alice's login events,
    # but Bob can read his own signup/login audit entries
    assert bob.get(f"/api/documents/{doc_id}/audit").status_code == 403
    bob_logs = bob.get("/api/audit-logs").json()
    assert all(e["actor_email"] == "bob@audit.test" and e["document_id"] is None for e in bob_logs)
    assert any(e["action"] == "signup" for e in bob_logs)

    # Alice can filter her own login/signup events cleanly
    assert alice.post("/api/auth/logout").status_code == 204
    assert alice.post("/api/auth/login", json={"email": "alice@audit.test", "password": "Password123!"}).status_code == 200
    alice_logins = alice.get("/api/audit-logs?action=login").json()
    assert len(alice_logins) == 1
    assert alice_logins[0]["actor_email"] == "alice@audit.test"

    # Chain verification passes
    verify_resp = alice.get("/api/audit-logs/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True

    # App exposes NO mutation endpoints for audit logs
    assert alice.delete("/api/audit-logs").status_code in (404, 405)
    assert alice.put("/api/audit-logs").status_code in (404, 405)
    assert alice.patch("/api/audit-logs").status_code in (404, 405)

    with SessionMaker() as db:
        all_rows = db.execute(select(AuditLog)).scalars().all()
        assert len(all_rows) >= 8


def test_g5_database_triggers_block_update_and_delete_and_chain_detects_tampering(make_client, test_db):
    SessionMaker, _ = test_db
    alice = make_client()
    _signup(alice, "alice@tamper.test", "Alice")
    alice.post(
        "/api/documents",
        files={"file": ("secret.txt", b"immutable", "text/plain")},
    )

    with SessionMaker() as db:
        assert verify_audit_chain(db).valid is True

        # Database trigger must reject UPDATE on audit_logs
        with pytest.raises((IntegrityError, OperationalError)):
            db.execute(text("UPDATE audit_logs SET action = 'tampered' WHERE seq = 1"))
            db.commit()
        db.rollback()

        # Database trigger must reject DELETE on audit_logs
        with pytest.raises((IntegrityError, OperationalError)):
            db.execute(text("DELETE FROM audit_logs WHERE seq = 1"))
            db.commit()
        db.rollback()

        # Even if a superuser dropped triggers and altered a row, hash chain detects it
        db.execute(text("DROP TRIGGER IF EXISTS trg_audit_logs_no_update"))
        db.execute(text("UPDATE audit_logs SET actor_email = 'forged@evil.test' WHERE seq = 1"))
        db.commit()

        check = verify_audit_chain(db)
        assert check.valid is False
        assert check.broken_at_seq == 1
