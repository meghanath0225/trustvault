import uuid


def _signup(client, email: str, name: str = "User"):
    r = client.post(
        "/api/auth/signup",
        json={"email": email, "full_name": name, "password": "Password123!"},
    )
    assert r.status_code == 201
    return r.json()


def _upload(client, filename: str = "secret.txt", content: bytes = b"top secret content", content_type: str = "text/plain", title: str | None = None):
    data = {"title": title} if title else {}
    r = client.post(
        "/api/documents",
        files={"file": (filename, content, content_type)},
        data=data,
    )
    assert r.status_code == 201
    return r.json()


def test_g1_private_by_default_and_no_unauthorized_access(make_client):
    alice = make_client()
    bob = make_client()
    anon = make_client()

    _signup(alice, "alice@vault.test", "Alice")
    _signup(bob, "bob@vault.test", "Bob")

    doc = _upload(alice, "q4-plan.txt", b"Confidential Q4 revenue: $99M", title="Q4 Plan")
    doc_id = doc["id"]

    # Unauthenticated access refused everywhere
    assert anon.get("/api/documents/owned").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/view").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/download").status_code == 401

    # Bob (authenticated ordinary user) cannot see or reach Alice's private document
    assert bob.get("/api/documents/shared").json() == []
    assert bob.get(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

    # Guessing a random nonexistent document ID fails cleanly
    fake_id = str(uuid.uuid4())
    assert bob.get(f"/api/documents/{fake_id}/view").status_code == 404


def test_g2_immediate_revocation_across_all_paths_and_tokens(make_client):
    alice = make_client()
    bob = make_client()
    eve = make_client()

    _signup(alice, "alice@vault.test", "Alice")
    bob_user = _signup(bob, "bob@vault.test", "Bob")
    _signup(eve, "eve@vault.test", "Eve")

    doc = _upload(alice, "salary.csv", b"name,salary\nalice,200000\n", "text/csv", "Salaries")
    doc_id = doc["id"]

    # Share with Bob at download level
    share_resp = alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@vault.test", "permission": "download"},
    )
    assert share_resp.status_code == 200
    old_token = share_resp.json()["share_token"]

    # Bob can access directly and via share token
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    dl = bob.get(f"/api/documents/{doc_id}/download")
    assert dl.status_code == 200
    assert dl.content == b"name,salary\nalice,200000\n"
    assert "no-store" in dl.headers.get("cache-control", "")
    assert bob.get(f"/api/shares/{old_token}/view").status_code == 200
    assert bob.get(f"/api/shares/{old_token}/download").status_code == 200

    # Eve cannot hijack Bob's share token even if she learns it!
    assert eve.get(f"/api/shares/{old_token}/view").status_code == 403
    assert eve.get(f"/api/shares/{old_token}/download").status_code == 403

    # Alice revokes Bob's access
    rev = alice.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}")
    assert rev.status_code == 204

    # IMMEDIATELY every path is refused for Bob
    assert bob.get("/api/documents/shared").json() == []
    assert bob.get(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/shares/{old_token}/view").status_code == 403
    assert bob.get(f"/api/shares/{old_token}/download").status_code == 403

    # Even if Alice re-shares later, the old revoked share token remains permanently dead
    reshare = alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@vault.test", "permission": "view"},
    )
    assert reshare.status_code == 200
    new_token = reshare.json()["share_token"]
    assert new_token != old_token
    assert bob.get(f"/api/shares/{old_token}/view").status_code == 403
    assert bob.get(f"/api/shares/{new_token}/view").status_code == 200


def test_g3_permission_levels_enforced_server_side(make_client):
    alice = make_client()
    bob = make_client()

    _signup(alice, "alice@vault.test", "Alice")
    _signup(bob, "bob@vault.test", "Bob")

    doc = _upload(alice, "memo.txt", b"Board eyes only", "text/plain", "Memo")
    doc_id = doc["id"]

    # Share at view-only level
    share_resp = alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@vault.test", "permission": "view"},
    )
    assert share_resp.status_code == 200
    token = share_resp.json()["share_token"]

    # Bob CAN view
    view_resp = bob.get(f"/api/documents/{doc_id}/view")
    assert view_resp.status_code == 200
    assert view_resp.content == b"Board eyes only"
    assert "inline" in view_resp.headers.get("content-disposition", "")
    assert bob.get(f"/api/shares/{token}/view").status_code == 200

    # Bob CANNOT download (server refuses both direct endpoint and share token endpoint)
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/shares/{token}/download").status_code == 403

    # Upgrade to download -> allowed
    up = alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@vault.test", "permission": "download"},
    )
    assert up.status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200

    # Downgrade back to view -> download immediately blocked again
    down = alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@vault.test", "permission": "view"},
    )
    assert down.status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403


def test_g4_owners_only_for_share_revoke_delete_and_audit(make_client, create_admin):
    alice = make_client()
    bob = make_client()
    eve = make_client()
    admin_client = make_client()

    _signup(alice, "alice@vault.test", "Alice")
    bob_user = _signup(bob, "bob@vault.test", "Bob")
    eve_user = _signup(eve, "eve@vault.test", "Eve")
    create_admin("admin@vault.test", "AdminPass123!")
    assert admin_client.post(
        "/api/auth/login",
        json={"email": "admin@vault.test", "password": "AdminPass123!"},
    ).status_code == 200

    doc = _upload(alice, "contract.pdf", b"%PDF-1.4 fake pdf", "application/pdf", "Contract")
    doc_id = doc["id"]

    # Give Bob full download permission — he is STILL NOT the owner!
    assert (
        alice.post(
            f"/api/documents/{doc_id}/shares",
            json={"email": "bob@vault.test", "permission": "download"},
        ).status_code
        == 200
    )

    # Bob cannot list shares, re-share to Eve, revoke, delete, or read document audit
    assert bob.get(f"/api/documents/{doc_id}/shares").status_code == 403
    assert (
        bob.post(
            f"/api/documents/{doc_id}/shares",
            json={"email": "eve@vault.test", "permission": "view"},
        ).status_code
        == 403
    )
    assert bob.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}").status_code == 403
    assert bob.delete(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/audit").status_code == 403

    # Eve (stranger) also refused everywhere
    assert eve.get(f"/api/documents/{doc_id}/shares").status_code == 403
    assert eve.delete(f"/api/documents/{doc_id}").status_code == 403
    assert eve.get(f"/api/documents/{doc_id}/audit").status_code == 403

    # Admin CAN inspect audit and revoke/delete
    assert admin_client.get(f"/api/documents/{doc_id}/audit").status_code == 200
    assert admin_client.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}").status_code == 204
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

    # Re-share to Eve then Alice deletes document -> Eve loses access immediately
    assert (
        alice.post(
            f"/api/documents/{doc_id}/shares",
            json={"email": "eve@vault.test", "permission": "download"},
        ).status_code
        == 200
    )
    assert eve.get(f"/api/documents/{doc_id}/download").status_code == 200
    assert alice.delete(f"/api/documents/{doc_id}").status_code == 204
    assert eve.get(f"/api/documents/{doc_id}/download").status_code == 404
    assert eve.get("/api/documents/shared").json() == []
    assert eve_user["id"] is not None


def test_xss_and_filename_traversal_neutralized(make_client):
    alice = make_client()
    _signup(alice, "alice@vault.test", "Alice")

    html_payload = b"<html><body><script>alert('xss')</script></body></html>"
    doc = _upload(alice, "../../evil<script>.html", html_payload, "text/html", "Untrusted HTML")
    assert "/" not in doc["original_filename"]
    assert "\\" not in doc["original_filename"]
    assert ".." not in doc["original_filename"]

    view = alice.get(f"/api/documents/{doc['id']}/view")
    assert view.status_code == 200
    # Must NEVER be served as text/html on inline view
    assert view.headers["content-type"].startswith("text/plain")
    assert view.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in view.headers["content-security-policy"]
