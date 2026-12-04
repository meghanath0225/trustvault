from sqlalchemy import select

from app.models import AuditLog


def signup_user(client, email: str, password: str = "StrongPass123!", full_name: str = "Test User"):
    return client.post(
        "/api/auth/signup",
        json={"email": email, "full_name": full_name, "password": password},
    )


def test_signup_forces_user_role_and_hashes_password(make_client):
    alice = make_client()
    # Even if attacker sends role="admin" in JSON, server ignores it
    resp = alice.post(
        "/api/auth/signup",
        json={
            "email": "Alice@Example.com",
            "full_name": "Alice",
            "password": "StrongPassword123!",
            "role": "admin",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["email"] == "alice@example.com"
    assert data["role"] == "user"
    assert "password_hash" not in data

    # Duplicate signup rejected
    dup = alice.post(
        "/api/auth/signup",
        json={"email": "alice@example.com", "full_name": "Alice2", "password": "StrongPassword123!"},
    )
    assert dup.status_code == 409


def test_login_sets_httponly_cookie_and_logout_revokes_session(make_client, test_db):
    SessionMaker, _ = test_db
    client = make_client()
    assert signup_user(client, "bob@example.com", "SecretPass123!", "Bob").status_code == 201

    # Logout revokes session
    out = client.post("/api/auth/logout")
    assert out.status_code == 204
    assert client.get("/api/auth/me").status_code == 401

    # Bad password fails and records login_failed
    bad = client.post("/api/auth/login", json={"email": "bob@example.com", "password": "wrong"})
    assert bad.status_code == 401

    # Valid login succeeds
    good = client.post("/api/auth/login", json={"email": "bob@example.com", "password": "SecretPass123!"})
    assert good.status_code == 200
    set_cookie = good.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie
    assert "tv_session=" in set_cookie

    # Replay captured cookie after logout must fail (server-side session invalidation)
    captured_cookie = client.cookies.get("tv_session")
    assert captured_cookie is not None
    assert client.post("/api/auth/logout").status_code == 204

    replay_client = make_client()
    replay_client.cookies.set("tv_session", captured_cookie)
    assert replay_client.get("/api/auth/me").status_code == 401

    with SessionMaker() as db:
        actions = db.execute(select(AuditLog.action).order_by(AuditLog.seq.asc())).scalars().all()
        assert "signup" in actions
        assert "login_failed" in actions
        assert "login" in actions
        assert "logout" in actions


def test_cross_origin_post_blocked_as_csrf_defense(make_client):
    client = make_client()
    resp = client.post(
        "/api/auth/signup",
        headers={"Origin": "https://evil-attacker.example"},
        json={"email": "victim@example.com", "full_name": "Victim", "password": "Password123!"},
    )
    assert resp.status_code == 403

    # Reverse-proxied HTTPS origin matching Host/X-Forwarded-Proto must be allowed
    proxied = client.post(
        "/api/auth/signup",
        headers={
            "Host": "trustvault.onrender.com",
            "X-Forwarded-Proto": "https",
            "Origin": "https://trustvault.onrender.com",
        },
        json={"email": "proxied@example.com", "full_name": "Proxied", "password": "Password123!"},
    )
    assert proxied.status_code == 201
