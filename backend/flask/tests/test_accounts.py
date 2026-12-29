"""Regression tests for local account bootstrap and session lifecycle."""
import sys
from pathlib import Path

import mongomock
import pytest
from flask import Flask

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import modules.accounts as accounts  # noqa: E402


@pytest.fixture
def app(monkeypatch):
    client = mongomock.MongoClient()
    monkeypatch.setattr(accounts, "client", client)
    monkeypatch.setattr(accounts, "_indexed_client", None)
    monkeypatch.setattr(accounts, "_secret_cache", b"test-secret-for-account-tests")
    flask_app = Flask(__name__)
    accounts.register_routes(flask_app)
    flask_app.testing = True
    return flask_app


def test_registration_waits_for_operator_bootstrap_and_never_grants_admin(app):
    client = app.test_client()
    response = client.post(
        "/f-api/v1/auth/register",
        json={"email": "first@example.com", "password": "valid-password"},
    )
    assert response.status_code == 503

    admin = accounts.bootstrap_admin("admin@example.com", "valid-password")
    assert admin["role"] == "admin"
    response = client.post(
        "/f-api/v1/auth/register",
        json={"email": "learner@example.com", "password": "valid-password"},
    )
    assert response.status_code == 201
    assert response.json["user"]["role"] == "user"
    assert accounts._coll("accounts").count_documents({"role": "admin"}) == 1


def test_logout_revokes_only_the_current_session(app):
    admin = accounts.bootstrap_admin("admin@example.com", "valid-password")
    account = accounts.create_account("learner@example.com", "valid-password", role="user")
    current_token = accounts.issue_token(account)
    other_token = accounts.issue_token(account)
    client = app.test_client()

    response = client.post(
        "/f-api/v1/auth/logout",
        headers={"Authorization": f"Bearer {current_token}"},
        json={},
    )
    assert response.status_code == 200
    assert accounts.user_from_token(current_token) is None
    assert accounts.user_from_token(other_token)["sub"] == account["userId"]
    assert accounts._coll("accounts").find_one({"_id": admin["userId"]})


def test_logout_everywhere_revokes_all_sessions(app):
    account = accounts.bootstrap_admin("admin@example.com", "valid-password")
    first = accounts.issue_token(account)
    second = accounts.issue_token(account)

    response = app.test_client().post(
        "/f-api/v1/auth/logout",
        headers={"Authorization": f"Bearer {first}"},
        json={"everywhere": True},
    )

    assert response.status_code == 200
    assert accounts.user_from_token(first) is None
    assert accounts.user_from_token(second) is None


def test_password_update_is_conditional_on_the_account_version(app):
    account = accounts.bootstrap_admin("admin@example.com", "valid-password")
    first = accounts.set_password(account["userId"], "new-valid-password", 0)
    second = accounts.set_password(account["userId"], "other-valid-password", 0)

    assert first["tokenVersion"] == 1
    assert second is None


def test_renewal_refuses_a_session_invalidated_after_validation(app):
    account = accounts.bootstrap_admin("admin@example.com", "valid-password")
    token = accounts.issue_token(account)
    accounts._coll("accounts").update_one(
        {"_id": account["userId"]}, {"$inc": {"tokenVersion": 1}}
    )

    response = app.test_client().post(
        "/f-api/v1/auth/session/renew",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401
    assert response.headers.get("Set-Cookie") is None


def test_session_probe_never_sets_or_clears_the_cookie(app):
    account = accounts.bootstrap_admin("admin@example.com", "valid-password")
    token = accounts.issue_token(account)
    client = app.test_client()

    response = client.get(
        "/f-api/v1/auth/session",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200
    assert response.headers.get("Set-Cookie") is None

    stale = client.get(
        "/f-api/v1/auth/session",
        headers={"Authorization": "Bearer invalid"},
    )
    assert stale.status_code == 401
    assert stale.headers.get("Set-Cookie") is None
