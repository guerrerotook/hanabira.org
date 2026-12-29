"""
Local accounts: register, log in, log out, change and reset passwords.

Endpoints (all under /f-api/v1/auth):

  GET  /config                   what this server offers (password reset by email?)
  POST /register                 {email, password, name?} -> signed in
  POST /login                    {email, password}        -> signed in
  POST /logout                   {everywhere?}            -> cookie cleared
  GET  /session                  read-only session probe
  POST /session/renew            explicitly renew a valid session cookie
  POST /change-password          {currentPassword, newPassword}
  POST /password-reset/request   {email}            (only when SMTP is configured)
  POST /password-reset/confirm   {token, newPassword}

Accounts live in auth_db.accounts, keyed by an opaque user id ("u_<hex>") that
every other module already stores as `userId`/`user_sub`. An operator creates
the initial admin with `python -m modules.accounts`; public registration is
disabled until then.

Signing in sets the session token as an httpOnly SameSite=Lax cookie. The token
carries the account's `tokenVersion` and a session id. Changing or resetting
the password, or "log out everywhere", bumps the version; ordinary logout
revokes only its session id.
"""

import hashlib
import logging
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone

from flask import g, jsonify, request
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from werkzeug.security import check_password_hash, generate_password_hash

import session_tokens
from auth import SESSION_COOKIE, request_token, resolve_user, token_required
from modules import mailer

logger = logging.getLogger(__name__)

MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017/")
client = MongoClient(MONGO_URI)
AUTH_DB = "auth_db"

SESSION_DAYS = max(1, int(os.environ.get("AUTH_SESSION_DAYS", "30") or 30))
PASSWORD_MIN = 8
PASSWORD_MAX = 256
NAME_MAX = 64
EMAIL_MAX = 254
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")

FAIL_WINDOW = timedelta(minutes=15)
MAX_FAILS_PER_EMAIL = 10
MAX_FAILS_PER_IP = 50
REGISTER_WINDOW = timedelta(hours=1)
MAX_REGISTRATIONS_PER_IP = 20
RESET_WINDOW = timedelta(hours=1)
MAX_RESETS_PER_EMAIL = 3
RESET_TOKEN_TTL = timedelta(hours=1)

# Checked against when the email is unknown, so a miss costs as long as a wrong password.
_DUMMY_HASH = generate_password_hash("not-a-real-password-" + secrets.token_hex(8))


def _db():
    return client[AUTH_DB]


_indexed_client = None


def _coll(name):
    """A collection of auth_db, with its indexes created once per client."""
    global _indexed_client
    if _indexed_client is not client:
        db = _db()
        db["accounts"].create_index("email", unique=True)
        db["accounts"].create_index(
            "role", unique=True, partialFilterExpression={"role": "admin"}
        )
        db["attempts"].create_index("at", expireAfterSeconds=24 * 3600)
        db["attempts"].create_index([("kind", 1), ("key", 1), ("at", -1)])
        db["password_resets"].create_index("expiresAt", expireAfterSeconds=0)
        db["password_resets"].create_index("userId")
        db["sessions"].create_index("expiresAt", expireAfterSeconds=0)
        _indexed_client = client
    return _db()[name]


def _now():
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Session secret and tokens
# ---------------------------------------------------------------------------

_secret_cache = None


def _secret() -> bytes:
    """AUTH_SECRET from the environment, else one generated once and kept in Mongo."""
    global _secret_cache
    if _secret_cache:
        return _secret_cache
    env = os.environ.get("AUTH_SECRET", "").strip()
    if env:
        if len(env) < 32:
            logger.warning("[AUTH] AUTH_SECRET is shorter than 32 characters; use a long random value")
        _secret_cache = env.encode()
        return _secret_cache
    settings = _db()["settings"]
    settings.update_one(
        {"_id": "session_secret"},
        {"$setOnInsert": {"value": secrets.token_hex(32), "createdAt": _now()}},
        upsert=True,
    )
    _secret_cache = settings.find_one({"_id": "session_secret"})["value"].encode()
    return _secret_cache


def public_user(account):
    name = account.get("name") or account["email"].split("@", 1)[0]
    return {
        "sub": account["userId"],
        "email": account["email"],
        "name": name,
        "nickname": name,
        "role": account.get("role", "user"),
        "email_verified": bool(account.get("emailVerified", False)),
    }


def issue_token(account, session_id=None):
    now = int(time.time())
    new_session = session_id is None
    session_id = session_id or uuid.uuid4().hex
    if new_session:
        _coll("sessions").insert_one({
            "_id": session_id,
            "userId": account["userId"],
            "createdAt": _now(),
            "expiresAt": _now() + timedelta(days=SESSION_DAYS),
        })
    elif _coll("sessions").update_one(
            {"_id": session_id, "userId": account["userId"]},
            {"$set": {"expiresAt": _now() + timedelta(days=SESSION_DAYS)}},
    ).matched_count != 1:
        return None
    claims = {
        "sub": account["userId"],
        "sid": session_id,
        "email": account["email"],
        "name": account.get("name") or "",
        "ver": int(account.get("tokenVersion", 0)),
        "iat": now,
        "exp": now + SESSION_DAYS * 86400,
    }
    return session_tokens.encode(claims, _secret())


def user_from_token(token):
    """The signed-in user for a session token, or None (bad signature, expired, revoked, deleted)."""
    claims = session_tokens.decode(token, _secret())
    if not claims or not isinstance(claims.get("sub"), str):
        return None
    account = _coll("accounts").find_one({"_id": claims["sub"]})
    session_id = claims.get("sid")
    if (not account or int(account.get("tokenVersion", 0)) != claims.get("ver")
            or not isinstance(session_id, str)
            or not _coll("sessions").find_one({"_id": session_id, "userId": claims["sub"]})):
        return None
    user = public_user(account)
    user["iat"] = claims.get("iat")
    user["exp"] = claims.get("exp")
    user["_sid"] = session_id
    user["_ver"] = claims.get("ver")
    return user


def _cookie_secure():
    flag = os.environ.get("AUTH_COOKIE_SECURE", "").strip().lower()
    if flag in ("1", "true", "yes"):
        return True
    if flag in ("0", "false", "no"):
        return False
    return os.environ.get("APP_BASE_URL", "").strip().lower().startswith("https://")


def _set_session_cookie(resp, token):
    resp.set_cookie(
        SESSION_COOKIE, token, max_age=SESSION_DAYS * 86400, httponly=True,
        samesite="Lax", secure=_cookie_secure(), path="/",
    )
    return resp


def _clear_session_cookie(resp):
    resp.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="Lax", secure=_cookie_secure())
    return resp


def _signed_in(account, status=200, session_id=None):
    token = issue_token(account, session_id)
    if token is None:
        return _bad("Your session has expired. Sign in again.", 401, "auth_required")
    resp = jsonify({"user": public_user(account), "token": token})
    resp.status_code = status
    return _set_session_cookie(resp, token)


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------


class AccountError(ValueError):
    pass


def normalize_email(email):
    email = (email or "").strip().lower() if isinstance(email, str) else ""
    if not email or len(email) > EMAIL_MAX or not EMAIL_RE.fullmatch(email):
        raise AccountError("Enter a valid email address.")
    return email


def validate_password(password):
    if not isinstance(password, str) or len(password) < PASSWORD_MIN:
        raise AccountError(f"Use a password of at least {PASSWORD_MIN} characters.")
    if len(password) > PASSWORD_MAX:
        raise AccountError(f"Use a password of at most {PASSWORD_MAX} characters.")
    return password


def _clean_name(name, email):
    name = name.strip() if isinstance(name, str) else ""
    return (name or email.split("@", 1)[0])[:NAME_MAX]


def find_by_email(email):
    return _coll("accounts").find_one({"email": email})


def create_account(email, password, name=None, role=None):
    """Insert a new account. Public registration always creates an ordinary user."""
    email = normalize_email(email)
    validate_password(password)
    accounts = _coll("accounts")
    if role is None:
        role = "user"
    user_id = "u_" + uuid.uuid4().hex
    now = _now()
    account = {
        "_id": user_id,
        "userId": user_id,
        "email": email,
        "name": _clean_name(name, email),
        "passwordHash": generate_password_hash(password),
        "role": role,
        "tokenVersion": 0,
        "createdAt": now,
        "updatedAt": now,
        "passwordChangedAt": now,
    }
    try:
        accounts.insert_one(account)
    except DuplicateKeyError:
        if accounts.find_one({"email": email}):
            raise AccountError("An account with this email already exists.")
        raise AccountError("An administrator already exists.")
    logger.info("[AUTH] account created (%s)", role)
    return account


def set_password(user_id, password, expected_version):
    """Change password only if the account still has the version the caller read."""
    validate_password(password)
    now = _now()
    result = _coll("accounts").update_one(
        {"_id": user_id, "tokenVersion": expected_version},
        {"$set": {"passwordHash": generate_password_hash(password), "passwordChangedAt": now, "updatedAt": now},
         "$inc": {"tokenVersion": 1}},
    )
    if result.modified_count != 1:
        return None
    _coll("password_resets").delete_many({"userId": user_id})
    return _coll("accounts").find_one({"_id": user_id})


def bootstrap_admin(email, password, name=None):
    """Create the sole initial admin; concurrent bootstrap attempts cannot both win."""
    accounts = _coll("accounts")
    if accounts.count_documents({"role": "admin"}, limit=1):
        raise AccountError("An administrator already exists.")
    if accounts.count_documents({}, limit=1):
        raise AccountError("The database is not empty; refusing initial administrator setup.")
    return create_account(email, password, name, role="admin")


def _has_admin():
    return _coll("accounts").count_documents({"role": "admin"}, limit=1) > 0


def _run_bootstrap_cli():
    from getpass import getpass

    email = input("Administrator email: ").strip()
    name = input("Administrator name (optional): ").strip()
    password = getpass("Administrator password: ")
    confirmation = getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("Passwords do not match.")
    try:
        account = bootstrap_admin(email, password, name)
    except AccountError as error:
        raise SystemExit(str(error)) from error
    print(f"Created administrator {account['email']} ({account['userId']}).")


# ---------------------------------------------------------------------------
# Throttling
# ---------------------------------------------------------------------------


def _client_ip():
    # The Next.js server in front of us appends the browser's address last.
    forwarded = [p.strip() for p in request.headers.get("X-Forwarded-For", "").split(",") if p.strip()]
    return forwarded[-1] if forwarded else (request.remote_addr or "unknown")


def _attempts(kind, key, window):
    return _coll("attempts").count_documents({"kind": kind, "key": key, "at": {"$gte": _now() - window}})


def _record(kind, key):
    _coll("attempts").insert_one({"kind": kind, "key": key, "at": _now()})


def _too_many():
    return jsonify({"error": "Too many attempts. Wait a few minutes and try again.", "code": "rate_limited"}), 429


def _body():
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def _bad(message, status=400, code="invalid"):
    return jsonify({"error": message, "code": code}), status


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def register_routes(app):
    @app.route("/f-api/v1/auth/config", methods=["GET"])
    def auth_config():
        return jsonify({"registration": _has_admin(), "passwordReset": mailer.is_configured(),
                        "passwordMinLength": PASSWORD_MIN})

    @app.route("/f-api/v1/auth/register", methods=["POST"])
    def auth_register():
        if not _has_admin():
            return _bad("An operator must create the initial administrator before registration is enabled.",
                        503, "setup_required")
        ip = _client_ip()
        if _attempts("register", ip, REGISTER_WINDOW) >= MAX_REGISTRATIONS_PER_IP:
            return _too_many()
        _record("register", ip)
        body = _body()
        try:
            account = create_account(body.get("email"), body.get("password"), body.get("name"), role="user")
        except AccountError as e:
            status = 409 if "already exists" in str(e) else 400
            return _bad(str(e), status, "exists" if status == 409 else "invalid")
        _coll("accounts").update_one({"_id": account["_id"]}, {"$set": {"lastLoginAt": _now()}})
        return _signed_in(account, 201)

    @app.route("/f-api/v1/auth/login", methods=["POST"])
    def auth_login():
        body = _body()
        password = body.get("password")
        try:
            email = normalize_email(body.get("email"))
        except AccountError as e:
            return _bad(str(e))
        if not isinstance(password, str) or not password or len(password) > PASSWORD_MAX:
            return _bad("Enter your password.")
        ip = _client_ip()
        if (_attempts("login-fail-email", email, FAIL_WINDOW) >= MAX_FAILS_PER_EMAIL
                or _attempts("login-fail-ip", ip, FAIL_WINDOW) >= MAX_FAILS_PER_IP):
            return _too_many()
        account = find_by_email(email)
        ok = check_password_hash(account["passwordHash"] if account else _DUMMY_HASH, password)
        if not account or not ok:
            _record("login-fail-email", email)
            _record("login-fail-ip", ip)
            return _bad("Incorrect email or password.", 401, "invalid_credentials")
        _coll("attempts").delete_many({"kind": "login-fail-email", "key": email})
        _coll("accounts").update_one({"_id": account["_id"]}, {"$set": {"lastLoginAt": _now()}})
        return _signed_in(account)

    @app.route("/f-api/v1/auth/logout", methods=["POST"])
    def auth_logout():
        user = resolve_user(request_token())
        if user and user.get("sub"):
            if _body().get("everywhere"):
                _coll("accounts").update_one({"_id": user["sub"]}, {"$inc": {"tokenVersion": 1}})
                _coll("sessions").delete_many({"userId": user["sub"]})
            elif user.get("_sid"):
                _coll("sessions").delete_one({"_id": user["_sid"], "userId": user["sub"]})
        return _clear_session_cookie(jsonify({"ok": True}))

    @app.route("/f-api/v1/auth/session", methods=["GET"])
    def auth_session():
        token = request_token()
        user = resolve_user(token)
        if not user or not user.get("sub"):
            resp = jsonify({"user": None, "error": "Not signed in", "code": "auth_required"})
            resp.status_code = 401
            return resp
        iat = user.pop("iat", None)
        user.pop("exp", None)
        user.pop("_sid", None)
        user.pop("_ver", None)
        return jsonify({"user": user, "token": token})

    @app.route("/f-api/v1/auth/session/renew", methods=["POST"])
    @token_required
    def auth_session_renew():
        user = g.user
        account = _coll("accounts").find_one({"_id": user["sub"]})
        if not account or int(account.get("tokenVersion", 0)) != user.get("_ver"):
            return _bad("Your session has expired. Sign in again.", 401, "auth_required")
        return _signed_in(account, session_id=user["_sid"])

    @app.route("/f-api/v1/auth/change-password", methods=["POST"])
    @token_required
    def auth_change_password():
        body = _body()
        account = _coll("accounts").find_one({"_id": g.user["sub"]})
        current = body.get("currentPassword")
        if not account or not isinstance(current, str) or not check_password_hash(account["passwordHash"], current):
            return _bad("Your current password is incorrect.", 400, "invalid_credentials")
        try:
            account = set_password(account["_id"], body.get("newPassword"), int(account.get("tokenVersion", 0)))
        except AccountError as e:
            return _bad(str(e))
        if not account:
            return _bad("Your session changed. Sign in again and retry.", 409, "session_changed")
        return _signed_in(account)

    @app.route("/f-api/v1/auth/password-reset/request", methods=["POST"])
    def auth_reset_request():
        if not mailer.is_configured():
            return _bad("Password reset by email is not available on this server.", 404, "unavailable")
        try:
            email = normalize_email(_body().get("email"))
        except AccountError as e:
            return _bad(str(e))
        if _attempts("reset", email, RESET_WINDOW) >= MAX_RESETS_PER_EMAIL:
            return _too_many()
        _record("reset", email)
        account = find_by_email(email)
        if account:
            token = secrets.token_urlsafe(32)
            _coll("password_resets").insert_one({
                "_id": hashlib.sha256(token.encode()).hexdigest(),
                "userId": account["_id"],
                "tokenVersion": int(account.get("tokenVersion", 0)),
                "createdAt": _now(),
                "expiresAt": _now() + RESET_TOKEN_TTL,
            })
            link = f"{mailer.base_url()}/reset-password?token={token}"
            mailer.send_email(
                account["email"],
                "Reset your Hanabira password",
                f'<p>Someone asked to reset the password of your Hanabira account.</p>'
                f'<p><a href="{link}">Choose a new password</a> (the link works for one hour).</p>'
                f"<p>If it was not you, ignore this email: your password stays the same.</p>",
                f"Someone asked to reset the password of your Hanabira account.\n\n"
                f"Choose a new password (the link works for one hour):\n{link}\n\n"
                f"If it was not you, ignore this email: your password stays the same.\n",
            )
        # The same answer either way, so this cannot tell who has an account.
        return jsonify({"ok": True})

    @app.route("/f-api/v1/auth/password-reset/confirm", methods=["POST"])
    def auth_reset_confirm():
        body = _body()
        token = body.get("token")
        if not isinstance(token, str) or not token or len(token) > 256:
            return _bad("This reset link is invalid or has expired.", 400, "invalid_token")
        resets = _coll("password_resets")
        doc = resets.find_one({"_id": hashlib.sha256(token.encode()).hexdigest(), "expiresAt": {"$gt": _now()}})
        if not doc:
            return _bad("This reset link is invalid or has expired.", 400, "invalid_token")
        try:
            validate_password(body.get("newPassword"))
        except AccountError as e:
            return _bad(str(e))
        account = set_password(doc["userId"], body.get("newPassword"), int(doc.get("tokenVersion", 0)))
        if not account:
            return _bad("This reset link is invalid or has expired.", 400, "invalid_token")
        _coll("attempts").delete_many({"kind": "login-fail-email", "key": account["email"]})
        return _signed_in(account)


if __name__ == "__main__":
    _run_bootstrap_cli()
