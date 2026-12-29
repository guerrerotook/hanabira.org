"""Request identity: who is calling, from their session token.

Accounts are local (email + password, see modules/accounts.py). A signed-in
browser holds the session token in the httpOnly `hb_session` cookie; the
frontend also sends it as `Authorization: Bearer <token>`. Either is accepted.

Every route that works with per-user data is decorated with token_required,
which answers 401 when there is no valid session.
"""

from functools import wraps

from flask import g, jsonify, request

SESSION_COOKIE = "hb_session"

# The id the single-user builds (no accounts) stored every record under. Data
# left under it can be claimed by an admin (modules/legacy_claim.py).
LEGACY_USER_ID = "testUserId"


def request_token():
    """The session token of the current request: Bearer header first, then cookie."""
    header = request.headers.get("Authorization", "")
    if header[:7].lower() == "bearer ":
        token = header[7:].strip()
        if token:
            return token
    return request.cookies.get(SESSION_COOKIE) or None


def resolve_user(token=None):
    """The account a token belongs to, as a claims dict (`sub`, `email`, ...), or None.

    Tests patch this function to act as arbitrary users without minting tokens.
    """
    if not token:
        return None
    from modules import accounts

    return accounts.user_from_token(token)


def token_required(f):
    """Attach the signed-in user to the request as g.user, or answer 401."""

    @wraps(f)
    def decorated(*args, **kwargs):
        if request.method == "OPTIONS":
            # CORS preflight carries no credentials; the routes answer it themselves.
            g.user = {}
            return f(*args, **kwargs)
        token = request_token()
        user = resolve_user(token)
        if not user or not isinstance(user, dict) or not user.get("sub"):
            return jsonify({"error": "Authentication required", "code": "auth_required"}), 401
        g.user = user
        g.auth_token = token
        return f(*args, **kwargs)

    return decorated


def admin_required(f):
    """token_required, plus the account must have the admin role."""

    @token_required
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.method != "OPTIONS" and g.user.get("role") != "admin":
            return jsonify({"error": "Admin only", "code": "admin_required"}), 403
        return f(*args, **kwargs)

    return decorated
