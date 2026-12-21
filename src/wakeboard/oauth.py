"""OAuth sign-in for the MCP endpoint, so a client such as claude.ai can connect with the
Wakeboard password instead of a secret in the URL.

The protocol work (parameter checks, PKCE, client authentication) is done by the MCP SDK's
handlers; this module stores clients and tokens (hashed, in the kv table) and builds the
discovery documents. The password page itself is /oauth/consent in web/routes.py.

Everything is served under the base path. The first 401 names the resource metadata URL, so
nothing has to answer at the root of the host.
"""
import hashlib
import json
import secrets
import time
from urllib.parse import urlsplit

from itsdangerous import BadData, URLSafeTimedSerializer
from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.handlers.revoke import RevocationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import ClientAuthenticator
from mcp.server.auth.provider import (AccessToken, AuthorizationCode, AuthorizationParams, RefreshToken,
                                      RegistrationError, TokenError, construct_redirect_uri)
from mcp.server.auth.routes import build_metadata
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

CODE_TTL = 5 * 60
REQUEST_TTL = 10 * 60          # how long the password page stays valid
ACCESS_TTL = 3600
REFRESH_TTL = 90 * 24 * 3600
REFRESH_GRACE = 60             # a rotated refresh token still works briefly, in case the reply got lost
MAX_CLIENTS = 200
MAX_CLIENT_BYTES = 8192
HOSTED_REDIRECTS = {"https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"}
LOOPBACK = {"localhost", "127.0.0.1", "[::1]", "::1"}

CLIENT, ACCESS, REFRESH = "oauth.client.", "oauth.at.", "oauth.rt."


def redirect_allowed(uri: str) -> bool:
    """Only Claude's own callback, or an app on the user's computer. Registration is open to
    anyone, so this keeps a stranger's site from ever receiving a code."""
    if uri in HOSTED_REDIRECTS:
        return True
    u = urlsplit(uri)
    return u.scheme == "http" and u.hostname in LOOPBACK and not u.username


def public_base(request: Request) -> str:
    """The URL prefix this client used, e.g. https://host.ts.net/wakeboard. It only shapes the
    documents sent back to the same client, so trusting its Host header harms nobody else."""
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    scheme = "https" if proto == "https" or request.url.scheme == "https" else "http"
    return f"{scheme}://{request.headers.get('host', 'localhost')}{request.scope.get('wakeboard_base', '')}"


def challenge(request: Request) -> str:
    url = f"{public_base(request)}/.well-known/oauth-protected-resource"
    # the Host header is client input: never let it break out of the quoted value
    return "Bearer" if any(c in url for c in '"\\ ') else f'Bearer resource_metadata="{url}"'


class OAuthProvider:
    def __init__(self, auth, now=time.time):
        self.auth, self.now = auth, now
        self._codes: dict[str, AuthorizationCode] = {}   # short-lived: a restart just means trying again

    # ---- storage
    @staticmethod
    def _key(prefix: str, secret: str) -> str:
        return prefix + hashlib.sha256(secret.encode()).hexdigest()

    def _rows(self, prefix: str) -> dict[str, dict]:
        rows = self.auth.conn.execute(
            "SELECT key, value FROM kv WHERE substr(key, 1, ?) = ?", (len(prefix), prefix)).fetchall()
        return {r["key"]: json.loads(r["value"]) for r in rows}

    def _put(self, key: str, value: dict) -> None:
        with self.auth._lock:
            self.auth._set(key, json.dumps(value))

    def _drop(self, *keys: str) -> None:
        with self.auth._lock:
            for k in keys:
                self.auth._delete(k)

    def _load(self, prefix: str, token: str) -> dict | None:
        raw = self.auth._get(self._key(prefix, token))
        row = json.loads(raw) if raw else None
        return row if row and row["expires_at"] > self.now() else None

    def _prune(self) -> None:
        now = self.now()
        for prefix in (ACCESS, REFRESH):
            self._drop(*(k for k, v in self._rows(prefix).items() if v["expires_at"] <= now))

    # ---- clients
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        raw = self.auth._get(CLIENT + client_id)
        return OAuthClientInformationFull.model_validate_json(raw) if raw else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in client_info.redirect_uris or []]
        if not uris or not all(redirect_allowed(u) for u in uris):
            raise RegistrationError("invalid_redirect_uri", "only Claude's callback or a localhost address is accepted")
        data = client_info.model_dump(mode="json", exclude_none=True)
        if len(json.dumps(data)) > MAX_CLIENT_BYTES:
            raise RegistrationError("invalid_client_metadata", "client metadata is too large")
        # Anyone can register, so the oldest clients that nobody signed in with make room.
        self._prune()
        clients = self._rows(CLIENT)
        used = {v["client_id"] for v in self._rows(REFRESH).values()}
        idle = sorted((k for k, v in clients.items() if v["client_id"] not in used),
                      key=lambda k: clients[k].get("client_id_issued_at") or 0)
        self._drop(*idle[:max(0, len(clients) - MAX_CLIENTS + 1)])
        self._put(CLIENT + client_info.client_id, data)

    # ---- the password page
    def _signer(self):
        return URLSafeTimedSerializer(self.auth._secret(), salt="wakeboard-oauth-request")

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        blob = self._signer().dumps({"client_id": client.client_id, "params": params.model_dump(mode="json")})
        return f"/oauth/consent?request={blob}"

    async def pending(self, blob: str) -> tuple[OAuthClientInformationFull, AuthorizationParams] | None:
        """The request behind a password page, or None when it is forged, too old or its client is gone."""
        try:
            data = self._signer().loads(blob, max_age=REQUEST_TTL)
        except BadData:
            return None
        client = await self.get_client(data["client_id"])
        return (client, AuthorizationParams.model_validate(data["params"])) if client else None

    def approve(self, client: OAuthClientInformationFull, p: AuthorizationParams) -> str:
        """Call only after the password was checked. Returns where to send the browser."""
        now = self.now()
        self._codes = {k: c for k, c in self._codes.items() if c.expires_at > now}
        code = secrets.token_urlsafe(32)
        self._codes[code] = AuthorizationCode(
            code=code, scopes=p.scopes or [], expires_at=now + CODE_TTL, client_id=client.client_id,
            code_challenge=p.code_challenge, redirect_uri=p.redirect_uri,
            redirect_uri_provided_explicitly=p.redirect_uri_provided_explicitly, resource=p.resource)
        return construct_redirect_uri(str(p.redirect_uri), code=code, state=p.state)

    @staticmethod
    def deny(p: AuthorizationParams) -> str:
        return construct_redirect_uri(str(p.redirect_uri), error="access_denied", state=p.state)

    # ---- codes and tokens
    async def load_authorization_code(self, client, authorization_code: str) -> AuthorizationCode | None:
        return self._codes.get(authorization_code)

    async def exchange_authorization_code(self, client, authorization_code: AuthorizationCode) -> OAuthToken:
        if self._codes.pop(authorization_code.code, None) is None:
            raise TokenError("invalid_grant", "authorization code was already used")
        return self._issue(client.client_id, authorization_code.scopes)

    def _issue(self, client_id: str, scopes: list[str]) -> OAuthToken:
        self._prune()
        at, rt, now = secrets.token_urlsafe(32), secrets.token_urlsafe(32), int(self.now())
        base = {"client_id": client_id, "scopes": scopes}
        self._put(self._key(ACCESS, at), {**base, "expires_at": now + ACCESS_TTL})
        self._put(self._key(REFRESH, rt), {**base, "expires_at": now + REFRESH_TTL})
        return OAuthToken(access_token=at, token_type="Bearer", expires_in=ACCESS_TTL, refresh_token=rt,
                          scope=" ".join(scopes) or None)

    async def load_refresh_token(self, client, refresh_token: str) -> RefreshToken | None:
        row = self._load(REFRESH, refresh_token)
        return RefreshToken(token=refresh_token, **row) if row else None

    async def exchange_refresh_token(self, client, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        key = self._key(REFRESH, refresh_token.token)
        row = self._load(REFRESH, refresh_token.token)
        if row:
            self._put(key, {**row, "expires_at": min(row["expires_at"], int(self.now()) + REFRESH_GRACE)})
        return self._issue(client.client_id, scopes)

    async def load_access_token(self, token: str) -> AccessToken | None:
        row = self._load(ACCESS, token)
        return AccessToken(token=token, **row) if row else None

    async def revoke_token(self, token) -> None:
        """Signing out one token signs that client out completely."""
        self.sign_out(token.client_id)

    # ---- used by the MCP endpoint and the settings page
    def check(self, token: str | None) -> bool:
        return bool(token) and self._load(ACCESS, token) is not None

    def apps(self) -> list[str]:
        """Names of the clients that are signed in."""
        self._prune()
        used = {v["client_id"] for v in self._rows(REFRESH).values()}
        return sorted(v.get("client_name") or "Unnamed app"
                      for v in self._rows(CLIENT).values() if v["client_id"] in used)

    def sign_out(self, client_id: str | None = None) -> None:
        """Sign out one client, or every client."""
        for prefix in (ACCESS, REFRESH):
            self._drop(*(k for k, v in self._rows(prefix).items() if client_id in (None, v["client_id"])))
        self._codes = {k: c for k, c in self._codes.items() if client_id not in (None, c.client_id)}


def oauth_routes(provider: OAuthProvider, base: str = "") -> list[Route]:
    registration = ClientRegistrationOptions(enabled=True)
    clients = ClientAuthenticator(provider)

    async def resource(request: Request):
        b = public_base(request)
        return JSONResponse({"resource": f"{b}/mcp", "authorization_servers": [b],
                             "bearer_methods_supported": ["header"], "resource_name": "Wakeboard"})

    async def server(request: Request):
        b = public_base(request)
        meta = build_metadata(AnyHttpUrl(b), None, registration, RevocationOptions(enabled=True))
        # AnyHttpUrl adds a slash to a bare host; clients compare the issuer as a plain string
        return JSONResponse({**meta.model_dump(mode="json", exclude_none=True), "issuer": b})

    routes = [Route("/authorize", AuthorizationHandler(provider).handle, methods=["GET", "POST"]),
              Route("/token", TokenHandler(provider, clients).handle, methods=["POST"]),
              Route("/register", _limited(RegistrationHandler(provider, options=registration).handle), methods=["POST"]),
              Route("/revoke", RevocationHandler(provider, clients).handle, methods=["POST"])]
    # Under the base path, plus the spec's root locations for a proxy that forwards /.well-known.
    for tail in dict.fromkeys(("", "/mcp", f"{base}/mcp")):
        routes.append(Route(f"/.well-known/oauth-protected-resource{tail}", resource))
    for doc in ("oauth-authorization-server", "openid-configuration"):
        for tail in dict.fromkeys(("", base)):
            routes.append(Route(f"/.well-known/{doc}{tail}", server))
    return routes


def _limited(handler, limit: int = 64 * 1024):
    async def limited(request: Request):
        size = request.headers.get("content-length", "")
        if not size.isdigit() or int(size) > limit:
            return JSONResponse({"error": "invalid_client_metadata"}, 413)
        return await handler(request)
    return limited
