"""OAuth sign-in for /mcp, through a stand-in for `tailscale funnel --set-path /wakeboard`:
only /wakeboard is forwarded (prefix stripped), so nothing may depend on the root of the host."""
import base64
import contextlib
import hashlib
import re
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from mcp import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.auth.oauth2 import AuthorizationCodeResult
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientMetadata

from wakeboard import oauth as oauth_mod
from wakeboard.config import Settings
from wakeboard.main import create_app
from wakeboard.oauth import OAuthProvider, redirect_allowed

HOST = "https://pi.example.ts.net"
SITE = HOST + "/wakeboard"
CALLBACK = "https://claude.ai/api/mcp/auth_callback"
PW = "correct horse"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
ACCEPT = {"Accept": "application/json, text/event-stream"}


class Funnel:
    def __init__(self, app):
        self.app, self.outside = app, []

    async def __call__(self, scope, receive, send):
        path = scope["path"]
        if not path.startswith("/wakeboard"):
            self.outside.append(path)
            await send({"type": "http.response.start", "status": 404, "headers": []})
            return await send({"type": "http.response.body", "body": b""})
        path = path[len("/wakeboard"):] or "/"
        headers = [*scope["headers"], (b"x-forwarded-proto", b"https")]
        await self.app(dict(scope, scheme="http", path=path, raw_path=path.encode(), headers=headers), receive, send)


class Prober:
    async def is_up(self, d):
        return False


@pytest.fixture
def app(tmp_path):
    app = create_app(Settings(data_dir=tmp_path, poll_interval=3600, base_path="/wakeboard"), prober=Prober())
    app.state.auth.set_password(PW)
    return app


@contextlib.asynccontextmanager
async def browser(app, **kw):
    async with app.router.lifespan_context(app):
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=Funnel(app)), base_url=SITE, **kw) as c:
            yield c


async def register(c, uri=CALLBACK, **extra):
    return await c.post(SITE + "/register", json={
        "redirect_uris": [uri], "token_endpoint_auth_method": "none", "client_name": "Claude", **extra})


async def open_consent(c, client_id, uri=CALLBACK, **extra):
    return await c.get(SITE + "/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": uri, "state": "s1",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256", **extra}, follow_redirects=True)


def fields(html):
    return dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', html))


async def submit(c, page, password=PW, **extra):
    return await c.post(SITE + "/oauth/consent", data={**fields(page.text), "password": password, **extra})


async def sign_in(c):
    cid = (await register(c)).json()["client_id"]
    r = await submit(c, await open_consent(c, cid))
    q = parse_qs(urlsplit(r.headers["location"]).query)
    return cid, q["code"][0]


async def redeem(c, cid, code, verifier=VERIFIER, uri=CALLBACK):
    return await c.post(SITE + "/token", data={"grant_type": "authorization_code", "client_id": cid, "code": code,
                                               "redirect_uri": uri, "code_verifier": verifier})


async def mcp_status(c, token):
    r = await c.post(SITE + "/mcp", json=INIT, headers={**ACCEPT, "Authorization": f"Bearer {token}"})
    return r.status_code


class Storage:
    tokens = client = None
    async def get_tokens(self): return self.tokens
    async def set_tokens(self, t): self.tokens = t
    async def get_client_info(self): return self.client
    async def set_client_info(self, c): self.client = c


async def test_official_client_signs_in_with_only_the_password(app):
    async with browser(app) as web:
        got = {}

        async def visit(url):
            assert url.startswith(SITE + "/authorize")
            r = await submit(web, await web.get(url, follow_redirects=True))
            assert r.status_code == 303 and r.headers["location"].startswith(CALLBACK + "?")
            got.update(parse_qs(urlsplit(r.headers["location"]).query))

        async def callback():
            return AuthorizationCodeResult(code=got["code"][0], state=got["state"][0])

        store = Storage()
        flow = OAuthClientProvider(f"{SITE}/mcp", OAuthClientMetadata(
            redirect_uris=[CALLBACK], token_endpoint_auth_method="none", client_name="Claude"),
            store, visit, callback)
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=Funnel(app)), auth=flow) as http:
            async with Client(streamable_http_client(f"{SITE}/mcp", http_client=http)) as c:
                assert "handoff" in {t.name for t in (await c.list_tools()).tools}
        assert store.tokens.refresh_token and got["state"]
        assert any(r["action"] == "oauth_sign_in" for r in app.state.audit.list())


async def test_discovery_documents(app):
    async with browser(app) as c:
        r = await c.post(SITE + "/mcp", json=INIT, headers=ACCEPT)
        url = re.fullmatch(r'Bearer resource_metadata="(.+)"', r.headers["www-authenticate"])[1]
        doc = (await c.get(url)).json()
        assert doc["resource"] == SITE + "/mcp" and doc["authorization_servers"] == [SITE]
        meta = (await c.get(SITE + "/.well-known/openid-configuration")).json()
        assert meta["issuer"] == SITE and meta["code_challenge_methods_supported"] == ["S256"]
        assert "none" in meta["token_endpoint_auth_methods_supported"]
        for k in ("authorization_endpoint", "token_endpoint", "registration_endpoint", "revocation_endpoint"):
            assert meta[k].startswith(SITE + "/")
        r = await c.post(SITE + "/mcp", json=INIT, headers={**ACCEPT, "Host": 'x" evil="1'})
        assert r.headers["www-authenticate"] == "Bearer"


def test_redirects_are_limited():
    for ok in (CALLBACK, "https://claude.com/api/mcp/auth_callback", "http://localhost:3118/callback",
               "http://127.0.0.1/callback"):
        assert redirect_allowed(ok), ok
    for bad in ("https://evil.example/cb", CALLBACK + "/../x", "https://claude.ai.evil.example/api/mcp/auth_callback",
                "https://claude.ai/other", "http://localhost.evil.example/", "http://localhost@evil.example/",
                "javascript:alert(1)", "https://localhost/x"):
        assert not redirect_allowed(bad), bad


async def test_register_refuses_other_sites_and_big_bodies(app):
    async with browser(app) as c:
        assert (await register(c, "https://evil.example/cb")).status_code == 400
        assert (await register(c, client_name="x" * 9000)).status_code == 400
        assert (await register(c, client_name="x" * 70000)).status_code == 413


async def test_password_page(app):
    async with browser(app) as c:
        cid = (await register(c, client_name="<b>Claude</b>")).json()["client_id"]
        page = await open_consent(c, cid)
        assert "&lt;b&gt;Claude" in page.text and "claude.ai" in page.text
        assert "form-action 'self' https://claude.ai;" in page.headers["content-security-policy"]
        # no CSRF token, wrong password, tampered request: no code
        assert (await c.post(SITE + "/oauth/consent", data={"request": fields(page.text)["request"], "password": PW})).status_code == 403
        r = await submit(c, page, "wrong"); assert r.status_code == 401 and "Incorrect" in r.text
        assert (await submit(c, page, request="x" + fields(page.text)["request"])).status_code == 400
        r = await submit(c, page, "", op="deny")
        assert r.headers["location"] == CALLBACK + "?error=access_denied&state=s1"
        for _ in range(4):
            await submit(c, page, "wrong")
        assert (await submit(c, page)).status_code == 429        # same lockout as the login page


async def test_a_web_session_is_not_enough(app):
    async with browser(app) as c:
        login = await c.get(SITE + "/login")
        await c.post(SITE + "/login", data={**fields(login.text), "password": PW})
        cid = (await register(c)).json()["client_id"]
        assert (await submit(c, await open_consent(c, cid), "")).status_code == 401


async def test_codes_are_single_use_and_need_pkce(app):
    async with browser(app) as c:
        cid, code = await sign_in(c)
        other = (await register(c)).json()["client_id"]
        assert (await redeem(c, cid, code, verifier="w" * 64)).json()["error"] == "invalid_grant"
        assert (await redeem(c, other, code)).status_code == 400
        assert (await redeem(c, cid, code)).status_code == 200
        assert (await redeem(c, cid, code)).json()["error"] == "invalid_grant"


async def test_tokens_open_mcp_only_and_expire(app):
    async with browser(app) as c:
        cid, code = await sign_in(c)
        tok = (await redeem(c, cid, code)).json()
        at = tok["access_token"]
        assert await mcp_status(c, at) == 200
        assert (await c.get(SITE + "/api/v1/devices", headers={"Authorization": f"Bearer {at}"})).status_code == 401
        assert (await c.post(f"{SITE}/mcp/{at}", json=INIT, headers=ACCEPT)).status_code == 401
        assert await mcp_status(c, tok["refresh_token"]) == 401
        dump = "\n".join(app.state.auth.conn.iterdump())
        assert at not in dump and tok["refresh_token"] not in dump          # only hashes are stored


async def test_refresh_rotates(app, monkeypatch):
    async with browser(app) as c:
        cid, code = await sign_in(c)
        rt = (await redeem(c, cid, code)).json()["refresh_token"]
        refresh = lambda t: c.post(SITE + "/token", data={"grant_type": "refresh_token", "client_id": cid, "refresh_token": t})
        new = (await refresh(rt)).json()
        assert new["refresh_token"] != rt and await mcp_status(c, new["access_token"]) == 200
        assert (await refresh(rt)).status_code == 200                       # reply lost: a quick retry works
        monkeypatch.setattr(oauth_mod, "REFRESH_GRACE", -1)
        await refresh(new["refresh_token"])
        r = await refresh(new["refresh_token"])
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


async def test_signing_out(app):
    async with browser(app) as c:
        cid, code = await sign_in(c)
        at = (await redeem(c, cid, code)).json()["access_token"]
        login = await c.get(SITE + "/login")
        await c.post(SITE + "/login", data={**fields(login.text), "password": PW})
        page = await c.get(SITE + "/settings"); assert "Signed in with your password: Claude." in page.text
        r = await c.post(SITE + "/settings", data={"csrf": fields(page.text)["csrf"], "op": "sign_out_apps"})
        assert r.status_code == 200 and await mcp_status(c, at) == 401
        cid, code = await sign_in(c)
        at = (await redeem(c, cid, code)).json()["access_token"]
        page = await c.get(SITE + "/settings")
        await c.post(SITE + "/settings", data={"csrf": fields(page.text)["csrf"], "op": "password", "current": PW,
                                               "new": "another one", "confirm": "another one"})
        assert await mcp_status(c, at) == 401                               # a new password ends every sign-in


async def test_strangers_cannot_push_out_a_signed_in_app(app, monkeypatch):
    monkeypatch.setattr(oauth_mod, "MAX_CLIENTS", 5)
    async with browser(app) as c:
        cid, code = await sign_in(c)
        await redeem(c, cid, code)
        for _ in range(12):
            assert (await register(c)).status_code == 201
        p = OAuthProvider(app.state.auth)
        assert await p.get_client(cid) and len(p._rows(oauth_mod.CLIENT)) == 5


async def test_expired_tokens(app):
    p = OAuthProvider(app.state.auth, now=lambda: clock[0])
    clock = [1000.0]
    tok = p._issue("c1", [])
    assert p.check(tok.access_token)
    clock[0] += oauth_mod.ACCESS_TTL + 1
    assert not p.check(tok.access_token) and await p.load_refresh_token(None, tok.refresh_token)
    clock[0] += oauth_mod.REFRESH_TTL
    assert await p.load_refresh_token(None, tok.refresh_token) is None
    p._prune(); assert not p._rows(oauth_mod.ACCESS) and not p._rows(oauth_mod.REFRESH)
