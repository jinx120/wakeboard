"""Application wiring: create_app(settings) -> FastAPI."""
import asyncio
import contextlib
import logging
import os
import threading

from fastapi import FastAPI
from starlette.routing import Route

from wakeboard.actions import Actions
from wakeboard.api import build_api_router
from wakeboard.audit import AuditLog
from wakeboard.basepath import BasePathMiddleware, normalize
from wakeboard.auth import MIN_PASSWORD, AuthStore
from wakeboard.config import Settings
from wakeboard.db import connect
from wakeboard.mcp_server import build_mcp
from wakeboard.oauth import OAuthProvider, oauth_routes
from wakeboard.devices import DeviceRepo
from wakeboard.service import LockedAudit, LockedRepo, Service, host_key_ack_clearer
from wakeboard.ssh import SshRunner
from wakeboard.sshkeys import KeyStore
from wakeboard.status import Poller, Prober
from wakeboard.web.routes import mount_web

log = logging.getLogger(__name__)


class PathTokenApp:
    """For clients that cannot send an Authorization header (claude.ai custom
    connectors): /mcp/<token> becomes `Authorization: Bearer <token>` and is then
    checked by the same BearerAuthApp, so a wrong token gets the identical 401."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        token = (scope.get("path_params") or {}).get("token", "")
        headers = [(k, v) for k, v in scope["headers"] if k != b"authorization"]
        headers.append((b"authorization", b"Bearer " + token.encode("latin-1", "ignore")))
        await self.inner(dict(scope, headers=headers, wakeboard_path_token=True), receive, send)


def mount_mcp(app: FastAPI, mcp_app, base: str = "") -> None:
    """Serve the (already authenticated) MCP ASGI app at exactly /mcp (and /mcp/), plus
    {base}/mcp and {base}/mcp/ when a base path is set, with no redirect. Every alias
    is the same auth-wrapped app. Its session manager is run by create_app's lifespan."""
    base = normalize(base)
    paths = ["/mcp", "/mcp/"] + ([f"{base}/mcp", f"{base}/mcp/"] if base else [])
    for path in paths:
        app.router.routes.append(Route(path, endpoint=mcp_app))
    # Token-in-path alias: {base}/mcp/<token> (the token is the normal API token).
    for prefix in ("", base) if base else ("",):
        app.router.routes.append(Route(f"{prefix}/mcp/{{token}}", endpoint=PathTokenApp(mcp_app)))
    app.state.mcp = mcp_app


def mount_extras(app: FastAPI, service: Service, auth: AuthStore) -> None:
    """Plug-in point for the MCP server (/mcp) and the web UI."""
    oauth = OAuthProvider(auth)
    mount_mcp(app, build_mcp(service, auth, oauth), app.state.settings.base_path)
    app.router.routes.extend(oauth_routes(oauth, normalize(app.state.settings.base_path)))
    mount_web(app, service, auth, oauth=oauth, keystore=app.state.keystore, runner=app.state.runner,
              settings=app.state.settings)


def create_app(settings: Settings | None = None, *, prober=None, poller: Poller | None = None,
               actions_kw: dict | None = None, **service_kw) -> FastAPI:
    """Build the app. ``prober``/``poller``/``actions_kw`` (Actions sleep/clock/wol) and
    ``service_kw`` (Service local_ips/resolve/...) are test seams; production passes none."""
    settings = settings or Settings.from_env()
    conn = connect(settings.data_dir / "wakeboard.db")

    # One lock serializes every write on the shared connection (repo, audit, auth),
    # so one thread's rollback can never discard another's uncommitted write.
    db_lock = threading.RLock()
    auth = AuthStore(conn, lock=db_lock)
    pw = os.environ.get("WAKEBOARD_PASSWORD")
    if pw and not auth.password_set():
        if len(pw) < MIN_PASSWORD:
            # Same rule as the setup page; the first-run setup page asks instead.
            log.error("WAKEBOARD_PASSWORD ignored: it must be at least %d characters", MIN_PASSWORD)
        else:
            auth.set_password(pw)

    repo = LockedRepo(DeviceRepo(conn), db_lock)
    audit = LockedAudit(AuditLog(conn), db_lock)
    keystore = KeyStore(settings.data_dir)
    keystore.ensure_global()
    runner = SshRunner(keystore, settings.data_dir / "known_hosts", on_repin=host_key_ack_clearer(repo))
    prober = prober or Prober()
    actions = Actions(runner, prober, settings, **(actions_kw or {}))  # the ONE shared instance (per-device locks)
    state: dict[str, bool] = {}
    service = Service(repo, audit, actions, runner, prober, state, lock=db_lock, **service_kw)
    poller = poller or Poller()

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(poller.run(repo, prober, state, settings.poll_interval))
        app.state.poller_task = task
        try:
            mcp_app = getattr(app.state, "mcp", None)
            async with (mcp_app.session_manager.run() if mcp_app is not None
                        else contextlib.nullcontext()):
                yield
        finally:
            await service.jobs.close()
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    # No docs/OpenAPI routes: /healthz and the OAuth sign-in endpoints are the only public ones.
    app = FastAPI(title="Wakeboard", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.service = service
    app.state.auth = auth
    app.state.repo = repo
    app.state.audit = audit
    app.state.keystore = keystore
    app.state.runner = runner
    app.state.actions = actions
    app.state.state = state
    app.state.jobs = service.jobs

    @app.get("/healthz")
    async def healthz():
        return {"ok": True}

    app.include_router(build_api_router(service, auth))
    # MCP (/mcp) and web UI routers plug in here.
    mount_extras(app, service, auth)
    base = settings.base_path or os.environ.get("WAKEBOARD_BASE_PATH")
    if base and normalize(base):
        app.add_middleware(BasePathMiddleware, prefix=base)
    return app


_app: FastAPI | None = None


def __getattr__(name: str):
    # `uvicorn wakeboard.main:app` builds the app lazily, so importing this module
    # (e.g. in tests) never touches /data.
    global _app
    if name == "app":
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(name)
