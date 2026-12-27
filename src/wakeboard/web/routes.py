"""Web UI: cookie-session pages over Service.

Safety rules live in Service; this module only adds the browser concerns:
session cookies, CSRF on every POST (checked once, in the router dependency),
security headers, and turning every Service error into a readable page.
"""
import hashlib
import hmac
import ipaddress
import logging
import re
import secrets
import time
from pathlib import Path
from urllib.parse import quote

import asyncssh
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader

from wakeboard.api import client_ip
from wakeboard.auth import MIN_PASSWORD, SESSION_MAX_AGE, LockedOut
from wakeboard.devices import (NAME_RE, RESERVED_NAMES, TYPE_ORDER, VALID_SHUTDOWN_MODES, VALID_TYPES, Device,
                               DuplicateDevice, UnknownDevice, valid_name)
from wakeboard.oauth import OAuthProvider
from wakeboard.service import (AuditUnavailable, ConfirmationRequired, InvalidRequest, JobFinished,
                               RunCommandDisabled, UnknownJob)
from wakeboard.ssh import ConnectFailed, EnrollmentFailed, HostKeyChanged
from wakeboard.targets import NoDevices, UnknownTarget, is_bulk, resolve_targets
from wakeboard.web import present
from wakeboard.wol import normalize_mac
from wakeboard.wolenable import PRESETS

log = logging.getLogger(__name__)

CALLER = "ui"
SESSION_COOKIE = "wakeboard_session"
ANON_COOKIE = "wakeboard_csrf"          # pre-login CSRF nonce (login / setup forms)
PUBLIC_PATHS = {"/login", "/setup", "/oauth/consent"}
AUDIT_LIMIT = 200
HISTORY_LIMIT = 50

CSP = ("default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
       "frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
SECURITY_HEADERS = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
]

_HERE = Path(__file__).parent
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
DEVICE_ACTIONS = {"wake", "shutdown", "reboot", "switch-os", "wol-check", "wake-test", "enable-wol", "enroll",
                  "ack-host-key", "delete", "edit"}
BULK_ACTIONS = {"wake", "shutdown", "reboot"}
# Actions that need confirm=1: app.js asks in a popup, and without JavaScript the confirm page
# does (a plain POST without confirm=1 is sent there). Every other caller gets a 409.
BULK_CONFIRM_ACTIONS = {"shutdown", "reboot"}
DEVICE_CONFIRM_ACTIONS = {"shutdown", "reboot", "switch-os", "wake-test", "enable-wol", "delete", "ack-host-key"}
# actions that run as a background job when app.js asks for JSON: URL name -> Service.start name
JOB_ACTIONS = {"wake": "wake", "shutdown": "shutdown", "reboot": "reboot", "switch-os": "switch_os",
               "wol-check": "wake_check", "wake-test": "wake_test", "enable-wol": "enable_wol"}


# ---- plumbing --------------------------------------------------------------------

class SecurityHeaders:
    """Pure ASGI middleware: adds the security headers to every HTTP response
    (pure ASGI so streaming responses such as MCP are untouched)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def _send(msg):
            if msg["type"] == "http.response.start":
                names = {k.lower() for k, _ in msg.get("headers", [])}
                msg["headers"] = list(msg.get("headers", [])) + [
                    (k, v) for k, v in SECURITY_HEADERS if k not in names]
            await send(msg)
        await self.app(scope, receive, _send)


class WebError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


class LoginRequired(Exception):
    pass


def _is_https(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or proto == "https"


def _is_hx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def _wants_json(request: Request) -> bool:
    """app.js asks for JSON; browsers without it never do."""
    return "application/json" in request.headers.get("accept", "")


def _asset(name: str) -> str:
    """Static URL that changes with the content, so a phone never mixes old and new files."""
    digest = hashlib.sha256((_HERE / "static" / name).read_bytes()).hexdigest()[:10]
    return f"/static/{name}?v={digest}"


def _failure(e: Exception, what: str) -> tuple[int, str]:
    """(status, readable message) for anything a Service call can raise."""
    if isinstance(e, ConfirmationRequired):          # includes SelfTargetRefused
        return 409, str(e)
    if isinstance(e, UnknownTarget):
        return 404, "No such device or group."
    if isinstance(e, NoDevices):
        return 404, f"Nothing to do: {e}"
    if isinstance(e, (RunCommandDisabled, InvalidRequest)):
        return 400, str(e)
    if isinstance(e, AuditUnavailable):
        return 503, str(e)
    log.error("%s failed unexpectedly: %s", what, type(e).__name__)
    return 500, "Internal error; nothing more is known. See server logs."


def _cookie(response: Response, request: Request, name: str, value: str, max_age: int | None) -> None:
    response.set_cookie(name, value, max_age=max_age, path="/", httponly=True,
                        samesite="strict", secure=_is_https(request))


def _q(v) -> str:
    return quote(str(v), safe="")


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(_HERE / "templates")), autoescape=True)
    env.filters["uptime"] = present.uptime
    env.globals["types"] = TYPE_ORDER
    env.globals["wol_presets"] = PRESETS
    env.filters["q"] = _q
    env.globals["type_labels"] = present.TYPE_LABELS
    env.globals["css_url"], env.globals["js_url"] = _asset("style.css"), _asset("app.js")
    return env


class FormError(ValueError):
    pass


def _parse_device(form, existing: Device | None) -> Device:
    """Form -> Device. Blank optional fields become None. Raises FormError."""
    def f(k, default=""):
        return str(form.get(k, default) or "").strip()

    name = f("name")
    if not valid_name(name):
        raise FormError("Invalid name: use 1-64 letters, digits, '.', '_' or '-' "
                        "(not 'all' or 'new').")
    host = f("host")
    if not host or len(host) > 253 or any(c.isspace() for c in host) or host.startswith("-"):
        raise FormError("Invalid host: give an IP address or hostname.")
    user = f("ssh_user") or "root"
    if not _USER_RE.fullmatch(user):
        raise FormError("Invalid SSH user name.")
    try:
        port = int(f("ssh_port") or "22")
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise FormError("Invalid SSH port: must be 1-65535.")
    broadcast = f("broadcast") or None
    if broadcast is not None:
        try:
            ipaddress.IPv4Address(broadcast)
        except ValueError:
            raise FormError("Invalid broadcast address: must be an IPv4 address.") from None
    dtype = f("type") or "linux"
    if dtype not in VALID_TYPES:
        raise FormError(f"Invalid type: choose one of {', '.join(TYPE_ORDER)}.")
    wol_method = f("wol_method") or "auto"
    if wol_method not in PRESETS:
        raise FormError("Invalid WoL method.")
    mode = f("shutdown_mode") or None
    if mode is not None and mode not in VALID_SHUTDOWN_MODES:
        raise FormError("Invalid shutdown mode.")
    groups = [g.strip() for g in f("groups").split(",") if g.strip()]
    for g in groups:
        if not NAME_RE.fullmatch(g) or g.lower() in RESERVED_NAMES:
            raise FormError(f"Invalid group name {g!r}: use letters, digits, '.', '_' or '-'.")
    notes = str(form.get("notes", "") or "")
    if len(notes) > 2000:
        raise FormError("Notes are too long (max 2000 characters).")
    mac = f("mac") or None
    if mac is not None:
        try:
            mac = normalize_mac(mac)
        except ValueError:
            raise FormError("Invalid MAC address: use the form aa:bb:cc:dd:ee:ff.") from None
    # A form without these fields (a page loaded before an upgrade) keeps the stored values.
    dual = {k: f(k) if k in form or existing is None else getattr(existing, k)
            for k in ("machine", "os_label", "boot_entry")}
    keep = {}
    if existing is not None:
        keep = {"id": existing.id, "key_id": existing.key_id, "host_key_ack": existing.host_key_ack,
                "wake_test_result": existing.wake_test_result, "wake_test_at": existing.wake_test_at}
    try:
        return Device(name=name, host=host, ssh_user=user, ssh_port=port, mac=mac, broadcast=broadcast,
                      type=dtype, groups=groups, shutdown_mode=mode, notes=notes, wol_method=wol_method,
                      allow_run_command=form.get("allow_run_command") == "1",
                      bios_verified=form.get("bios_verified") == "1",
                      is_self=form.get("is_self") == "1", **dual, **keep)
    except ValueError as e:
        raise FormError(f"Invalid device: {str(e)[:200]}") from None


def _enroll_reason(e: BaseException) -> str:
    """Generic failure reason: never the exception text, which could echo input."""
    if isinstance(e, EnrollmentFailed):
        return ("password authentication failed" if "password authentication" in str(e)
                else "installing the key failed")
    if isinstance(e, HostKeyChanged):
        return "the host key changed; acknowledge it first"
    if isinstance(e, TimeoutError):
        return "timed out"
    if isinstance(e, (ConnectFailed, OSError, asyncssh.Error)):
        return "could not connect"
    return "enrollment failed"


# ---- the router --------------------------------------------------------------------

def build_web_router(service, auth, *, keystore, runner, settings, oauth) -> APIRouter:
    env = _env()
    repo = service.repo

    def session_of(request: Request) -> str | None:
        c = request.cookies.get(SESSION_COOKIE)
        return c if c and auth.valid_session(c) else None

    def expected_csrf(request: Request, public: bool) -> str | None:
        if public:
            base = request.cookies.get(ANON_COOKIE)
            return auth.csrf_token("a:" + base) if base else None
        s = session_of(request)
        return auth.csrf_token("s:" + s) if s else None

    async def guard(request: Request) -> None:
        """The one place that enforces login and CSRF for every web route."""
        public = request.url.path in PUBLIC_PATHS
        if not public and session_of(request) is None:
            raise LoginRequired()
        if request.method in ("GET", "HEAD"):
            return
        if request.url.path == "/setup" and auth.password_set():
            raise WebError(404, "Not found.")     # setup is gone once a password exists
        expected = expected_csrf(request, public)
        sent = request.headers.get("x-csrf-token")
        if not sent:
            try:
                sent = (await request.form()).get("csrf")
            except Exception:
                sent = None
        # compare as bytes: compare_digest raises TypeError on non-ASCII str (would be a 500)
        if (not expected or not isinstance(sent, str)
                or not hmac.compare_digest(sent.encode("utf-8", "replace"), expected.encode())):
            raise WebError(403, "Your form expired or the request was forged (bad CSRF token). "
                                "Reload the page and try again.")

    r = APIRouter(dependencies=[Depends(guard)])

    def page(request: Request, template: str, csrf: str, authed: bool, **ctx) -> str:
        return env.get_template(template).render(csrf=csrf, authed=authed,
                                                 base=request.scope.get("wakeboard_base", ""), **ctx)

    def render(request: Request, template: str, status: int = 200, *, anon: str | None = None,
               headers: dict | None = None, **ctx) -> HTMLResponse:
        if anon is not None:
            csrf = auth.csrf_token("a:" + anon)
            authed = False
        else:
            s = session_of(request)
            csrf = auth.csrf_token("s:" + s) if s else ""
            authed = s is not None
        resp = HTMLResponse(page(request, template, csrf, authed, **ctx), status_code=status, headers=headers)
        resp.headers["cache-control"] = "no-store"
        if anon is not None:
            _cookie(resp, request, ANON_COOKIE, anon, None)
        return resp

    def fragment(request: Request, template: str, **ctx) -> Response:
        """A part of a page that app.js polls: 304 when nothing changed. It holds the session's
        CSRF token, so the tag differs per session too."""
        resp = render(request, template, **ctx)
        tag = f'"{hashlib.sha256(resp.body).hexdigest()[:32]}"'
        if request.headers.get("if-none-match") == tag:
            return Response(status_code=304, headers={"etag": tag, "cache-control": "no-store"})
        resp.headers["etag"] = tag
        return resp

    def anon_nonce(request: Request) -> str:
        return request.cookies.get(ANON_COOKIE) or secrets.token_urlsafe(24)

    def login_response(request: Request, location: str = "/") -> Response:
        resp = RedirectResponse(location, status_code=303)
        _cookie(resp, request, SESSION_COOKIE, auth.new_session(), SESSION_MAX_AGE)
        resp.delete_cookie(ANON_COOKIE, path="/")
        return resp

    def get_device(name: str) -> Device:
        d = repo.get(name)
        if d is None:
            raise WebError(404, "No such device.")
        return d

    def result(request: Request, title: str, *, results=None, message=None, ok=True,
               confirm_url=None, status=200) -> HTMLResponse:
        tpl = "_result.html" if _is_hx(request) else "result.html"
        return render(request, tpl, status, title=title, results=results, message=message, ok=ok,
                      confirm_url=confirm_url)

    async def run_action(request: Request, title: str, coro, *, confirm_url=None) -> HTMLResponse:
        """Await a Service call; every error becomes a readable message, never a 500 page."""
        try:
            res = await coro
        except Exception as e:
            status, message = _failure(e, title)
            return result(request, title, message=message, ok=False, status=status,
                          confirm_url=confirm_url if status == 409 else None)
        return result(request, title, results=res)

    def confirm_url(action: str, target: str) -> str:
        return f"/confirm/{action}?target={_q(target)}"

    def needs_confirm(request: Request, title: str, url: str, warn: str | None = None) -> Response:
        """Nothing ran: this request did not say that a human confirmed it."""
        message = "This needs to be confirmed first." + (f" WARNING: {warn}" if warn else "")
        if _wants_json(request):
            return JSONResponse({"error": message}, 409)
        if _is_hx(request):
            return result(request, title, message=message, ok=False, confirm_url=url, status=409)
        return RedirectResponse(url, status_code=303)

    async def job_json(job: dict, history: list[dict] = (), devices: list[dict] | None = None) -> dict:
        devices = await service.list_devices() if devices is None else devices
        return {**job, "view": present.job_view(job, devices, history)}

    async def start_job(title: str, action: str, target: str, **options) -> JSONResponse:
        """Start the action and answer at once. Refusals come back as {"error": ...}."""
        try:
            job = await service.start(JOB_ACTIONS[action], target, CALLER, **options)
        except Exception as e:
            status, message = _failure(e, title)
            return JSONResponse({"error": present.sentence(message)}, status)
        return JSONResponse(await job_json(service.jobs.get(job.id), service.jobs.list()), 202,
                            headers={"cache-control": "no-store"})

    # -- login / setup / logout

    @r.get("/login")
    async def login_page(request: Request):
        if not auth.password_set():
            return RedirectResponse("/setup", status_code=303)
        if session_of(request):
            return RedirectResponse("/", status_code=303)
        return render(request, "login.html", anon=anon_nonce(request))

    @r.post("/login")
    async def login_post(request: Request):
        form = await request.form()
        pw = str(form.get("password", "") or "")
        anon = request.cookies[ANON_COOKIE]    # guard checked it exists
        try:
            ok = await auth.check_password_async(pw, client_ip(request))
        except LockedOut as e:
            return render(request, "login.html", 429, anon=anon, headers={"Retry-After": str(e.retry_after)},
                          error=f"Too many failed attempts. Try again in {e.retry_after} seconds.")
        if not ok:
            return render(request, "login.html", 401, anon=anon, error="Incorrect password.")
        return login_response(request)

    # -- OAuth sign-in for MCP clients: always asks for the password, even with a web session,
    # so a link someone sends you can never connect an app by itself.

    async def oauth_request(blob: str):
        got = await oauth.pending(blob) if auth.password_set() else None
        if got is None:
            raise WebError(400, "This sign-in link is no longer valid. Go back to the app and connect again.")
        return got

    def consent_page(request: Request, blob: str, client, params, status: int = 200, **ctx) -> HTMLResponse:
        u = params.redirect_uri
        origin = f"{u.scheme}://{u.host}" + (f":{u.port}" if u.port not in (None, 80, 443) else "")
        resp = render(request, "consent.html", status, anon=anon_nonce(request), blob=blob,
                      app_name=(client.client_name or "An app")[:80], site=u.host,
                      local=u.host in ("localhost", "127.0.0.1", "[::1]"), **ctx)
        # browsers apply form-action to the redirect after the form too
        resp.headers["content-security-policy"] = CSP.replace("form-action 'self'", f"form-action 'self' {origin}")
        return resp

    @r.get("/oauth/consent")
    async def consent_get(request: Request):
        blob = request.query_params.get("request", "")
        client, params = await oauth_request(blob)
        return consent_page(request, blob, client, params)

    @r.post("/oauth/consent")
    async def consent_post(request: Request):
        form = await request.form()
        blob = str(form.get("request", "") or "")
        client, params = await oauth_request(blob)
        if form.get("op") == "deny":
            return RedirectResponse(oauth.deny(params), status_code=303)
        try:
            ok = await auth.check_password_async(str(form.get("password", "") or ""), client_ip(request))
        except LockedOut as e:
            return consent_page(request, blob, client, params, 429,
                                error=f"Too many failed attempts. Try again in {e.retry_after} seconds.")
        if not ok:
            return consent_page(request, blob, client, params, 401, error="Incorrect password.")
        _audit("oauth_sign_in", (client.client_name or "app")[:80], "ok")
        return RedirectResponse(oauth.approve(client, params), status_code=303, headers={"cache-control": "no-store"})

    @r.get("/setup")
    async def setup_page(request: Request):
        if auth.password_set():
            return RedirectResponse("/login", status_code=303)
        return render(request, "setup.html", anon=anon_nonce(request))

    @r.post("/setup")
    async def setup_post(request: Request):
        if auth.password_set():
            raise WebError(404, "Not found.")
        form = await request.form()
        pw, pw2 = str(form.get("password", "") or ""), str(form.get("confirm", "") or "")
        anon = request.cookies[ANON_COOKIE]
        if len(pw) < MIN_PASSWORD:
            return render(request, "setup.html", 400, anon=anon,
                          error=f"Password must be at least {MIN_PASSWORD} characters.")
        if pw != pw2:
            return render(request, "setup.html", 400, anon=anon, error="Passwords do not match.")
        if not auth.set_initial_password(pw):
            raise WebError(404, "Not found.")
        return login_response(request)

    @r.post("/logout")
    async def logout(request: Request):
        auth.revoke_session(request.cookies.get(SESSION_COOKIE))   # server-side: copies die too
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    # -- dashboard

    async def cards_ctx() -> dict:
        service.refresh_info()   # stale numbers stay on the cards until the new ones arrive
        devices = await service.list_devices()
        groups = sorted({g for d in devices for g in d["groups"]}, key=str.lower)
        cards = present.cards(devices, service.jobs.list(), time.time())
        return {"cards": cards, "groups": groups}

    @r.get("/")
    async def dashboard(request: Request):
        return render(request, "dashboard.html", **(await cards_ctx()))

    @r.get("/partials/cards")
    async def cards(request: Request):
        return fragment(request, "_cards.html", **(await cards_ctx()))

    # -- jobs

    @r.get("/jobs")
    async def jobs_list():
        """Running and recent jobs, newest first."""
        jobs, devices = service.jobs.list(), await service.list_devices()
        return JSONResponse({"jobs": [await job_json(j, jobs, devices) for j in jobs]},
                            headers={"cache-control": "no-store"})

    @r.get("/jobs/{job_id}")
    async def job_detail(job_id: str):
        job = service.jobs.get(job_id)
        if job is None:
            return JSONResponse({"error": "No such job."}, 404)
        return JSONResponse(await job_json(job, service.jobs.list()), headers={"cache-control": "no-store"})

    @r.post("/jobs/{job_id}/cancel")
    async def job_cancel(request: Request, job_id: str):
        try:
            job = await service.cancel_job(job_id, CALLER)
        except Exception as e:
            status, message = ((404, str(e)) if isinstance(e, UnknownJob) else
                               (409, str(e)) if isinstance(e, JobFinished) else _failure(e, "Cancel"))
            if _wants_json(request):
                return JSONResponse({"error": present.sentence(message)}, status)
            return result(request, "Cancel", message=present.sentence(message), ok=False, status=status)
        if _wants_json(request):
            return JSONResponse(await job_json(job, service.jobs.list()), headers={"cache-control": "no-store"})
        return RedirectResponse("/", status_code=303)

    # -- confirm + bulk

    @r.get("/confirm/{action}")
    async def confirm_page(request: Request, action: str, target: str = "", preset: str = ""):
        if action not in DEVICE_CONFIRM_ACTIONS:
            raise WebError(404, "Not found.")
        if action == "enable-wol" and preset not in PRESETS:
            if preset:
                raise WebError(400, "Unknown Wake-on-LAN preset.")
            preset = "auto"
        try:
            members = resolve_targets(repo, target)
        except (UnknownTarget, NoDevices):
            raise WebError(404, "No such device or group.") from None
        bulk = is_bulk(target, repo)
        if bulk and action not in BULK_CONFIRM_ACTIONS:
            raise WebError(404, "Not found.")
        devices = {d["name"]: d for d in await service.list_devices()}
        if bulk:
            eligible = [d for d in members if not devices[d.name]["is_self"]]
            idle = await service.idle_siblings(eligible)     # as Service does
            # only devices the target names: a self device outside the group is not "excluded" from it
            # ('all' already drops stored self devices in resolve_targets, so list them from the repo)
            named = repo.list() if target.lower() == "all" else members
            ask = present.ask_bulk(action, target,
                                   [devices[d.name] for d in eligible if d.name not in idle],
                                   [devices[d.name] for d in named if devices[d.name]["is_self"]],
                                   [devices[n] for n in idle])
        else:
            d = devices[members[0].name]
            if action == "switch-os" and not d["switchable"]:
                raise WebError(400, f"No boot entry is configured for {d['name']}, or it has no other system.")
            ask = present.ask_device(action, d, list(devices.values()), preset=preset,
                                     preset_label=PRESETS.get(preset))
        if _wants_json(request):
            return JSONResponse(ask, headers={"cache-control": "no-store"})
        return render(request, "confirm.html", ask=ask)

    @r.post("/bulk/{action}")
    async def bulk(request: Request, action: str):
        if action not in BULK_ACTIONS:
            raise WebError(404, "Not found.")
        form = await request.form()
        target = str(form.get("target", "") or "").strip()
        confirm = form.get("confirm") == "1"
        if not target:
            raise WebError(400, "No target given.")
        title = f"{action} {target}"
        if action in BULK_CONFIRM_ACTIONS and not confirm:
            return needs_confirm(request, title, confirm_url(action, target))
        if _wants_json(request):
            return await start_job(title, action, target, **({"confirm": True} if action != "wake" else {}))
        if action == "wake":
            coro = service.wake(target, caller=CALLER)
        elif action == "shutdown":
            coro = service.shutdown(target, caller=CALLER, confirm=confirm)
        else:
            coro = service.reboot(target, caller=CALLER, confirm=confirm)
        return await run_action(request, title, coro, confirm_url=confirm_url(action, target))

    # -- devices

    @r.get("/devices/new")
    async def new_device(request: Request):
        return render(request, "device_form.html", device=None, form={}, editing=False)

    @r.post("/devices/new")
    async def add_device(request: Request):
        form = await request.form()
        try:
            d = _parse_device(form, None)
            repo.add(d)
        except FormError as e:
            return render(request, "device_form.html", 400, device=None, form=form, editing=False,
                          error=str(e))
        except DuplicateDevice:
            return render(request, "device_form.html", 400, device=None, form=form, editing=False,
                          error="A device with that name already exists.")
        _audit("device_add", d.name, "ok")
        return RedirectResponse(f"/devices/{_q(d.name)}", status_code=303)

    def _audit(action: str, target: str, res: str) -> None:
        try:
            service.audit.record(CALLER, target, action, res)
        except Exception as e:
            log.error("audit write failed (%s %s): %s", action, target, type(e).__name__)

    def _history(name: str) -> list[dict]:
        try:
            rows = service.audit.list(limit=1000)
        except Exception:
            return []
        return [row for row in rows if row["target"] == name][:HISTORY_LIMIT]

    async def live_status(d: Device) -> dict:
        """Asks the machine itself: slow when it is off or far away."""
        info, info_error, status = None, None, "unknown"
        try:
            st = (await service.device_status(d.name)).get(d.name) or {}
            status = st.get("status", "unknown")
            info = st.get("info")
            if info is None:
                info_error = st.get("error") or ("device is down" if status == "down" else "no data")
        except Exception as e:
            log.warning("status for %s failed: %s", d.name, type(e).__name__)
            info_error = "status check failed"
        return {"live": True, "dev_status": status, "info": info, "info_error": info_error}

    @r.get("/devices/{name}/status")
    async def device_status(request: Request, name: str):
        """The live part of the device page, loaded after the page itself."""
        d = get_device(name)
        return render(request, "_status.html", d=d, **(await live_status(d)))

    @r.get("/devices/{name}/card")
    async def device_card(request: Request, name: str):
        d, devices = get_device(name), await service.list_devices()
        me = next(x for x in devices if x["name"] == d.name)
        return fragment(request, "_device_card.html", d=d,
                        card=present.card(me, devices, service.jobs.list(), time.time()))

    @r.get("/devices/{name}")
    async def device_detail(request: Request, name: str, live: str = ""):
        d = get_device(name)
        # Shown from what the poller knows, at once; ?live=1 waits for the machine (no JavaScript).
        status = await live_status(d) if live == "1" else {"live": False}
        try:
            enroll_cmd, pubkey = keystore.authorize_command(d.key_id), keystore.public_key(d.key_id)
        except Exception as e:
            log.warning("key for %s unavailable: %s", d.name, type(e).__name__)
            enroll_cmd, pubkey = None, None
        devices = await service.list_devices()
        me = next((x for x in devices if x["name"] == d.name), None)
        if me is None:
            raise WebError(404, "No such device.")
        asks = {a: present.ask_device(a, me, devices) for a in ("shutdown", "reboot", "wake-test", "delete",
                                                               "ack-host-key")}
        return render(request, "device.html", d=d, asks=asks,
                      card=present.card(me, devices, service.jobs.list(), time.time()),
                      others=[x for x in present.family(me, devices) if x["name"] != d.name],
                      enroll_cmd=enroll_cmd, pubkey=pubkey, history=_history(d.name), **status)

    @r.get("/devices/{name}/edit")
    async def edit_page(request: Request, name: str):
        d = get_device(name)
        form = {"name": d.name, "host": d.host, "ssh_user": d.ssh_user, "ssh_port": d.ssh_port,
                "mac": d.mac or "", "broadcast": d.broadcast or "", "type": d.type,
                "groups": ", ".join(d.groups), "shutdown_mode": d.shutdown_mode, "wol_method": d.wol_method, "notes": d.notes,
                "machine": d.machine, "os_label": d.os_label, "boot_entry": d.boot_entry,
                "allow_run_command": "1" if d.allow_run_command else "",
                "bios_verified": "1" if d.bios_verified else "", "is_self": "1" if d.is_self else ""}
        return render(request, "device_form.html", device=d, form=form, editing=True)

    @r.post("/devices/{name}/{action}")
    async def device_action(request: Request, name: str, action: str):
        if action not in DEVICE_ACTIONS:
            raise WebError(404, "Not found.")
        d = get_device(name)
        form = await request.form()
        confirm = form.get("confirm") == "1"
        preset = str(form.get("preset") or (d.wol_method if action == "enable-wol" else "auto"))
        title = f"{action} {d.name}"
        url = confirm_url(action, d.name)
        if action == "enable-wol":
            if preset not in PRESETS:                # whitelist, checked before anything else
                message = "Unknown Wake-on-LAN preset."
                return (JSONResponse({"error": message}, 400) if _wants_json(request) else
                        result(request, title, message=message, ok=False, status=400))
            url += f"&preset={_q(preset)}"
        if action in DEVICE_CONFIRM_ACTIONS and not confirm:
            devices = await service.list_devices()
            me = next(x for x in devices if x["name"] == d.name)
            return needs_confirm(request, title, url, present.ask_device(action, me, devices)["warn"])
        if action in JOB_ACTIONS and _wants_json(request):
            options = {"preset": preset} if action == "enable-wol" else (
                {"confirm": True} if action in ("shutdown", "reboot", "switch-os") else {})
            return await start_job(title, action, d.name, **options)
        if action == "wake":
            return await run_action(request, f"wake {d.name}", service.wake(d.name, caller=CALLER))
        if action == "shutdown":
            return await run_action(request, f"shutdown {d.name}",
                                    service.shutdown(d.name, caller=CALLER, confirm=confirm),
                                    confirm_url=confirm_url("shutdown", d.name))
        if action == "reboot":
            return await run_action(request, f"reboot {d.name}",
                                    service.reboot(d.name, caller=CALLER, confirm=confirm),
                                    confirm_url=confirm_url("reboot", d.name))
        if action == "switch-os":
            return await run_action(request, f"switch to {d.label}",
                                    service.switch_os(d.name, caller=CALLER, confirm=confirm))
        if action == "wol-check":
            return await run_action(request, f"WoL check {d.name}", service.wake_check(d.name, caller=CALLER))
        if action == "enable-wol":
            return await run_action(request, f"enable WoL {d.name}",
                                    service.enable_wol(d.name, caller=CALLER, preset=preset))
        if action == "wake-test":
            return await run_action(request, f"wake test {d.name}", service.wake_test(d.name, caller=CALLER))
        if action == "ack-host-key":
            async def ack():
                await service.acknowledge_host_key(d.name, caller=CALLER)
                return None
            resp = await run_action(request, f"acknowledge host key {d.name}", ack())
            ok = resp.status_code == 200
            message = "Host key pin cleared; the next connection pins the new key."
            if _wants_json(request):
                return JSONResponse({"message": message} if ok else
                                    {"error": "The host key could not be accepted. See the server logs."},
                                    resp.status_code)
            return result(request, f"acknowledge host key {d.name}", message=message) if ok else resp
        if action == "enroll":
            return await enroll(request, d, form)
        if action == "delete":
            try:
                repo.remove(d.name)
            except UnknownDevice:
                raise WebError(404, "No such device.") from None
            _audit("device_delete", d.name, "ok")
            if _wants_json(request):
                return JSONResponse({"message": f"Removed {d.name}.", "goto": ""})
            return RedirectResponse("/", status_code=303)
        # edit
        try:
            new = _parse_device(form, d)
            repo.update(new)
        except FormError as e:
            return render(request, "device_form.html", 400, device=d, form=form, editing=True, error=str(e))
        except DuplicateDevice:
            return render(request, "device_form.html", 400, device=d, form=form, editing=True,
                          error="A device with that name already exists.")
        except UnknownDevice:
            raise WebError(404, "No such device.") from None
        _audit("device_edit", new.name, "ok" if new.name == d.name else f"ok: renamed from {d.name}")
        return RedirectResponse(f"/devices/{_q(new.name)}", status_code=303)

    async def enroll(request: Request, d: Device, form) -> HTMLResponse:
        password = form.get("password")
        if not isinstance(password, str) or not password:
            return result(request, f"enroll {d.name}", message="Enter the device's SSH password.",
                          ok=False, status=400)
        try:
            await runner.enroll_with_password(d, password)
        except Exception as e:
            reason = _enroll_reason(e)
            # log only the exception type: its text could echo the password
            log.warning("enroll %s failed: %s", d.name, type(e).__name__)
            _audit("enroll", d.name, f"fail: {reason}")
            return result(request, f"enroll {d.name}", message=f"Enrollment failed: {reason}.", ok=False)
        finally:
            password = None  # noqa: F841 - used for that one call only
        _audit("enroll", d.name, "ok")
        return result(request, f"enroll {d.name}",
                      message="Enrolled: the Wakeboard key is installed. The password was not stored.")

    # -- audit / settings

    @r.get("/audit")
    async def audit_page(request: Request):
        try:
            rows = service.audit.list(limit=AUDIT_LIMIT)
        except Exception as e:
            log.error("audit read failed: %s", type(e).__name__)
            rows, err = [], "The audit log is unavailable."
        else:
            err = None
        return render(request, "audit.html", rows=rows, error=err, limit=AUDIT_LIMIT)

    def settings_ctx() -> dict:
        try:
            pubkey = keystore.public_key()
        except Exception:
            pubkey = None
        return {"pubkey": pubkey, "apps": oauth.apps(), "settings": {
            "poll_interval": settings.poll_interval, "wake_timeout": settings.wake_timeout,
            "guest_timeout": settings.guest_timeout, "shutdown_timeout": settings.shutdown_timeout}}

    @r.get("/settings")
    async def settings_page(request: Request):
        return render(request, "settings.html", **settings_ctx())

    async def check_current(request: Request, form, err_key: str) -> HTMLResponse | None:
        """Re-check the current password (under lockout); None when it is right."""
        cur = form.get("current")
        cur = cur if isinstance(cur, str) else ""
        try:
            ok = bool(cur) and await auth.check_password_async(cur, client_ip(request))
        except LockedOut as e:
            return render(request, "settings.html", 429, headers={"Retry-After": str(e.retry_after)},
                          **{err_key: f"Too many failed attempts. Try again in {e.retry_after} seconds."},
                          **settings_ctx())
        if not ok:
            return render(request, "settings.html", 400,
                          **{err_key: "Current password is incorrect."}, **settings_ctx())
        return None

    @r.post("/settings")
    async def settings_post(request: Request):
        form = await request.form()
        op = form.get("op")
        if op == "rotate_token":
            denied = await check_current(request, form, "token_error")
            if denied is not None:
                return denied
            token = auth.rotate_token()
            _audit("rotate_token", "mcp", "ok")
            return render(request, "settings.html", new_token=token, **settings_ctx())
        if op == "sign_out_apps":
            oauth.sign_out()
            _audit("oauth_sign_out", "all apps", "ok")
            return render(request, "settings.html", **settings_ctx())
        if op == "password":
            new, new2 = str(form.get("new", "") or ""), str(form.get("confirm", "") or "")
            denied = await check_current(request, form, "pw_error")
            if denied is not None:
                return denied
            if len(new) < MIN_PASSWORD:
                return render(request, "settings.html", 400,
                              pw_error=f"New password must be at least {MIN_PASSWORD} characters.",
                              **settings_ctx())
            if new != new2:
                return render(request, "settings.html", 400, pw_error="New passwords do not match.",
                              **settings_ctx())
            auth.set_password(new)   # rotates the session secret: all sessions end
            oauth.sign_out()
            _audit("change_password", "ui", "ok")
            sess = auth.new_session()
            html = page(request, "settings.html", auth.csrf_token("s:" + sess), True,
                        pw_message="Password changed. Other sessions were signed out, and so were connected apps.", **settings_ctx())
            resp = HTMLResponse(html, headers={"cache-control": "no-store"})
            _cookie(resp, request, SESSION_COOKIE, sess, SESSION_MAX_AGE)
            return resp
        raise WebError(400, "Unknown settings operation.")

    r.render = render  # for the exception handlers
    return r


def mount_web(app: FastAPI, service, auth, *, keystore, runner, settings, oauth=None) -> None:
    """Mount the web UI, its static files, error handlers and security headers."""
    router = build_web_router(service, auth, keystore=keystore, runner=runner, settings=settings,
                              oauth=oauth or OAuthProvider(auth))
    app.include_router(router)
    app.mount("/static", StaticFiles(directory=str(_HERE / "static")), name="static")
    render = router.render

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        if _wants_json(request):
            return JSONResponse({"error": "Your session has ended. Log in again."}, 401)
        if _is_hx(request):
            return Response(status_code=401, headers={"HX-Redirect": "/login"})
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(WebError)
    async def _web_error(request: Request, exc: WebError):
        if _wants_json(request):
            return JSONResponse({"error": exc.message}, exc.status)
        if _is_hx(request):
            return render(request, "_result.html", exc.status, title="Error", results=None,
                          message=exc.message, ok=False, confirm_url=None)
        return render(request, "error.html", exc.status, message=exc.message)

    app.add_middleware(SecurityHeaders)
