from starlette.testclient import TestClient

from wakeboard.config import Settings
from wakeboard.main import create_app


def test_base_path(tmp_path, monkeypatch):
    monkeypatch.setenv("WAKEBOARD_BASE_PATH", "/wakeboard")
    app = create_app(Settings(data_dir=tmp_path))
    with TestClient(app, follow_redirects=False) as c:
        r = c.get("/")
        assert r.status_code == 303
        assert r.headers["location"].startswith("/wakeboard/")
        while r.status_code == 303:
            assert r.headers["location"].startswith("/wakeboard/")
            r = c.get(r.headers["location"][len("/wakeboard"):])
        assert r.status_code == 200, r.headers
        assert 'action="/wakeboard/' in r.text or 'href="/wakeboard/static' in r.text
        assert 'href="/static' not in r.text


def test_popup_data_and_jobs_under_a_base_path(tmp_path, monkeypatch):
    import re
    from wakeboard.devices import Device
    from test_e2e import ScriptedProber
    monkeypatch.setenv("WAKEBOARD_PASSWORD", "correct horse battery")
    monkeypatch.setenv("WAKEBOARD_BASE_PATH", "/wakeboard")
    app = create_app(Settings(data_dir=tmp_path), prober=ScriptedProber(), local_ips=lambda: set(),
                     resolve=lambda h: set())
    app.state.repo.add(Device(name="nas", host="192.0.2.5"))
    with TestClient(app, base_url="http://testserver", follow_redirects=False) as c:
        field = lambda html: re.search(r'name="csrf" value="([^"]+)"', html)[1]
        page = c.get("/wakeboard/login").text
        assert c.post("/wakeboard/login", data={"password": "correct horse battery", "csrf": field(page)}
                      ).headers["location"] == "/wakeboard/"
        page = c.get("/wakeboard/").text
        assert '<body data-base="/wakeboard"' in page
        assert 'href="/wakeboard/static/manifest.webmanifest"' in page
        assert "\"/confirm" not in page and "\"/devices" not in page.replace('data-poll="/devices', "")
        r = c.get("/wakeboard/partials/cards", headers={"If-None-Match": c.get("/wakeboard/partials/cards").headers["etag"]})
        assert r.status_code == 304
        ask = c.get("/wakeboard/confirm/shutdown?target=nas", headers={"Accept": "application/json"}).json()
        assert ask["post"] == "devices/nas/shutdown"          # relative: JSON is not rewritten
        r = c.post("/wakeboard/devices/nas/wake", data={"csrf": field(page)}, headers={"Accept": "application/json"})
        assert r.status_code == 202
        assert c.get(f"/wakeboard/jobs/{r.json()['id']}").status_code == 200
