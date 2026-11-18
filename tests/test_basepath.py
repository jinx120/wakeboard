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
