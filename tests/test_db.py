from pathlib import Path

from wakeboard.config import Settings
from wakeboard.db import MIGRATIONS, connect


def test_connect_creates_schema_and_is_idempotent(tmp_path):
    path = tmp_path / "w.db"
    c1 = connect(path)
    c1.close()
    c2 = connect(path)
    names = {r["name"] for r in c2.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"devices", "audit", "kv"} <= names
    assert c2.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)
    assert c2.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    c2.close()


def test_settings_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("WAKEBOARD_DATA", str(tmp_path))
    s = Settings.from_env()
    assert s.data_dir == Path(tmp_path)
    assert (s.poll_interval, s.wake_timeout, s.guest_timeout) == (10, 300, 120)


def test_migration_adds_wol_method_keeping_data(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    raw = sqlite3.connect(path)
    for m in MIGRATIONS[:2]:       # the schema before wol_method existed
        raw.executescript(m)
    raw.execute("PRAGMA user_version = 2")
    raw.execute("INSERT INTO devices (id, name, host, type) VALUES ('1','old','10.0.0.1','proxmox')")
    raw.commit(); raw.close()
    c = connect(path)
    row = c.execute("SELECT * FROM devices").fetchone()
    assert row["name"] == "old" and row["type"] == "proxmox" and row["wol_method"] == "auto"
    from wakeboard.devices import DeviceRepo
    assert DeviceRepo(c).get("old").wol_method == "auto"


def test_migration_adds_dual_boot_fields_keeping_data(tmp_path):
    import sqlite3
    from wakeboard.devices import DeviceRepo
    path = tmp_path / "old.db"
    raw = sqlite3.connect(path)
    for m in MIGRATIONS[:3]:       # the schema before the dual-boot fields existed
        raw.executescript(m)
    raw.execute("PRAGMA user_version = 3")
    raw.execute("INSERT INTO devices (id, name, host, ssh_user, type, shutdown_mode, wol_method) "
                "VALUES ('1','old','192.0.2.1','root','linux','plain','ifupdown')")
    raw.commit(); raw.close()
    repo = DeviceRepo(connect(path))
    d = repo.get("old")
    assert (d.machine, d.os_label, d.boot_entry, d.wol_method) == ("", "", "", "ifupdown")
    d.machine, d.os_label, d.boot_entry = "desk", "Example OS", "example os"
    repo.update(d)
    d = repo.get("old")
    assert (d.machine, d.os_label, d.boot_entry) == ("desk", "Example OS", "example os")
