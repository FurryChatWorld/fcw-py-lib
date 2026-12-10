from fcw_py_lib.database import config


def test_make_url_supports_host_key(monkeypatch):
    monkeypatch.setattr(config.settings, "SQL_USERNAME", "user")
    monkeypatch.setattr(config.settings, "SQL_PASSWORD", "pass")
    monkeypatch.setattr(config.settings, "SQL_DATABASE", "db")

    url = config._make_url({"host": "127.0.0.1", "port": "3306"})
    assert url == "mysql+pymysql://user:pass@127.0.0.1:3306/db"


def test_make_url_supports_addr_key_and_invalid_port(monkeypatch):
    monkeypatch.setattr(config.settings, "SQL_USERNAME", "user")
    monkeypatch.setattr(config.settings, "SQL_PASSWORD", "pass")
    monkeypatch.setattr(config.settings, "SQL_DATABASE", "db")

    url = config._make_url({"addr": "mysql", "port": "not-a-port"})
    assert url == "mysql+pymysql://user:pass@mysql:3306/db"


def test_build_engine_config_merges_sql_engine(monkeypatch):
    monkeypatch.setattr(
        config.settings,
        "SQL_ENGINE",
        {"pool_size": 5, "max_overflow": 10, "pool_recycle": 30},
    )

    engine_config = config._build_engine_config()
    assert engine_config.pool_size == 5
    assert engine_config.max_overflow == 10
