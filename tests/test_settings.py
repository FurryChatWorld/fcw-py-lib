from fcw_py_lib import settings


def test_docs_enabled():
    assert settings.docs_enabled("dev")
    assert settings.docs_enabled("development")
    assert settings.docs_enabled("local")
    assert not settings.docs_enabled("test")
    assert not settings.docs_enabled("production")


def test_cookie_names_have_prefix():
    assert settings.ACCESS_TOKEN_COOKIE == "fcw_test_access_token"
    assert settings.REFRESH_TOKEN_COOKIE == "fcw_test_refresh_token"
    assert settings.OAUTH_STATE_COOKIE == "fcw_test_oauth_state"
    assert settings.OAUTH_REDIRECT_COOKIE == "fcw_test_oauth_redirect"


def test_json_env_defaults():
    assert isinstance(settings.DBPOOL, list)
    assert isinstance(settings.SQL_ENGINE, dict)
    assert isinstance(settings.ALLOW_ORIGINS, list)


def test_api_key_app_name_falls_back_to_client_id():
    assert settings.API_KEY_APP_NAME == "FCW-Test"


def test_webhook_env_defaults():
    assert settings.WEBHOOK_TIMEOUT == 10.0
    assert settings.WEBHOOK_MAX_ATTEMPTS == 3
    assert settings.WEBHOOK_RETRY_BACKOFF == 0.5
    assert settings.WEBHOOK_SIGNATURE_TOLERANCE == 300
