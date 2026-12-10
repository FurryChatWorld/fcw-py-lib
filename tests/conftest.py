import os

_DUMMY_ENV = {
    "ENVIRONMENT": "testing",
    "CLIENT_ID": "FCW-Test",
    "CLIENT_SECRET": "test-secret",
    "SECRET_KEY": "test-secret-key",
    "SQL_USERNAME": "test_user",
    "SQL_PASSWORD": "test_password",
    "SQL_DATABASE": "test_db",
    "DBPOOL": '[{"host": "127.0.0.1", "port": 3306, "w": true}]',
    "SSO_URL": "https://api.sso.example.com",
    "OIDC_ISSUER": "https://api.sso.example.com",
    "REDIRECT_URL": "https://example.com/callback",
    "CALLBACK_URL": "https://api.example.com/api/v1/callback",
    "ADMIN_PERMISSION_LIST": '["admin"]',
    "ROOT_DOMAIN": "example.com",
    "COOKIE_PREFIX": "fcw_test",
    "ALLOW_ORIGINS": '["https://example.com"]',
    "EMAIL_DOMAIN": '["blocked.example.com"]',
    "TENCENT_COS_REGION": "ap-guangzhou",
    "TENCENT_COS_BUCKET": "test-bucket",
    "TENCENT_SECRET_ID": "test-id",
    "TENCENT_SECRET_KEY": "test-key",
    "COS_URL": "https://cos.example.com",
}

for key, value in _DUMMY_ENV.items():
    os.environ.setdefault(key, value)
