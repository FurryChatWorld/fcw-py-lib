import time

from jose import jwt

from fcw_py_lib.jwt_auth import ALGORITHM, JWTAuth

SECRET = "test-secret"


def test_verify_token_success():
    token = jwt.encode({"sub": "user", "exp": int(time.time()) + 60}, SECRET, algorithm=ALGORITHM)
    payload = JWTAuth.verify_token(token, SECRET)
    assert payload["sub"] == "user"


def test_verify_token_expired():
    token = jwt.encode({"sub": "user", "exp": int(time.time()) - 60}, SECRET, algorithm=ALGORITHM)
    payload = JWTAuth.verify_token(token, SECRET)
    assert payload["expired"] is True


def test_verify_token_invalid():
    assert JWTAuth.verify_token("not-a-token", SECRET) is None
