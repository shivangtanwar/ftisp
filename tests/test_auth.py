"""Dashboard sign-in: password hashing, sessions, throttling, redirects, failing closed."""

import pytest

from ftisp.api.auth import MAX_FAILURES, SESSION_HOURS, WINDOW_SECONDS, Auth, hash_password, verify_password
from ftisp.api.main import _safe_next

PASSWORD = "correct horse battery staple"


@pytest.fixture(scope="module")
def stored():
    return hash_password(PASSWORD)


def make(stored, **kw):
    return Auth(username="ftisp", password_hash=stored, secret=b"k" * 32, **kw)


def test_password_hash_verifies_and_is_salted(stored):
    assert verify_password(PASSWORD, stored)
    assert not verify_password("wrong", stored)
    assert hash_password(PASSWORD) != stored  # fresh salt every time


def test_malformed_hash_never_verifies():
    for bad in ("", "plain", "md5$x$y$z$a$b", "scrypt$notanumber$8$1$AA$AA"):
        assert not verify_password(PASSWORD, bad)


def test_sign_in_needs_both_username_and_password(stored):
    auth = make(stored)
    assert auth.check("1.2.3.4", "ftisp", PASSWORD)
    assert not auth.check("1.2.3.4", "admin", PASSWORD)
    assert not auth.check("1.2.3.4", "ftisp", "wrong")


def test_repeated_failures_lock_out_that_address_only(stored):
    auth = make(stored)
    for _ in range(MAX_FAILURES):
        auth.check("10.0.0.1", "ftisp", "wrong", now=1000.0)
    assert auth.locked_out("10.0.0.1", now=1001.0) > 0
    assert auth.locked_out("10.0.0.2", now=1001.0) == 0
    assert auth.locked_out("10.0.0.1", now=1000.0 + WINDOW_SECONDS + 1) == 0


def test_session_tokens_are_signed_and_expire(stored):
    auth = make(stored)
    token = auth.issue(now=0.0)
    assert auth.valid(token, now=60.0)
    assert not auth.valid(token, now=SESSION_HOURS * 3600 + 1.0)
    payload, signature = token.rsplit(".", 1)
    assert not auth.valid(payload + "." + signature[:-2] + "AA", now=60.0)
    assert not auth.valid("garbage", now=60.0)
    other_server = Auth(username="ftisp", password_hash=stored, secret=b"x" * 32)
    assert not other_server.valid(token, now=60.0)  # a token signed with another secret is refused


def test_fails_closed_without_a_configured_password():
    auth = Auth(username="ftisp", password_hash=None, secret=b"k" * 32)
    assert not auth.check("1.2.3.4", "ftisp", "")
    assert not auth.valid(auth.issue())


def test_sign_in_can_be_turned_off_explicitly_for_local_use():
    assert Auth(username="ftisp", password_hash=None, secret=b"k", disabled=True).valid(None)


@pytest.mark.parametrize("target, expected", [
    ("/", "/"), ("/?x=1", "/?x=1"), (None, "/"), ("", "/"),
    ("//evil.example", "/"), ("https://evil.example", "/"), ("/\\evil.example", "/"), ("evil", "/"),
])
def test_redirect_after_sign_in_stays_on_this_site(target, expected):
    assert _safe_next(target) == expected
