"""Sign-in for the dashboard: scrypt password hashes, HMAC-signed session cookies, throttling.

The dashboard lets a visitor start CPU-bound simulations on the server, so it is not public. This
module replaces the browser's HTTP Basic popup with a real sign-in page, built only from the
standard library:

* **Passwords** are stored as scrypt hashes (``scrypt$n$r$p$salt$hash``) and compared in constant
  time. A sign-in attempt always runs scrypt, even for an unknown username, so response time does
  not reveal which usernames exist.
* **Sessions** are a cookie holding ``payload.signature``, where the signature is HMAC-SHA256 over
  the payload with a server secret. The cookie is HttpOnly (scripts cannot read it), Secure on
  HTTPS, and SameSite=Strict (other sites cannot send it). It expires after ``SESSION_HOURS``.
* **Throttling**: after ``MAX_FAILURES`` failed attempts from one address within
  ``WINDOW_SECONDS``, that address is locked out for the rest of the window.

Configuration comes from the environment, and the app fails closed: if no password hash is set,
every protected route refuses access, unless ``FTISP_AUTH_DISABLED=1`` explicitly turns sign-in off
(the local ``run_dashboard.py`` does that for a laptop-only demo).

    FTISP_AUTH_USER      username (default "ftisp")
    FTISP_AUTH_HASH      scrypt hash from `python -m ftisp.api.auth hash`
    FTISP_SECRET_KEY     random secret for signing sessions (generated per process if unset,
                         which signs everyone out on restart)
    FTISP_AUTH_DISABLED  "1" to serve without sign-in (local use only)
"""

import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

COOKIE = "ftisp_session"
SESSION_HOURS = 12
MAX_FAILURES = 5
WINDOW_SECONDS = 15 * 60

# scrypt cost: 2^15 x 8 x 1 uses 32 MB and takes ~50 ms — slow for a guesser, fine for a person.
_N, _R, _P = 2**15, 8, 1
_MAXMEM = 64 * 1024 * 1024


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=_MAXMEM)
    return f"scrypt${_N}${_R}${_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        candidate = hashlib.scrypt(password.encode(), salt=_unb64(salt), n=int(n), r=int(r),
                                   p=int(p), maxmem=_MAXMEM)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate, _unb64(digest))


# A fixed hash to burn the same scrypt cost when the username is wrong.
_DECOY = hash_password("decoy", salt=b"\0" * 16)


@dataclass
class Auth:
    username: str
    password_hash: str | None
    secret: bytes
    disabled: bool = False
    _failures: dict[str, deque] = field(default_factory=lambda: defaultdict(deque))

    @classmethod
    def from_env(cls) -> "Auth":
        secret = os.environ.get("FTISP_SECRET_KEY")
        return cls(
            username=os.environ.get("FTISP_AUTH_USER", "ftisp"),
            password_hash=os.environ.get("FTISP_AUTH_HASH") or None,
            secret=secret.encode() if secret else secrets.token_bytes(32),
            disabled=os.environ.get("FTISP_AUTH_DISABLED") == "1",
        )

    # ── sign-in ──────────────────────────────────────────────────────────────────────────────
    def locked_out(self, address: str, now: float | None = None) -> float:
        """Seconds until this address may try again (0 if it may try now)."""
        now = time.time() if now is None else now
        attempts = self._failures[address]
        while attempts and now - attempts[0] > WINDOW_SECONDS:
            attempts.popleft()
        if len(attempts) < MAX_FAILURES:
            return 0.0
        return WINDOW_SECONDS - (now - attempts[0])

    def check(self, address: str, username: str, password: str, now: float | None = None) -> bool:
        if self.password_hash is None:
            return False
        user_ok = hmac.compare_digest(username.encode(), self.username.encode())
        # Always pay for scrypt, so a wrong username takes as long as a wrong password.
        pass_ok = verify_password(password, self.password_hash if user_ok else _DECOY)
        if user_ok and pass_ok:
            self._failures.pop(address, None)
            return True
        self._failures[address].append(time.time() if now is None else now)
        return False

    # ── sessions ─────────────────────────────────────────────────────────────────────────────
    def _sign(self, payload: str) -> str:
        return _b64(hmac.new(self.secret, payload.encode(), hashlib.sha256).digest())

    def issue(self, now: float | None = None) -> str:
        now = time.time() if now is None else now
        payload = _b64(json.dumps({
            "u": self.username,
            "exp": int(now + SESSION_HOURS * 3600),
            "n": secrets.token_hex(8),
        }).encode())
        return f"{payload}.{self._sign(payload)}"

    def valid(self, token: str | None, now: float | None = None) -> bool:
        if self.disabled:
            return True
        if not token or "." not in token or self.password_hash is None:
            return False
        payload, signature = token.rsplit(".", 1)
        if not hmac.compare_digest(signature, self._sign(payload)):
            return False
        try:
            claims = json.loads(_unb64(payload))
        except ValueError:
            return False
        now = time.time() if now is None else now
        return claims.get("u") == self.username and claims.get("exp", 0) > now


def main() -> None:
    if sys.argv[1:] != ["hash"]:
        print("usage: python -m ftisp.api.auth hash   # prompts for a password, prints its hash")
        raise SystemExit(2)
    password = getpass.getpass("New dashboard password: ")
    if len(password) < 12:
        print("use at least 12 characters", file=sys.stderr)
        raise SystemExit(1)
    if getpass.getpass("Repeat it: ") != password:
        print("the two entries differ", file=sys.stderr)
        raise SystemExit(1)
    print(hash_password(password))


if __name__ == "__main__":
    main()
