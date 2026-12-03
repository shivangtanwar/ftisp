"""Serve the live dashboard.

    python scripts/run_dashboard.py              # http://127.0.0.1:8000, no sign-in (local only)
    python scripts/run_dashboard.py --host 0.0.0.0 --port 8080 --sign-in

Sign-in is off by default here because this script serves your own laptop. Anything reachable by
others must run with --sign-in (or via the systemd unit), with FTISP_AUTH_HASH and FTISP_SECRET_KEY
set; see ftisp/api/auth.py.
"""

import argparse
import os

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--sign-in", action="store_true", help="require the sign-in page")
    args = parser.parse_args()
    if not args.sign_in:
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            parser.error("serving beyond localhost requires --sign-in")
        os.environ["FTISP_AUTH_DISABLED"] = "1"
    uvicorn.run("ftisp.api.main:app", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
