# Deployment — sad.shivang.me

Live at **https://sad.shivang.me** (HTTP redirects to HTTPS).

## What runs where

| Component | Where | Notes |
|---|---|---|
| Dashboard (FastAPI + uvicorn) | `127.0.0.1:8100` on the host | systemd unit `ftisp.service`, runs as user `ftisp` |
| Reverse proxy + TLS | nginx on `:80`/`:443` | Let's Encrypt cert, auto-renewing |
| Dataset | `/srv/ftisp/data/unsw-nb15` | fetched on the host, not committed |
| Code | `/srv/ftisp/app` | a git clone of this repository |
| Virtualenv | `/srv/ftisp/venv` | outside the checkout, so redeploys don't touch it |

The host is `gr19-remote` (see `~/.ssh/config`). `shebang-ParentHost` is configured as an
alternative via `FTISP_HOST`; the same scripts work there unchanged.

## Access

The dashboard has its own sign-in page (it replaced nginx's HTTP Basic popup). Running a scenario
uses the server's CPU, so the console is not public.

- **Passwords** are stored only as scrypt hashes; a failed attempt takes as long for an unknown
  username as for a wrong password, so usernames can't be probed.
- **Sessions** are an HMAC-signed cookie — HttpOnly, Secure, SameSite=Strict — valid for 12 hours.
- **Throttling:** five failed attempts from one address lock it out for 15 minutes.
- **Fails closed:** with no password hash configured, nothing behind the sign-in page is reachable.

The secrets live in `/etc/ftisp/ftisp.env` (root-only, read by systemd):

```
FTISP_AUTH_USER=ftisp
FTISP_AUTH_HASH=scrypt$...      # never the password itself
FTISP_SECRET_KEY=...            # signs sessions; changing it signs everyone out
```

Change the password:

```bash
ssh -t gr19-remote '/srv/ftisp/venv/bin/python -m ftisp.api.auth hash'   # prompts; prints a hash
ssh gr19-remote "sed -i 's|^FTISP_AUTH_HASH=.*|FTISP_AUTH_HASH=<paste hash>|' /etc/ftisp/ftisp.env && systemctl restart ftisp"
```

## Deploying a change

```bash
./deploy/deploy.sh              # pull latest main, reinstall deps, restart
./deploy/deploy.sh --nginx      # also reinstall the nginx site and ensure TLS
./deploy/deploy.sh --first-time # provision a bare host (packages, user, dirs)
```

The script is idempotent. It is safe to re-run for routine updates.

## Design decisions worth knowing

**The nginx site file is not overwritten by default.** `certbot --nginx` rewrites
`/etc/nginx/sites-available/ftisp` to add the certificate and the redirect. Re-copying the template
on every deploy would silently drop the TLS block, so `deploy.sh` only installs it under `--nginx`,
and picks the pre-TLS template when no certificate exists yet (the post-TLS template references
certificate paths, which makes `nginx -t` fail before issuance).

**`requirements.txt` is installed explicitly.** `pip install -e .` installs the package only —
`pyproject.toml` declares no dependencies — so without the explicit requirements install the venv
has no `uvicorn` and the unit fails with `203/EXEC`. This was the first deployment failure.

**One uvicorn worker.** A simulation is CPU-bound and the app already serialises runs with a
semaphore, so extra workers would compete for cores rather than add capacity. Raise `--workers` if
concurrent *viewing* becomes the bottleneck.

**The dataset lives outside the checkout**, pointed at by `FTISP_DATA_DIR`. It is 48 MB and
`scripts/fetch_data.py` verifies a SHA-256 for each file, so a fresh host is reproducible.

**WebSocket timeouts are raised to 600 s** in the nginx config. A 30-round run can take minutes and
the default 60 s proxy read timeout would cut the stream mid-run.

## Operating

```bash
ssh gr19-remote 'systemctl status ftisp'          # is it up
ssh gr19-remote 'journalctl -u ftisp -n 50'       # recent logs
ssh gr19-remote 'journalctl -u ftisp -f'          # follow
ssh gr19-remote 'systemctl restart ftisp'         # restart
ssh gr19-remote 'certbot certificates'            # cert expiry
ssh gr19-remote 'nginx -t'                        # config check
```

Certificates renew automatically via a certbot systemd timer. Verify with
`systemctl list-timers | grep certbot`.

## Security posture

Present and verified:

- TLS (Let's Encrypt, auto-renewing), HTTP redirected to HTTPS.
- An application sign-in page (scrypt, signed HttpOnly/SameSite=Strict session cookie, throttling).
- A strict Content-Security-Policy: same-origin scripts, styles, fonts and connections only; no framing.
- `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- systemd hardening: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `ProtectKernelTunables`, `RestrictSUIDSGID`, `LockPersonality`, and a 12 GB `MemoryMax`.
- The app binds `127.0.0.1` only; nginx is the sole exposed service.
- Request bodies capped at 64 KB — the dashboard takes small JSON, never uploads.

Not done, and worth stating rather than implying otherwise:

- **No rate limiting.** Anyone with the password can start runs back-to-back. Add
  `limit_req` in nginx if the link is shared widely.
- **One shared account.** There is a single username and password, not per-user accounts. Fine for
  a project demo, not for multi-tenant use.
- **The app-level identity layer is not enforced in the web path.** Ed25519 signing exists in the
  simulation and in tests; the dashboard's WebSocket does not yet require a signed client.
- **No firewall rules.** `ufw` is inactive on the host; only 22, 80 and 443 are exposed, but that
  is a consequence of what is listening rather than a policy.
