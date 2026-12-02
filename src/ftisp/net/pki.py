"""A throwaway certificate authority for the multi-host federation.

One CA signs a server certificate for the coordinator and one client certificate per
organization, with the organization's name as the certificate's common name. The coordinator
trusts only this CA and requires a client certificate (mutual TLS), so a process that cannot
present a CA-signed certificate never gets past the handshake, and the name it may register under
is fixed by its certificate rather than by what it claims.

Each organization also gets an Ed25519 signing key (the one `fl.identity` uses for per-update
signatures). Its public half is written to `roster.json`, which the coordinator can pin: a
registration is accepted only if the TLS identity and the signing key both match the roster.

Layout written by `make_pki(out, orgs)`::

    out/ca.pem                      CA certificate (distribute to everyone)
    out/ca.key                      CA private key (keep offline; not needed at run time)
    out/coordinator.pem / .key      coordinator server certificate and key
    out/<org>/client.pem / .key     organization TLS certificate and key
    out/<org>/signing.key           organization Ed25519 signing key
    out/roster.json                 {org: ed25519 public key hex}

Validity is short (default 7 days): these are demo credentials, not a production PKI. There is
no revocation (CRL/OCSP); removing an organization means re-issuing the roster.
"""

import datetime as dt
import ipaddress
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

COORDINATOR_CN = "ftisp-coordinator"


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FTISP federation"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _write_key(path: Path, key) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)


def _write_cert(path: Path, cert: x509.Certificate) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _issue(
    subject_cn: str,
    issuer_key,
    issuer_name: x509.Name,
    days: int,
    *,
    is_ca: bool = False,
    server_names: list[str] | None = None,
    client: bool = False,
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_cn))
        .issuer_name(issuer_name if not is_ca else _name(subject_cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if is_ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    if server_names:
        alt: list[x509.GeneralName] = []
        for name in server_names:
            try:
                alt.append(x509.IPAddress(ipaddress.ip_address(name)))
            except ValueError:
                alt.append(x509.DNSName(name))
        builder = builder.add_extension(x509.SubjectAlternativeName(alt), critical=False)
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    if client:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    signer = key if is_ca else issuer_key
    return builder.sign(signer, hashes.SHA256()), key


def make_ca(out: Path, days: int = 7) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    out.mkdir(parents=True, exist_ok=True)
    cert, key = _issue("FTISP demo CA", None, None, days, is_ca=True)  # type: ignore[arg-type]
    _write_cert(out / "ca.pem", cert)
    _write_key(out / "ca.key", key)
    return cert, key


def make_pki(
    out: str | Path,
    orgs: list[str],
    server_names: list[str] | None = None,
    days: int = 7,
) -> Path:
    """Create a CA, a coordinator certificate and one client certificate per organization."""
    out = Path(out)
    ca_cert, ca_key = make_ca(out, days)
    names = server_names or ["localhost", "127.0.0.1"]
    cert, key = _issue(COORDINATOR_CN, ca_key, ca_cert.subject, days, server_names=names)
    _write_cert(out / "coordinator.pem", cert)
    _write_key(out / "coordinator.key", key)

    roster = {}
    for org in orgs:
        d = out / org
        d.mkdir(exist_ok=True)
        cert, key = _issue(org, ca_key, ca_cert.subject, days, client=True)
        _write_cert(d / "client.pem", cert)
        _write_key(d / "client.key", key)
        signing = Ed25519PrivateKey.generate()
        _write_key(d / "signing.key", signing)
        roster[org] = signing.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
    (out / "roster.json").write_text(json.dumps(roster, indent=1))
    return out


def load_signing_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 key")
    return key


def org_name(cid: int) -> str:
    """Canonical organization name for client index `cid` (1-based, as the dashboard shows)."""
    return f"org{cid + 1:02d}"
