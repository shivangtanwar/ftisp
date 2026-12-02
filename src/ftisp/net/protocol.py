"""Wire protocol between the coordinator and the organizations.

Transport: TLS 1.3 over TCP (stdlib `ssl` + `asyncio` streams), with client certificates
required in both directions. Framing, per message::

    4 bytes  big-endian header length H
    H bytes  UTF-8 JSON header   {"type": ..., "nbytes": P, "dtype": "<f4", ...}
    P bytes  raw little-endian array payload (may be empty)

Message types:

    org -> coordinator   hello      org, cid, signing_key (hex), x25519 (hex), declared_samples
    coordinator -> org   welcome    accepted / reason
    coordinator -> org   round      round, participants, share       payload: theta (<f4)
    org -> coordinator   update     round, org, signature (hex)      payload: update (<f4 / <f8 / <u4)
    coordinator -> org   ack        round, accepted, reason
    coordinator -> org   shutdown   reason

The signature is the existing `fl.identity` format: Ed25519 over (round number || SHA-256 of the
update). It is computed over the exact payload bytes (`signable`), so a float64 DP-noised update
or a uint32 masked update is covered bit-for-bit, not after a lossy cast to float32.
"""

import asyncio
import json
import ssl
import struct
from pathlib import Path

import numpy as np

MAX_HEADER = 1 << 16
MAX_PAYLOAD = 1 << 28  # 256 MiB: far above any model here; bounds what a peer can make us allocate
DTYPES = {"<f4", "<f8", "<u4"}


class ProtocolError(Exception):
    pass


def signable(array: np.ndarray) -> np.ndarray:
    """The payload's exact bytes viewed as float32, which is what `update_digest` hashes."""
    raw = np.ascontiguousarray(array).tobytes()
    return np.frombuffer(raw, dtype="<f4")


def _to_wire(array: np.ndarray) -> tuple[str, bytes]:
    array = np.asarray(array)
    if array.dtype == np.float32:
        dtype = "<f4"
    elif array.dtype == np.float64:
        dtype = "<f8"
    elif array.dtype == np.uint32:
        dtype = "<u4"
    else:
        raise ProtocolError(f"unsupported payload dtype {array.dtype}")
    return dtype, np.ascontiguousarray(array, dtype=dtype).tobytes()


class Channel:
    """One framed, byte-counted connection."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer
        self.bytes_sent = 0
        self.bytes_received = 0

    async def send(self, header: dict, payload: np.ndarray | None = None) -> None:
        header = dict(header)
        body = b""
        if payload is not None:
            header["dtype"], body = _to_wire(payload)
        header["nbytes"] = len(body)
        raw = json.dumps(header, separators=(",", ":")).encode()
        frame = struct.pack(">I", len(raw)) + raw + body
        self.writer.write(frame)
        await self.writer.drain()
        self.bytes_sent += len(frame)

    async def recv(self) -> tuple[dict, np.ndarray | None]:
        (size,) = struct.unpack(">I", await self.reader.readexactly(4))
        if size > MAX_HEADER:
            raise ProtocolError(f"header of {size} bytes exceeds limit")
        header = json.loads(await self.reader.readexactly(size))
        if not isinstance(header, dict) or "type" not in header:
            raise ProtocolError("malformed header")
        nbytes = int(header.get("nbytes", 0))
        if not 0 <= nbytes <= MAX_PAYLOAD:
            raise ProtocolError(f"payload of {nbytes} bytes exceeds limit")
        payload = None
        if nbytes:
            dtype = header.get("dtype")
            if dtype not in DTYPES:
                raise ProtocolError(f"unsupported dtype {dtype!r}")
            data = await self.reader.readexactly(nbytes)
            payload = np.frombuffer(data, dtype=dtype).copy()
        self.bytes_received += 4 + size + nbytes
        return header, payload

    async def close(self) -> None:
        try:
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), 2.0)
        except (ConnectionError, ssl.SSLError, OSError, asyncio.TimeoutError):
            pass


def server_context(certs: str | Path) -> ssl.SSLContext:
    """Coordinator side: present our certificate, *require* a CA-signed client certificate."""
    certs = Path(certs)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certs / "coordinator.pem", certs / "coordinator.key")
    ctx.load_verify_locations(certs / "ca.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def client_context(ca: str | Path, cert: str | Path | None, key: str | Path | None) -> ssl.SSLContext:
    """Organization side: verify the coordinator against our CA and present our own certificate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(ca)
    ctx.check_hostname = True
    if cert is not None:
        ctx.load_cert_chain(cert, key)
    return ctx


def peer_common_name(writer: asyncio.StreamWriter) -> str | None:
    cert = writer.get_extra_info("peercert")
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for attr, value in rdn:
            if attr == "commonName":
                return value
    return None
