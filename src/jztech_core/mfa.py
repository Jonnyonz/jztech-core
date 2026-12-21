"""MFA opcional por usuario: TOTP (RFC 6238), codigos de recuperacion y ticket de login en dos pasos.

Viene apagado: un usuario sin `mfa_secret` entra solo con su clave, como siempre. Lo activa cada
usuario desde su perfil. La app guarda por usuario (todo NULL hasta que lo active):

- `mfa_secret`    TEXT    secreto base32 (de `new_secret()`)
- `mfa_last_step` BIGINT  ultimo paso TOTP aceptado (anti-repeticion)
- `mfa_recovery`  TEXT    hashes de los codigos de recuperacion (`dump_recovery`/`load_recovery`)

Flujo de alta: `new_secret()` -> mostrar `qr_svg(otpauth_uri(...))` -> el usuario tipea un codigo ->
si `verify_totp()` da un paso, guardar secreto + paso + `new_recovery_codes()` (los codigos en texto
se muestran una sola vez).

Flujo de login: clave correcta y `mfa_secret` cargado -> no crear sesion todavia; responder
`{"mfa": true, "ticket": make_ticket(...)}`. El segundo paso recibe ticket + codigo:
`read_ticket()` da el usuario, y `verify_totp()` o `use_recovery_code()` lo dejan entrar.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from urllib.parse import quote, urlencode

STEP_SECONDS = 30
DIGITS = 6
TICKET_TTL = 300  # segundos para tipear el codigo despues de la clave


def new_secret() -> str:
    """Secreto base32 de 160 bits (lo que esperan Google Authenticator, Authy, etc.)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def otpauth_uri(secret: str, account: str, issuer: str) -> str:
    params = urlencode({"secret": secret, "issuer": issuer, "digits": DIGITS, "period": STEP_SECONDS})
    return f"otpauth://totp/{quote(issuer)}:{quote(account)}?{params}"


def qr_svg(uri: str) -> str:
    """QR del otpauth:// como SVG en texto, para meterlo directo en el HTML."""
    import segno

    return segno.make(uri, error="m").svg_inline(scale=5, dark="#000", light="#fff")


def _code_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**DIGITS).zfill(DIGITS)


def verify_totp(secret: str, code: str, last_step: int | None = None, now: float | None = None) -> int | None:
    """Paso TOTP aceptado (guardarlo en `mfa_last_step`) o None.

    Acepta un paso de tolerancia hacia atras y adelante (relojes de celular corridos) y rechaza
    cualquier paso <= `last_step`, asi el mismo codigo no sirve dos veces."""
    code = (code or "").strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    current = int((time.time() if now is None else now) // STEP_SECONDS)
    for step in (current - 1, current, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(_code_at(secret, step), code):
            return step
    return None


# --- codigos de recuperacion (por si pierde el celular) ---

def _hash_code(code: str) -> str:
    # Codigos aleatorios de 50 bits: SHA-256 alcanza, no hace falta Argon2.
    return hashlib.sha256(code.replace("-", "").strip().lower().encode("utf-8")).hexdigest()


def new_recovery_codes(n: int = 8) -> tuple[list[str], list[str]]:
    """(codigos para mostrarle una vez al usuario, hashes para guardar)."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    codes = []
    for _ in range(n):
        raw = "".join(secrets.choice(alphabet) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes, [_hash_code(c) for c in codes]


def use_recovery_code(code: str, hashes: list[str]) -> list[str] | None:
    """Hashes que quedan si el codigo es valido (guardarlos: cada codigo sirve una vez), si no None."""
    h = _hash_code(code or "")
    for i, stored in enumerate(hashes):
        if hmac.compare_digest(stored, h):
            return hashes[:i] + hashes[i + 1 :]
    return None


def dump_recovery(hashes: list[str]) -> str:
    return json.dumps(hashes)


def load_recovery(value: str | None) -> list[str]:
    return json.loads(value) if value else []


# --- ticket entre la clave y el codigo ---

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _sign(secret_key: str, body: str) -> str:
    return _b64(hmac.new(secret_key.encode("utf-8"), b"jz-mfa:" + body.encode("ascii"), hashlib.sha256).digest())


def make_ticket(secret_key: str, user_id: str, ttl: int = TICKET_TTL, now: float | None = None) -> str:
    """Ticket firmado que prueba que la clave ya fue correcta. No es una sesion: solo sirve para
    el paso del codigo y vence en `ttl` segundos."""
    exp = int((time.time() if now is None else now) + ttl)
    body = _b64(json.dumps({"u": str(user_id), "e": exp}).encode("utf-8"))
    return f"{body}.{_sign(secret_key, body)}"


def read_ticket(secret_key: str, ticket: str, now: float | None = None) -> str | None:
    """user_id del ticket, o None si esta adulterado o vencido."""
    try:
        body, sig = (ticket or "").split(".", 1)
        if not hmac.compare_digest(sig, _sign(secret_key, body)):
            return None
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (ValueError, TypeError):
        return None
    if data.get("e", 0) < (time.time() if now is None else now):
        return None
    return data.get("u")
