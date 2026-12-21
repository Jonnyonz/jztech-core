"""Captcha por prueba de trabajo (formato ALTCHA, sin servicios externos ni datos de terceros).

El servidor entrega un desafio firmado: hash SHA-256 de `salt + numero` con el numero oculto. El
navegador prueba numeros hasta dar con el hash (~medio segundo) y lo devuelve; verificarlo es un
solo hash. Al usuario no le cuesta nada y a un bot que prueba miles de claves cada intento le
cuesta CPU.

Uso pensado: pedirlo solo despues de `UMBRAL_FALLOS` logins fallidos de esa IP o ese usuario
(la app ya los cuenta), en vez de bloquear la cuenta en duro.

    from jztech_core import altcha
    @app.get("/api/captcha")                     # publica
    def captcha(): return altcha.create_challenge(SECRET)
    ...
    if fallos >= altcha.UMBRAL_FALLOS and not altcha.verify_solution(SECRET, data.captcha):
        raise HTTPException(400, "Captcha requerido.")

En el navegador: `/jz/seguridad.js` (lo monta `montar_ui`) -> `await jzCaptcha("/api/captcha")`
devuelve el texto para mandar en `captcha`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time

UMBRAL_FALLOS = 2
MAX_NUMBER = 100_000  # ~0,3-1 s en un celular con crypto.subtle
TTL = 300

# ponytail: anti-repeticion en memoria del proceso; con varios workers cada uno tiene la suya
# (una solucion podria usarse una vez por worker dentro de TTL). Pasar a tabla si se usan muchos.
_usadas: dict[str, float] = {}
_lock = threading.Lock()


def _sign(secret_key: str, challenge: str) -> str:
    return hmac.new(secret_key.encode("utf-8"), challenge.encode("ascii"), hashlib.sha256).hexdigest()


def create_challenge(secret_key: str, max_number: int = MAX_NUMBER, ttl: int = TTL, now: float | None = None) -> dict:
    expires = int((time.time() if now is None else now) + ttl)
    salt = f"{secrets.token_hex(12)}?expires={expires}"
    number = secrets.randbelow(max_number + 1)
    challenge = hashlib.sha256(f"{salt}{number}".encode("ascii")).hexdigest()
    return {
        "algorithm": "SHA-256",
        "challenge": challenge,
        "maxnumber": max_number,
        "salt": salt,
        "signature": _sign(secret_key, challenge),
    }


def verify_solution(secret_key: str, payload: str | None, now: float | None = None) -> bool:
    """True si `payload` (base64 de JSON, lo que arma jzCaptcha) resuelve un desafio nuestro,
    vigente y no usado antes."""
    try:
        data = json.loads(base64.b64decode(payload or "", validate=True))
        salt, challenge, signature = str(data["salt"]), str(data["challenge"]), str(data["signature"])
        number = int(data["number"])
        expires = int(salt.rsplit("?expires=", 1)[1])
    except (ValueError, KeyError, TypeError, IndexError):
        return False
    t = time.time() if now is None else now
    if data.get("algorithm") != "SHA-256" or expires < t or number < 0:
        return False
    if not hmac.compare_digest(signature, _sign(secret_key, challenge)):
        return False
    if not hmac.compare_digest(challenge, hashlib.sha256(f"{salt}{number}".encode("ascii")).hexdigest()):
        return False
    with _lock:
        for k in [k for k, exp in _usadas.items() if exp < t]:
            del _usadas[k]
        if signature in _usadas:
            return False
        _usadas[signature] = expires
    return True
