# jztech-core

Librería de seguridad e infraestructura compartida por las apps de **JZTech Suite**
(JZTravell, JZPass, Tracker360 y el futuro ERP). Existe para que cada app no reimplemente, y
rompa, la misma seguridad: hash de claves, sesiones, CSRF, cabeceras, IP real, denegar por
defecto, migraciones y logging.

Pocas dependencias (`argon2-cffi`, `starlette` y `segno` para el QR del MFA), sin framework propio: se integra en apps
FastAPI/Starlette existentes módulo por módulo.

- [Módulos](#módulos)
- [Instalación](#instalación)
- [Uso](#uso)
- [Compatibilidad](#compatibilidad)
- [Desarrollo](#desarrollo)
- [Publicar una versión](#publicar-una-versión)
- [Licencia](#licencia)

---

## Módulos

| Módulo | Qué resuelve |
|---|---|
| `ui` | **Sistema visual común** (0.2.0): `suite.css` con los tokens claro/oscuro del handoff de diseño, alias del tema anterior, botones y badges, servido por la app en `/jz/suite.css` con caché inmutable por versión. Fuente única del diseño de Tracker360, JZPass y las demás apps. |
| `passwords` | Hash de claves con **Argon2id** (parámetros por entorno) y migración transparente desde bcrypt o Argon2 de passlib. |
| `sessions` | **Sesiones opacas en base**: token aleatorio en cookie `HttpOnly`+`Secure`+`SameSite=Strict`; en la base solo el hash SHA-256. Revocables. |
| `csrf` | Token CSRF firmado con HMAC y **atado al usuario** de la sesión. |
| `security_headers` | Middleware único de cabeceras: CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, HSTS. |
| `net` | **IP real** del cliente: `X-Forwarded-For` solo se acepta si la conexión viene de un proxy de confianza. |
| `deny_by_default` | Helper de test: recorre todas las rutas de una app FastAPI y falla si alguna no exige sesión ni está marcada como pública. |
| `migrations` | Migraciones SQL versionadas (`<versión>_nombre.sql`) contra una tabla `schema_version`. |
| `logging_setup` | Logs JSON a stdout y manejador de errores genérico (el detalle nunca llega al cliente). |
| `setup_flow` | Comparación en tiempo constante del `SETUP_TOKEN` de configuración inicial. |
| `mfa` | **MFA opcional por usuario** (0.3.0): TOTP (RFC 6238) compatible con Google Authenticator/Authy, QR, códigos de recuperación de un solo uso y ticket firmado entre la clave y el código. Apagado hasta que cada usuario lo activa. |
| `altcha` | **Captcha por prueba de trabajo** (0.3.0), formato ALTCHA, sin servicios externos: desafío firmado con HMAC, vencimiento y anti-repetición. El navegador lo resuelve con `jzCaptcha()` de `/jz/seguridad.js`. |

---

## Instalación

Se distribuye como *wheel* adjunto a cada release de GitHub, referenciado **con hash** en el
`requirements.txt` de la app (nunca por URL de git sin hash):

```
jztech-core @ https://github.com/Jonnyonz/jztech-core/releases/download/v0.3.0/jztech_core-0.3.0-py3-none-any.whl --hash=sha256:ef7a498672620b78f6934ae995c42f95a28bce26ea06cfbbd28c913e70907bfb
```

El hash de cada versión está en el `SHA256SUMS.txt` adjunto a su release.

> Una línea con hash activa el modo `--require-hashes` de pip para **todo** el archivo: el
> `requirements.txt` de la app tiene que tener hashes en todas sus dependencias. Lo más simple
> es mantener un `requirements.in` y generar el lockfile con
> `pip-compile --generate-hashes`, **siempre en Linux** (en Windows se resuelven dependencias
> propias de Windows y el build de Docker falla).

---

## Uso

### Claves

```python
from jztech_core.passwords import hash_password, verify_password, verify_legacy_password, needs_rehash

stored = hash_password("clave")                 # "$argon2id$..."
ok = verify_password("clave", stored)

# Migración: si el hash guardado es bcrypt (o Argon2 de passlib), validarlo con
# verify_legacy_password y, si es correcto, guardar hash_password(clave) en su lugar.
if not stored.startswith("$argon2") or needs_rehash(stored):
    ...
```

Parámetros por entorno: `ARGON2_TIME_COST` (2), `ARGON2_MEMORY_COST_KIB` (19456 = 19 MiB),
`ARGON2_PARALLELISM` (1), el mínimo recomendado por OWASP. En equipos con muy poca RAM se
puede bajar la memoria. Para validar hashes bcrypt la app tiene que tener `bcrypt` instalado.

### Sesiones

```python
from jztech_core import sessions

# Una vez, al crear el esquema:
await conn.execute(sessions.CREATE_TABLE_SQL)          # tabla jztech_sessions

token = await sessions.create_session(pool, user_id)   # TTL por defecto: 7 días
sessions.set_session_cookie(response, token)
user_id = await sessions.verify_session(pool, token)   # None si no existe o venció
await sessions.revoke_session(pool, token)             # logout
await sessions.revoke_all_sessions_for_user(pool, user_id)   # cambio de clave, baja
```

`pool` es un `asyncpg.Pool` (o cualquier objeto con la misma interfaz).

### CSRF

```python
from jztech_core.csrf import generate_csrf_token, enforce_csrf

token = generate_csrf_token(SECRET, user_id)    # entregarlo al frontend
await enforce_csrf(request, SECRET, user_id)    # 403 si un POST/PUT/PATCH/DELETE no lo trae
```

El frontend lo manda en la cabecera `X-CSRF-Token` (o en el campo `csrf_token` de un
formulario). Como está atado al usuario, un token de otra sesión no sirve.

### Cabeceras de seguridad

```python
from jztech_core.security_headers import SecurityHeadersMiddleware

app.add_middleware(
    SecurityHeadersMiddleware,
    csp="default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    permissions_policy="geolocation=(self), microphone=(), camera=()",  # si la app usa GPS
    hsts=True,   # solo se envía si la app ve la conexión como https
)
```

Por defecto: CSP estricta y `Permissions-Policy` con geolocalización, micrófono y cámara
bloqueados. `csp=None` o `permissions_policy=None` desactivan esa cabecera. Agregarlo después
de los otros middlewares para que quede por fuera y cubra también sus respuestas de error.

### IP real

```python
from jztech_core.net import parse_networks, real_ip

TRUSTED = parse_networks(os.getenv("TRUSTED_PROXIES", "127.0.0.1/32,::1/128"))
ip = real_ip(request, TRUSTED)
```

Si la conexión no viene de un proxy de confianza, devuelve la IP de la conexión e ignora el
encabezado. Si viene de uno, recorre `X-Forwarded-For` de derecha a izquierda y devuelve el
primer salto que no sea un proxy de confianza (soporta varios proxies en serie).

### Denegar por defecto (en los tests de la app)

```python
from jztech_core.deny_by_default import assert_all_routes_protected
from app.main import app
from app.database import get_current_user

def test_todas_las_rutas_exigen_sesion():
    assert_all_routes_protected(
        app,
        public_paths=["/api/login", "/api/setup/status", "/openapi.json", "/docs", "/redoc"],
        auth_dependency=get_current_user,
    )
```

Cuenta como protegida toda ruta que dependa de `auth_dependency` a cualquier nivel (también a
través de un chequeo de rol que dependa de ella, o de dependencias de router o de
`include_router()`). La lista de públicas es por path (el efectivo, con prefijos). Desde 0.1.7
entra en los routers incluidos: FastAPI 0.141+ ya no los copia en `app.routes` y hasta entonces
el chequeo solo veía las rutas definidas directamente sobre la app.

### Migraciones

```python
from jztech_core.migrations import apply_migrations

applied = await apply_migrations(pool, "migrations/")   # 001_inicial.sql, 002_indices.sql, ...
```

Cada archivo se aplica una sola vez, en orden numérico y en su propia transacción. Si una
falla, el error se propaga y la app no arranca (nunca se silencia).

### Logging y errores

```python
from jztech_core.logging_setup import configure_logging, install_generic_error_handler

configure_logging()                               # JSON a stdout
install_generic_error_handler(app, "mi_app")      # 500 con {"msg": "Error interno..."}; el detalle, al log
# field="detail" si el frontend lee el formato de FastAPI: {"detail": "..."}
```

### Sistema visual (UI)

```python
from jztech_core.ui import montar_ui

SUITE_CSS = montar_ui(app)      # agrega GET /jz/suite.css y devuelve "/jz/suite.css?v=0.3.0"
```

En cada HTML, antes del `<style>` propio (así la app puede pisar lo que necesite):

```html
<link rel="stylesheet" href="/jz/suite.css?v=0.3.0">
```

`suite.css` trae solo lo común a toda la suite: tokens de color claro y oscuro (`--bg`, `--sf`, `--ac`,
`--ok`, `--dg`, `--wn`, `--ink`...), tipografías (`--f`, `--m`), los alias viejos (`--accent`,
`--bg-page`...), reset mínimo, animaciones `jzin`/`jzlive`, `.btn` (`-p`, `-ok`, `-dg`, `-dg-o`, `-sm`,
`-link`) y `.badge` (`b-ok|in|wn|dg|ne` y `badge-success|info|warning|danger|neutral`). El tema oscuro se
activa con `data-theme="dark"` en `<html>`. Lo propio de cada pantalla (barra lateral, bandejas, tablas,
modales) sigue en cada app. La ruta es pública: agregarla a `public_paths` del test de denegar por defecto.
Las fuentes de Google no pasan el CSP del core; se usan si están instaladas y si no la del sistema.

### Configuración inicial

```python
from jztech_core.setup_flow import verify_setup_token

if not verify_setup_token(os.getenv("SETUP_TOKEN", ""), data.token):
    raise HTTPException(403)
```

Con `SETUP_TOKEN` vacío siempre devuelve `False` (la configuración inicial queda deshabilitada).

### MFA opcional por usuario

Viene **apagado**: quien no lo activa entra solo con su clave, como siempre. La app agrega a su tabla
de usuarios tres columnas que quedan en NULL hasta que el usuario lo activa:

```sql
ALTER TABLE usuarios ADD COLUMN mfa_secret TEXT, ADD COLUMN mfa_last_step BIGINT, ADD COLUMN mfa_recovery TEXT;
```

```python
from jztech_core import mfa

# Alta, desde el perfil (con sesión): 1) mostrar el QR
secreto = mfa.new_secret()                                    # guardarlo pendiente (p. ej. en la sesión)
svg = mfa.qr_svg(mfa.otpauth_uri(secreto, usuario, "JZPass"))
# 2) el usuario tipea el código de su app: recién ahí se activa
paso = mfa.verify_totp(secreto, codigo)
if paso is not None:
    codigos, hashes = mfa.new_recovery_codes()                # mostrar `codigos` una sola vez
    # UPDATE usuarios SET mfa_secret=secreto, mfa_last_step=paso, mfa_recovery=mfa.dump_recovery(hashes)

# Login, paso 1: clave correcta
if u.mfa_secret:
    return {"mfa": True, "ticket": mfa.make_ticket(SECRET, u.id)}   # todavía sin sesión
# Login, paso 2 (POST /api/login/mfa {ticket, codigo}), con el mismo límite de intentos que el login
user_id = mfa.read_ticket(SECRET, ticket)                     # None: adulterado o vencido (5 min)
paso = mfa.verify_totp(u.mfa_secret, codigo, last_step=u.mfa_last_step)
if paso is not None:          # guardar mfa_last_step = paso -> el mismo código no sirve dos veces
    ...crear la sesión
elif (quedan := mfa.use_recovery_code(codigo, mfa.load_recovery(u.mfa_recovery))) is not None:
    ...guardar mfa_recovery = mfa.dump_recovery(quedan) y crear la sesión
```

Para desactivarlo: pedir clave y un código vigente, y poner las tres columnas en NULL. Si el usuario
perdió el celular y los códigos, un admin pone las columnas en NULL. El secreto queda en la base en
texto: si se filtra la base, el MFA de esos usuarios vale lo mismo que su clave (que sigue en Argon2id).

### Captcha (después de fallos)

```python
from jztech_core import altcha

@app.get("/api/captcha")          # pública: agregarla a public_paths
def captcha():
    return altcha.create_challenge(SECRET)

# en el login, con los fallos que la app ya cuenta por IP/usuario:
if fallos >= altcha.UMBRAL_FALLOS and not altcha.verify_solution(SECRET, data.captcha):
    raise HTTPException(400, detail="captcha")    # el frontend lo resuelve y reintenta
```

En el HTML del login (`montar_ui` ya sirve el archivo):

```html
<script src="/jz/seguridad.js?v=0.3.0"></script>
<!-- si el login respondió "captcha": body.captcha = await jzCaptcha("/api/captcha") y reintentar -->
```

El navegador tarda ~0,5 s (necesita https o localhost por `crypto.subtle`). La anti-repetición es en
memoria del proceso: con varios workers cada uno lleva la suya.

---

## Compatibilidad

| | Probado |
|---|---|
| Python | 3.11, 3.12, 3.13 (CI) |
| Starlette | 0.27.0 (con FastAPI 0.104.1) y 1.8.0 (con FastAPI 0.143.1) |
| argon2-cffi | 23.1 a 25.1 |
| segno (QR del MFA) | 1.6 |
| bcrypt (hashes viejos) | 4.x y 5.x |

Las cuatro apps usan FastAPI 0.143.1 / Starlette 1.8.0. El piso de Starlette sigue en 0.27: cualquier
API de Starlette nueva que se use en la librería tiene que probarse contra esa versión o subir el piso.

---

## Desarrollo

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

---

## Publicar una versión

1. Subir la versión en `pyproject.toml` y en `src/jztech_core/__init__.py`.
2. Commit, tag `vX.Y.Z` y push del tag: el workflow `release.yml` construye el wheel y lo
   publica con su `SHA256SUMS.txt`.
3. Bajar el wheel y verificar su SHA-256 contra `SHA256SUMS.txt`.
4. Actualizar la línea de [Instalación](#instalación) de este README.
5. En cada app: cambiar la URL en su `requirements.in` y regenerar el lockfile en Linux con
   `pip-compile --generate-hashes --upgrade-package jztech-core`.

---

## Licencia

AGPLv3. Ver `LICENSE`. Los aportes requieren `Signed-off-by` (DCO), ver `CONTRIBUTING.md`.
