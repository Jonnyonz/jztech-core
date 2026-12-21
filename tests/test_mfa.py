import base64

from jztech_core import mfa

# RFC 6238, apendice B (SHA-1, clave "12345678901234567890"), ultimos 6 digitos
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()
RFC_VECTORS = [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")]


def test_totp_vectores_rfc6238():
    for t, code in RFC_VECTORS:
        assert mfa.verify_totp(RFC_SECRET, code, now=t) == t // 30


def test_totp_tolera_un_paso_y_rechaza_mas():
    t = 1234567890
    assert mfa.verify_totp(RFC_SECRET, "005924", now=t + 30) is not None
    assert mfa.verify_totp(RFC_SECRET, "005924", now=t - 30) is not None
    assert mfa.verify_totp(RFC_SECRET, "005924", now=t + 90) is None


def test_totp_no_acepta_el_mismo_codigo_dos_veces():
    t = 1234567890
    paso = mfa.verify_totp(RFC_SECRET, "005924", now=t)
    assert mfa.verify_totp(RFC_SECRET, "005924", last_step=paso, now=t) is None


def test_totp_rechaza_basura():
    for code in ("", "12345", "1234567", "abcdef", None):
        assert mfa.verify_totp(RFC_SECRET, code, now=59) is None
    assert mfa.verify_totp(RFC_SECRET, " 287 082 ", now=59) is not None


def test_secreto_nuevo_y_uri():
    s = mfa.new_secret()
    assert len(s) == 32 and s != mfa.new_secret()
    uri = mfa.otpauth_uri(s, "ana@bazar", "JZPass")
    assert uri.startswith("otpauth://totp/JZPass:ana%40bazar?") and f"secret={s}" in uri
    assert mfa.qr_svg(uri).startswith("<svg")


def test_codigos_de_recuperacion_se_usan_una_vez():
    codes, hashes = mfa.new_recovery_codes()
    assert len(codes) == len(set(codes)) == 8
    assert all(c not in hashes for c in codes)  # nunca en texto
    restantes = mfa.use_recovery_code(codes[3].upper(), hashes)
    assert restantes is not None and len(restantes) == 7
    assert mfa.use_recovery_code(codes[3], restantes) is None
    assert mfa.load_recovery(mfa.dump_recovery(restantes)) == restantes
    assert mfa.load_recovery(None) == []


def test_ticket_firmado_y_con_vencimiento():
    t = mfa.make_ticket("clave", "42", now=1000)
    assert mfa.read_ticket("clave", t, now=1100) == "42"
    assert mfa.read_ticket("clave", t, now=1000 + mfa.TICKET_TTL + 1) is None
    assert mfa.read_ticket("otra", t, now=1100) is None
    body, sig = t.split(".")
    falso = base64.urlsafe_b64encode(b'{"u": "1", "e": 9999999999}').decode().rstrip("=")
    assert mfa.read_ticket("clave", f"{falso}.{sig}", now=1100) is None
    for basura in ("", "x", "a.b.c", None):
        assert mfa.read_ticket("clave", basura, now=1100) is None
