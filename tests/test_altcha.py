import base64
import hashlib
import json

from starlette.applications import Starlette
from starlette.testclient import TestClient

from jztech_core import altcha
from jztech_core.ui import montar_ui


def _resolver(d: dict) -> str:
    """Lo mismo que hace jzCaptcha en el navegador."""
    for n in range(d["maxnumber"] + 1):
        if hashlib.sha256(f"{d['salt']}{n}".encode()).hexdigest() == d["challenge"]:
            sol = {k: d[k] for k in ("algorithm", "challenge", "salt", "signature")} | {"number": n}
            return base64.b64encode(json.dumps(sol).encode()).decode()
    raise AssertionError("sin solucion")


def test_desafio_resuelto_pasa_una_sola_vez():
    sol = _resolver(altcha.create_challenge("clave", max_number=2000))
    assert altcha.verify_solution("clave", sol)
    assert not altcha.verify_solution("clave", sol)  # repeticion


def test_rechaza_otra_clave_vencido_y_numero_falso():
    d = altcha.create_challenge("clave", max_number=2000, now=1000, ttl=60)
    sol = _resolver(d)
    assert not altcha.verify_solution("otra", sol, now=1010)
    assert not altcha.verify_solution("clave", sol, now=1061)

    d = altcha.create_challenge("clave", max_number=2000)
    datos = json.loads(base64.b64decode(_resolver(d)))
    datos["number"] += 1
    assert not altcha.verify_solution("clave", base64.b64encode(json.dumps(datos).encode()).decode())


def test_rechaza_basura():
    for p in (None, "", "no-es-base64!", base64.b64encode(b"[]").decode(), base64.b64encode(b"{}").decode()):
        assert not altcha.verify_solution("clave", p)


def test_montar_ui_sirve_seguridad_js():
    app = Starlette()
    montar_ui(app)
    r = TestClient(app).get("/jz/seguridad.js")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/javascript")
    assert "async function jzCaptcha" in r.text
