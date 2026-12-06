"""Tope de tiempo dentro del propio proceso para las revisiones programadas.

systemd corta una tarea que se pasa de tiempo sin avisar a nadie, y launchd (macOS) no la corta nunca: si se traba, no la vuelve a lanzar.
Con este tope la tarea se avisa a sí misma y se cierra, para que la próxima vez pueda correr de nuevo.

Se usa en «scan --watchdog», «report» y «equipo --programado». NO se usa en «update --auto» ni en «identidad rotar»:
cortarlas a la mitad podría dejar una instalación o la red a medias.
"""
from __future__ import annotations

import contextlib
import os
import threading

from . import core

# Segundos. Cada tope debe ser MENOR que el TimeoutStartSec de su unidad en systemd/ (scan 25 min, report 25 min, equipo 900 s),
# para que el aviso salga antes de que systemd corte en silencio (lo comprueba tests/test_tope.py).
TOPES = {"scan": 1200, "report": 1200, "equipo": 720}

CODIGO_SALIDA = 124                                    # el mismo que usa «timeout» cuando corta un comando


def _minutos(segundos: float) -> str:
    return f"{max(1, round(segundos / 60))} minutos" if segundos >= 90 else f"{int(segundos)} segundos"


def _avisar(nombre: str, segundos: float, gravedad: str) -> None:
    al = core.Alerter(core.load_config())
    al.emit(gravedad, "tope", "tiempo_agotado",
            f"La tarea programada «{nombre}» no terminó en {_minutos(segundos)}: algo la trabó (un archivo especial, un disco lento o de red). "
            f"Se cortó para que la próxima vez pueda correr de nuevo; revisa con «sudo sentinel doctor»",
            key=f"tope:{nombre}")


def _vencido(nombre: str, segundos: float, gravedad: str, salir, espera_aviso: float) -> None:
    """Se acabó el tiempo: avisa (sin colgarse si el aviso se cuelga) y sale."""
    def aviso():
        try:
            _avisar(nombre, segundos, gravedad)
        except BaseException:
            pass                                       # si no se pudo avisar, igual se sale
    h = threading.Thread(target=aviso, name="tope-aviso", daemon=True)
    try:
        h.start()
        h.join(espera_aviso)
    except BaseException:
        pass
    salir(CODIGO_SALIDA)


@contextlib.contextmanager
def con_tope(nombre: str, segundos: float, gravedad: str, salir=os._exit, espera_aviso: float = 30):
    """Si el bloque no termina en `segundos`, avisa con la key «tope:<nombre>» y llama a salir(124). Al terminar a tiempo, no pasa nada."""
    t = threading.Timer(segundos, _vencido, args=(nombre, segundos, gravedad, salir, espera_aviso))
    t.daemon = True
    t.start()
    try:
        yield
    finally:
        t.cancel()
