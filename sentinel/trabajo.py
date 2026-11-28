"""Modo trabajo: mientras haces cambios en el equipo (instalar, configurar, programar con un asistente), Sentinel los acepta
como nueva referencia en vez de alertar. Se inicia a mano (con el PIN si hay uno), caduca solo y deja anotado qué aceptó.

Siguen avisando: lo crítico (cuentas, claves de acceso, sudo, PAM), los permisos SUID, las firmas de puerta trasera, la
configuración y los archivos de Sentinel que no vengan de su paquete, y los ataques."""
from __future__ import annotations

import os

from . import core

MAX_HORAS = 12


def ruta() -> str:
    return os.path.join(core.state_dir(), "trabajo.json")


def activo() -> dict | None:
    """Los datos de la sesión en curso, o None. Una sesión con una duración mayor que la permitida no vale."""
    t = core.read_json(ruta(), {}) or {}
    desde, hasta = t.get("desde", 0), t.get("hasta", 0)
    if not hasta > core.now() or hasta - desde > MAX_HORAS * 3600 + 60:
        return None
    return t


def iniciar(horas: int) -> dict:
    if not 1 <= horas <= MAX_HORAS:
        raise ValueError(f"la duración va de 1 a {MAX_HORAS} horas")
    t = {"desde": core.now(), "hasta": core.now() + horas * 3600}
    core.atomic_write_json(ruta(), t, 0o640, share=True)
    return t


def terminar() -> bool:
    try:
        os.remove(ruta())
        return True
    except OSError:
        return False
