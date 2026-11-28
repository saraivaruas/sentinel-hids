"""Borra el historial: eventos, avisos ya vistos, expedientes de atacantes e informes generados.

No toca lo que protege: la configuración, el PIN, las referencias de integridad y del equipo ni los bloqueos vigentes."""
from __future__ import annotations

import glob
import os

from . import core

# registros que se vacían (conservan dueño y permisos, que los necesitan quienes escriben en ellos)
VACIAR = ("events.jsonl", os.path.join("decoy", "honeypot.jsonl"))
ESTADO = ("dedupe.json", "resolved.json", "incidents.db", "incidents.db-wal", "incidents.db-shm", "geo_cache.json")
INFORMES = ("informes", "reports")


def plan() -> tuple[list[str], list[str]]:
    """(archivos que se vaciarán, archivos que se eliminarán) entre los que existen."""
    log, est = core.log_dir(), core.state_dir()
    vaciar = [os.path.join(log, n) for n in VACIAR]
    borrar = [x for n in VACIAR for x in glob.glob(os.path.join(log, n) + ".*")]          # rotados y comprimidos
    borrar += [os.path.join(est, n) for n in ESTADO]
    borrar += [x for d in INFORMES for x in glob.glob(os.path.join(est, d, "*"))]
    if log == "/var/log/sentinel":
        borrar += glob.glob("/var/log/sentinel_*.log*")                                   # versiones antiguas
    return [p for p in vaciar if os.path.isfile(p)], [p for p in borrar if os.path.isfile(p) or os.path.islink(p)]


def borrar() -> tuple[int, list[str]]:
    vaciar, quitar = plan()
    hechos, errores = 0, []
    for p, accion in [(p, "vaciar") for p in vaciar] + [(p, "quitar") for p in quitar]:
        try:
            if accion == "vaciar" and not os.path.islink(p):
                os.truncate(p, 0)
            else:
                os.remove(p)
            hechos += 1
        except OSError as e:
            errores.append(f"{p}: {e.strerror}")
    return hechos, errores
