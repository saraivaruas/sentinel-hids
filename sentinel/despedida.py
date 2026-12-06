"""Lo que ejecutan los desinstaladores: suelta los bloqueos de Sentinel y deja a salvo las copias para deshacer sus cambios en el sistema.

Los cambios (endurecimiento, modo discreto, identidad en la red, cortafuegos) no se deshacen solos: quitarlos sin preguntar podría abrir lo que
el usuario quiso cerrar. Se dice cuáles quedan y dónde están las copias, que purgar el paquete ya no borra."""
from __future__ import annotations

import glob
import os
import shutil
import time

from . import core, plataforma

# (qué es, archivos o carpetas del estado de Sentinel, orden que lo deshace)
CAMBIOS = (("endurecimiento", ("endurecer/*/manifiesto.json",), "endurecer", "sentinel endurecer revertir"),
           ("modo discreto", ("discrecion.json",), "discrecion.json", "sentinel discrecion revertir"),
           ("identidad en la red (MAC e IP)", ("identidad.json",), "identidad.json", "sentinel identidad restaurar"),
           ("scripts antiguos retirados", ("retirados/*",), "retirados", "sentinel identidad devolver"),
           ("reglas del cortafuegos", ("firewall-copia-*",), "firewall-copia-*", "sentinel firewall restaurar"))


def carpeta_de_copias() -> str:
    return os.environ.get("SENTINEL_BACKUPS", "/var/backups")


def _hay(estado: str, patron: str) -> bool:
    for ruta in glob.glob(os.path.join(estado, patron)):
        if not ruta.endswith(".json") or core.read_json(ruta, {}) not in ({}, {"aplicado": {}}, {"originales": {}}):
            return True
    return False


def guardar_copias() -> list[str]:
    """Copia fuera del estado de Sentinel lo necesario para deshacer sus cambios. Devuelve las líneas que explicarlo."""
    estado = core.state_dir()
    quedan = [c for c in CAMBIOS if any(_hay(estado, p) for p in c[1])]
    if not quedan:
        return ["Sentinel no dejó cambios en el sistema que deshacer."]
    destino = os.path.join(carpeta_de_copias(), "sentinel-cambios-" + time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(destino, mode=0o700, exist_ok=True)
    for _, _, que, _ in quedan:
        for origen in glob.glob(os.path.join(estado, que)):
            fin = os.path.join(destino, os.path.basename(origen))
            if os.path.isdir(origen):
                if not os.path.exists(fin):
                    shutil.copytree(origen, fin, symlinks=True)
            else:
                shutil.copy2(origen, fin)
    lineas = ["Estos cambios de Sentinel SIGUEN puestos en el sistema:"]
    lineas += [f"  • {nombre}   (se deshace con: sudo {orden})" for nombre, _, _, orden in quedan]
    lineas.append(f"Sus copias quedaron en {destino}. Para deshacerlos: instala Sentinel otra vez, ejecuta  sudo cp -a {destino}/. {estado}/  y la orden de cada uno.")
    return lineas


def despedir(banner) -> list[str]:
    activos = list(banner.bans)
    for ip in activos:
        banner.unban(ip, "desinstalación")
    lineas = [f"Se quitaron {len(activos)} bloqueo(s) de Sentinel."] if activos else []
    if plataforma.ES_MAC:       # con los bloqueos ya quitados, se suelta la referencia que Sentinel le pidió a pf («pfctl -E»)
        from . import pf
        lineas += pf.soltar(core.run, core.state_dir())
    return lineas + guardar_copias()
