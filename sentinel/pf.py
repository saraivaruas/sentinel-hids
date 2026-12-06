"""Bloqueo de IP en macOS con pf, el cortafuegos del sistema.

Sentinel no toca /etc/pf.conf: carga sus reglas en un ancla propia dentro de «com.apple/*», que las reglas
de macOS ya incluyen. Las IPs bloqueadas van en una tabla. Todo esto se pierde al reiniciar el equipo, por
eso el monitor lo vuelve a poner. Las funciones reciben `run` (el ejecutor de comandos) para probarse sin pf.
"""
from __future__ import annotations

import json
import os
import re

ANCLA = "com.apple/sentinel"
TABLA = "sentinel"
REGLAS = f"table <{TABLA}> persist\nblock drop in quick from <{TABLA}> to any\n"
TOKENS = "pf-tokens.json"      # las «referencias» que Sentinel le pidió a pf con «pfctl -E», para soltarlas al desinstalar
SISTEMA = "/etc/pf.conf"
INCLUYE = 'anchor "com.apple/*"'


def tabla(accion: str, ip: str) -> list[str]:
    """Comando para añadir («add») o quitar («delete») una IP de la tabla de bloqueadas."""
    return ["pfctl", "-a", ANCLA, "-t", TABLA, "-T", accion, ip]


def preparar(run, carpeta: str, ancla: str = ANCLA, reglas: str = REGLAS, marca: str | None = f"<{TABLA}>", archivo: str = "pf-sentinel.conf") -> str:
    """Deja pf encendido y con las reglas indicadas en su ancla (por defecto, las del bloqueo de IPs). Con `marca=None`
    las recarga siempre; si no, solo cuando no estén. Devuelve "" si quedó listo, o el motivo si no se pudo."""
    rc, principal = run(["pfctl", "-sr"])
    if rc != 0:
        return f"no pude leer las reglas de pf: {principal.strip()[-160:]}"
    if INCLUYE not in principal:
        vacias = not any(ln.startswith(("block", "pass", "anchor", "scrub", "match")) for ln in principal.splitlines())
        if vacias:  # nadie ha cargado reglas: se cargan las del sistema
            run(["pfctl", "-f", SISTEMA])
            rc, principal = run(["pfctl", "-sr"])
        if INCLUYE not in principal:
            return "las reglas principales de pf no incluyen «com.apple/*»: las reglas de Sentinel no tendrían efecto"
    cargar = marca is None or marca not in run(["pfctl", "-a", ancla, "-sr"])[1]
    if cargar:
        ruta = os.path.join(carpeta, archivo)
        try:
            os.makedirs(carpeta, exist_ok=True)
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(reglas)
        except OSError as e:
            return f"no pude escribir las reglas de pf ({e.strerror})"
        rc, out = run(["pfctl", "-a", ancla, "-f", ruta])
        if rc != 0:
            return f"pf rechazó las reglas: {out.strip()[-160:]}"
    if cargar or "Status: Enabled" not in run(["pfctl", "-s", "info"])[1]:
        rc, out = run(["pfctl", "-E"])  # enciende pf y anota que Sentinel lo necesita encendido
        if rc != 0:
            return f"no pude encender pf: {out.strip()[-160:]}"
        _guardar_token(run, carpeta, out)
    return ""


def _arranque(run) -> str:
    """Identifica este arranque del Mac. Vacío si no se puede saber. Se usa el identificador único de cada arranque (kern.bootsessionuuid):
    la hora de arranque (kern.boottime) sirve solo de respaldo, porque macOS la corrige cuando ajusta el reloj."""
    for clave, patron in (("kern.bootsessionuuid", r"[0-9A-Fa-f-]{32,36}"), ("kern.boottime", r"sec\s*=\s*\d+")):
        try:
            rc, out = run(["sysctl", "-n", clave])
        except Exception:
            continue
        m = re.search(patron, out) if rc == 0 else None
        if m:
            return f"{clave}:{m.group(0)}"
    return ""


def _guardar_token(run, carpeta: str, salida: str) -> None:
    """Anota el token que «pfctl -E» imprime («Token : 123…»), para soltar luego esa referencia con «pfctl -X». Nunca falla:
    si no se puede leer el token o el arranque, `preparar` sigue funcionando como siempre."""
    try:
        m = re.search(r"Token\s*:\s*(\d+)", salida)
        arranque = _arranque(run)
        if not m or not arranque:
            return
        ruta = os.path.join(carpeta, TOKENS)
        tokens = []
        try:
            with open(ruta, encoding="utf-8") as f:
                datos = json.load(f)
            # los tokens de otro arranque ya no valen (su número podría ser hoy el de otro programa): se empieza de cero
            if isinstance(datos, dict) and datos.get("arranque") == arranque and isinstance(datos.get("tokens"), list):
                tokens = [str(t) for t in datos["tokens"]]
        except (OSError, ValueError):
            pass
        if m.group(1) not in tokens:
            tokens.append(m.group(1))
        os.makedirs(carpeta, exist_ok=True)
        tmp = ruta + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"arranque": arranque, "tokens": tokens}, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, ruta)
    except Exception:
        pass


def soltar(run, carpeta: str) -> list[str]:
    """Suelta las referencias que Sentinel le pidió a pf («pfctl -X <token>»), para que no lo deje encendido para siempre.
    Solo suelta las del arranque actual: las de otro arranque no son de Sentinel hoy. Devuelve las líneas para el usuario."""
    ruta = os.path.join(carpeta, TOKENS)
    try:
        with open(ruta, encoding="utf-8") as f:
            datos = json.load(f)
    except (OSError, ValueError):
        return []
    try:
        os.remove(ruta)
    except OSError:
        pass
    if not isinstance(datos, dict) or not isinstance(datos.get("tokens"), list):
        return []
    arranque = _arranque(run)
    if not arranque or datos.get("arranque") != arranque:
        return []
    sueltas = 0
    for t in datos["tokens"]:
        if not re.fullmatch(r"\d+", str(t)):
            continue
        try:
            rc, _ = run(["pfctl", "-X", str(t)])
        except Exception:
            continue
        sueltas += rc == 0          # una que pf no reconoce no se cuenta como soltada
    if not sueltas:
        return []
    return [f"Se soltaron {sueltas} referencia(s) de Sentinel a pf. pf queda como lo tenga el sistema: si otro programa lo necesita, seguirá encendido."]
