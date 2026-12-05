"""Excepciones elegidas por el usuario: programas de confianza y carpetas de trabajo. Vacías de fábrica.

Un programa es de confianza solo si coincide su nombre **y** su ejecutable está en una de las carpetas indicadas (así otro
programa no se salta el aviso poniéndose el mismo nombre). La confianza cubre lo que no se puede alcanzar desde fuera: puertos
que solo escuchan en este equipo, UDP efímero y el aviso de «conviene reiniciarlo». Las carpetas de trabajo callan los cambios
de archivos que no sean críticos ni tengan firmas de puerta trasera."""
from __future__ import annotations

import fnmatch
import os
import re

from . import core, plataforma, procmac

# lo que nunca puede declararse carpeta de trabajo (ni algo que lo contenga)
PROHIBIDAS = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/opt/sentinel", "/var/lib", "/private/etc", "/private/var", "/var/root", "/System", "/Library")
EJEMPLO_CLAUDE = {
    "programas": "claude,claude-desktop",
    "carpetas_programas": "/home/*/.config/Claude/*,/home/*/.claude/*,/home/*/.npm-global/*,/home/*/.local/share/claude/*,/usr/lib/claude-desktop/*",
}
EJEMPLO_CLAUDE_MAC = {
    "programas": "claude,Claude",
    "carpetas_programas": "/Applications/Claude.app/*,/Users/*/Library/Application Support/Claude/*,/Users/*/.claude/*,/Users/*/.local/share/claude/*,/Users/*/.npm-global/*",
}


def ejemplo_claude() -> dict:
    return EJEMPLO_CLAUDE_MAC if plataforma.ES_MAC else EJEMPLO_CLAUDE


def exe_de(pid) -> str:
    """Ruta del programa de un proceso ("" si no se puede saber). macOS no tiene /proc: ahí la ruta real sale de libproc
    (`procmac.ruta_real`); el nombre que declara `ps` (argv[0]) no vale, así que sin ruta real no hay confianza."""
    try:
        if plataforma.tiene_proc():
            return os.readlink(f"/proc/{int(pid)}/exe")
        return procmac.ruta_real(int(pid)) or ""
    except (OSError, ValueError):
        return ""


def lista_programas_valida(v: str) -> bool:
    return v == "" or bool(re.fullmatch(r"[\w.+-]{1,64}(,[\w.+-]{1,64}){0,29}", v.replace(" ", "")))


def _ruta_valida(p: str) -> bool:
    return bool(re.fullmatch(r"/[\w .*?@+=:~/-]{1,200}", p)) and "/../" not in p + "/"


def carpetas_programas_validas(v: str) -> bool:
    """Carpetas donde viven los programas de confianza: concretas (al menos dos niveles antes de cualquier comodín final)."""
    for p in core.csv(v):
        partes = [x for x in p.split("/") if x]
        if not _ruta_valida(p) or len(partes) < 2 or any(c in partes[0] for c in "*?") or partes[0] in ("tmp", "dev") or p.startswith(("/var/tmp", "/run/")):
            return False
    return True


def carpetas_trabajo_validas(v: str) -> bool:
    for p in core.csv(v):
        base = re.split(r"[*?]", p)[0].rstrip("/")
        partes = [x for x in base.split("/") if x]
        if not _ruta_valida(p) or len(partes) < 2:
            return False
        if any(base == x or base.startswith(x + "/") or x.startswith(base + "/") for x in PROHIBIDAS):
            return False
        if partes[0] in ("home", "Users") and len(partes) < 3:      # la carpeta personal entera no: ahí están .ssh y los arranques automáticos
            return False
    return True


class Excepciones:
    def __init__(self, cfg):
        self.programas = set(core.csv(cfg.get("excepciones", "programas", fallback="")))
        v = cfg.get("excepciones", "carpetas_programas", fallback="")
        self.carpetas_programas = core.csv(v) if carpetas_programas_validas(v) else []
        v = cfg.get("excepciones", "carpetas_trabajo", fallback="")
        self.carpetas_trabajo = core.csv(v) if carpetas_trabajo_validas(v) else []

    def programa_de_confianza(self, nombre: str, exe: str) -> bool:
        exe = exe.replace(" (deleted)", "")
        if nombre not in self.programas and os.path.basename(exe) not in self.programas:
            return False
        return any(fnmatch.fnmatch(exe, c.rstrip("/*") + "/*") for c in self.carpetas_programas)

    def pid_de_confianza(self, nombre: str, pid) -> bool:
        if not self.programas or not pid:
            return False
        exe = exe_de(pid)
        return bool(exe) and self.programa_de_confianza(nombre, exe)

    def en_carpeta_de_trabajo(self, ruta: str) -> bool:
        return any(fnmatch.fnmatch(ruta, c.rstrip("/") + "/*") or fnmatch.fnmatch(ruta, c.rstrip("/")) for c in self.carpetas_trabajo)
