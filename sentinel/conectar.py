"""El botón «Conectar con Claude» del panel: agrega o quita el conector de Sentinel en el Claude de ESTE usuario.

No necesita (ni usa) permisos de administrador: solo cambia la configuración de Claude de quien abrió el panel. Nunca toca
otros conectores; antes de modificar la de Claude Desktop deja una copia y, si no entiende el archivo, no lo cambia."""
from __future__ import annotations

import glob
import json
import os
import shutil
import subprocess

from . import core, plataforma

NOMBRE = "sentinel"
APPS = ("code", "desktop")


def _casa(*partes: str) -> str:
    return os.path.join(os.path.expanduser("~"), *partes)


def programa_claude() -> str | None:
    """Claude Code. El panel abierto desde el menú no siempre trae en el PATH las carpetas del usuario."""
    hallado = shutil.which("claude")
    if hallado:
        return hallado
    candidatos = [_casa(".npm-global", "bin", "claude"), _casa(".local", "bin", "claude"), _casa(".claude", "local", "claude"), "/usr/local/bin/claude", "/opt/homebrew/bin/claude"]
    candidatos += sorted(glob.glob(_casa(".nvm", "versions", "node", "*", "bin", "claude")), reverse=True)
    return next((p for p in candidatos if os.path.isfile(p) and os.access(p, os.X_OK)), None)


def programa_sentinel() -> str:
    return next((p for p in ("/usr/bin/sentinel", "/usr/local/bin/sentinel") if os.path.exists(p)), "sentinel")


def archivo_code() -> str:
    return _casa(".claude.json")


def archivo_desktop() -> str:
    if plataforma.ES_MAC:
        return _casa("Library", "Application Support", "Claude", "claude_desktop_config.json")
    return os.path.join(os.environ.get("XDG_CONFIG_HOME", _casa(".config")), "Claude", "claude_desktop_config.json")


def _leer(ruta: str) -> dict | None:
    """El JSON, {} si no existe, o None si está dañado o no se puede leer (entonces no se toca)."""
    try:
        with open(ruta, encoding="utf-8") as f:
            j = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None
    return j if isinstance(j, dict) and isinstance(j.get("mcpServers", {}), dict) else None


def _conectado(ruta: str) -> bool:
    return NOMBRE in ((_leer(ruta) or {}).get("mcpServers") or {})


def estado() -> dict:
    return {"apps": [
        {"id": "code", "nombre": "Claude Code", "disponible": programa_claude() is not None, "conectado": _conectado(archivo_code())},
        {"id": "desktop", "nombre": "Claude Desktop", "disponible": os.path.isdir(os.path.dirname(archivo_desktop())), "conectado": _conectado(archivo_desktop())},
    ], "administrador": core.is_root()}


def cambiar(app: str, conectar: bool, run=subprocess.run) -> tuple[bool, str]:
    if app not in APPS:
        return False, "Aplicación desconocida."
    if core.is_root():
        return False, "Abre el panel con tu usuario (sin sudo): así se conecta tu Claude y no el del administrador."
    return _code(conectar, run) if app == "code" else _desktop(conectar)


def _code(conectar: bool, run) -> tuple[bool, str]:
    claude = programa_claude()
    if not claude:
        return False, "No encuentro Claude Code en este equipo."
    if conectar == _conectado(archivo_code()):
        return True, "Claude Code ya estaba " + ("conectado." if conectar else "desconectado.")
    cmd = [claude, "mcp", "add", "--scope", "user", NOMBRE, "--", programa_sentinel(), "mcp"] if conectar else [claude, "mcp", "remove", NOMBRE, "--scope", "user"]
    entorno = dict(os.environ, PATH=os.path.dirname(claude) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"))       # node suele estar junto a claude
    try:
        r = run(cmd, capture_output=True, text=True, timeout=60, check=False, stdin=subprocess.DEVNULL, env=entorno)
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"No se pudo ejecutar Claude: {type(e).__name__}"
    if r.returncode != 0:
        return False, "Claude respondió con un error: " + ((r.stderr or r.stdout or "").strip()[-300:] or str(r.returncode))
    return True, ("Conectado. Abre una conversación nueva en Claude Code y pregunta: «¿alguien puede estar controlando mi equipo?»" if conectar else "Claude Code desconectado.")


def _desktop(conectar: bool) -> tuple[bool, str]:
    ruta = archivo_desktop()
    if not os.path.isdir(os.path.dirname(ruta)):
        return False, "No encuentro Claude Desktop en este equipo."
    j = _leer(ruta)
    if j is None:
        return False, "No cambié nada: la configuración de Claude Desktop está dañada o no se puede leer."
    servidores = dict(j.get("mcpServers") or {})
    if conectar:
        servidores[NOMBRE] = {"command": programa_sentinel(), "args": ["mcp"]}
    elif servidores.pop(NOMBRE, None) is None:
        return True, "Claude Desktop ya estaba desconectado."
    try:
        if os.path.exists(ruta):
            shutil.copy2(ruta, ruta + ".antes-de-sentinel")
        core.atomic_write_json(ruta, dict(j, mcpServers=servidores), 0o600)
    except OSError as e:
        return False, f"No se pudo guardar: {e.strerror}"
    return True, ("Conectado. Cierra Claude Desktop del todo y vuelve a abrirlo." if conectar else "Desconectado. Reinicia Claude Desktop.")
