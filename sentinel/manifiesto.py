"""Manifiesto del paquete .deb: la huella de cada archivo que trae, para que la actualización acepte como nuevo SOLO eso.

`build-deb.sh` lo arma con `armar` + `escribir` y lo instala en /usr/share/sentinel/paquete.json. Formato:
{"version": "2.12.7", "entradas": {"/ruta/absoluta": {"tipo": "f"|"d"|"l", "modo": <int>, "sha": "<sha256>" (solo f), "destino": "<readlink>" (solo l)}}}
Las rutas son las de la instalación (absolutas). El dueño siempre es root:root (el .deb se arma con --root-owner-group): no se anota."""
from __future__ import annotations

import hashlib
import json
import os
import stat

RUTA = "/usr/share/sentinel/paquete.json"


def _sha(ruta: str) -> str:
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def armar(raiz_pkg: str, version: str) -> dict:
    """Recorre el árbol del paquete (sin seguir enlaces, sin DEBIAN/) y anota cada entrada con su ruta ya instalada."""
    entradas: dict = {}
    raiz_pkg = os.path.abspath(raiz_pkg)
    pila = [raiz_pkg]
    while pila:
        d = pila.pop()
        with os.scandir(d) as it:
            hijos = sorted(it, key=lambda e: e.name)
        for de in hijos:
            rel = "/" + os.path.relpath(de.path, raiz_pkg)
            if rel == "/DEBIAN" or rel == RUTA:
                continue
            st = os.lstat(de.path)
            e = {"modo": stat.S_IMODE(st.st_mode)}
            if stat.S_ISDIR(st.st_mode):
                e["tipo"] = "d"
                pila.append(de.path)
            elif stat.S_ISLNK(st.st_mode):
                e["tipo"] = "l"
                e["destino"] = os.readlink(de.path)
            elif stat.S_ISREG(st.st_mode):
                e["tipo"] = "f"
                e["sha"] = _sha(de.path)
            else:
                continue                      # un .deb no trae tubos ni dispositivos: si apareciera uno, no se acepta nada de él
            entradas[rel] = e
    return {"version": version, "entradas": entradas}


def escribir(man: dict, ruta: str) -> None:
    """JSON determinista (claves ordenadas): el mismo árbol da siempre los mismos bytes."""
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(man, f, sort_keys=True, indent=1, ensure_ascii=False)
        f.write("\n")


def _valida(e) -> bool:
    if not isinstance(e, dict) or e.get("tipo") not in ("f", "d", "l"):
        return False
    modo = e.get("modo")
    if not isinstance(modo, int) or isinstance(modo, bool) or not 0 <= modo <= 0o7777:
        return False
    if e["tipo"] == "f":
        sha = e.get("sha")
        return isinstance(sha, str) and len(sha) == 64 and all(c in "0123456789abcdef" for c in sha)
    if e["tipo"] == "l":
        return isinstance(e.get("destino"), str)
    return True


def leer(ruta: str) -> dict | None:
    """El manifiesto, o None si falta o está roto (forma incorrecta, rutas no absolutas, entradas inválidas)."""
    try:
        with open(ruta, encoding="utf-8") as f:
            man = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(man, dict) or not isinstance(man.get("version"), str) or not isinstance(man.get("entradas"), dict):
        return None
    for p, e in man["entradas"].items():
        if not isinstance(p, str) or not p.startswith("/") or not _valida(e):
            return None
    return man
