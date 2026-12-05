"""Manifiesto del paquete .deb: la huella de cada archivo que trae, para que la actualización acepte como nuevo SOLO eso.

`build-deb.sh` lo arma con `armar` + `escribir` y lo instala en /usr/share/sentinel/paquete.json. Formato:
{"version": "2.12.7", "entradas": {"/ruta/absoluta": {"tipo": "f"|"d"|"l", "modo": <int>, "sha": "<sha256>" (solo f), "destino": "<readlink>" (solo l)}}}
Las rutas son las de la instalación (absolutas). El dueño siempre es root:root (el .deb se arma con --root-owner-group): no se anota."""
from __future__ import annotations

import hashlib
import json
import os
import re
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


# --- qué aceptar al actualizar -------------------------------------------------------------------------------------------------------

SENTINEL = "/opt/sentinel"
CONFIG = "/etc/sentinel"
UNIDADES = "/lib/systemd/system/"
DESTINOS_DE_UNIDAD = ("/lib/systemd/system/", "/usr/lib/systemd/system/")
_WANTS = re.compile(r"^/etc/systemd/system/[\w.@-]+\.wants/([\w.@:-]+)$")
_COPIA_VIEJA = re.compile(r"^/etc/systemd/system/(sentinel-[\w.@-]+\.(?:service|timer))$")
_PYC = re.compile(r"(\w+)\.cpython-\d+\.pyc")


def _es_config(p: str) -> bool:
    return p == CONFIG or p.startswith(CONFIG + "/")


def _bajo_sentinel(p: str) -> bool:
    return p == SENTINEL or p.startswith(SENTINEL + "/")


def _como_el_paquete(ruta: str, e: dict, dueno: tuple) -> str | None:
    """None si lo que hay en `ruta` coincide con la entrada del manifiesto; si no, el motivo."""
    try:
        st = os.lstat(ruta)
    except OSError:
        return "falta"
    tipo = "d" if stat.S_ISDIR(st.st_mode) else "l" if stat.S_ISLNK(st.st_mode) else "f" if stat.S_ISREG(st.st_mode) else "o"
    if tipo != e["tipo"]:
        return "no es del tipo que trae el paquete"
    if (st.st_uid, st.st_gid) != tuple(dueno):
        return "otro dueño"
    if tipo != "l" and stat.S_IMODE(st.st_mode) != e["modo"]:      # el modo de un enlace no significa nada (en Linux siempre 777)
        return "otro modo"
    if tipo == "l":
        try:
            return None if os.readlink(ruta) == e["destino"] else "no coincide con el paquete (apunta a otro sitio)"
        except OSError:
            return "falta"
    if tipo == "f":
        from . import core
        f = core.abrir_regular(ruta, st)
        if f is None:
            return "no coincide con el paquete (ilegible)"
        h = hashlib.sha256()
        try:
            with f:
                for bloque in iter(lambda: f.read(1 << 20), b""):
                    h.update(bloque)
        except OSError:
            return "no coincide con el paquete (ilegible)"
        if h.hexdigest() != e["sha"]:
            return "no coincide con el paquete"
    return None


def _igual_que_en_la_referencia(ruta: str, e) -> bool:
    """¿Es `ruta` un archivo regular con exactamente el contenido que ya tenía en la referencia?"""
    if not isinstance(e, dict) or not isinstance(e.get("sha"), str) or len(e["sha"]) != 64:
        return False
    from . import core
    try:
        st = os.lstat(ruta)
        f = core.abrir_regular(ruta, st) if stat.S_ISREG(st.st_mode) else None   # solo archivos regulares: un tubo no traba la orden
        if f is None:
            return False
        h = hashlib.sha256()
        with f:
            for bloque in iter(lambda: f.read(1 << 20), b""):
                h.update(bloque)
        return h.hexdigest() == e["sha"]
    except OSError:
        return False


def que_aceptar(man: dict, base_files: dict, raiz: str = "/", dueno: tuple = (0, 0)) -> tuple:
    """Qué de lo que hay en disco se puede aceptar como nueva referencia tras actualizar el paquete: SOLO lo que coincide con su manifiesto.

    `base_files`: las rutas de la referencia actual. `raiz`: prefijo con que está montado el sistema (solo las pruebas); se antepone a cada ruta
    del manifiesto y las que se devuelven ya lo llevan. `dueno`: (uid, gid) esperado (root:root).
    Devuelve (aceptar, rechazados): `aceptar` son rutas para `Fim.accept(exacto=True)` (si una ya no existe, se acepta que no esté) y
    `rechazados` son pares (ruta, motivo) de lo que el paquete dice tener pero en disco es distinto: eso sigue vigilado y avisando.
    Nunca se acepta nada de /etc/sentinel, y lo que el paquete no trajo (archivos ajenos) ni se toca ni se nombra."""
    from . import fim
    base = "" if raiz in ("", "/") else raiz.rstrip("/")
    ent = man["entradas"]
    real = {p[len(base):]: p for p in base_files if p.startswith(base + "/")}
    aceptar: list = []
    rechazados: list = []
    buenos: set = set()

    def j(p: str) -> str:
        return base + p

    # b) lo que trae el paquete y está en el alcance: cuelga de /opt/sentinel, ya estaba en la referencia o es nuevo dentro de una carpeta que la referencia vigila
    for p in sorted(ent):
        padre = os.path.dirname(p)
        if _es_config(p) or not (_bajo_sentinel(p) or p in real or padre in real or padre in buenos):
            continue
        motivo = _como_el_paquete(j(p), ent[p], dueno)
        if motivo is None:
            aceptar.append(j(p))
            buenos.add(p)
        else:
            rechazados.append((j(p), motivo))
    # d) archivos de la versión anterior que dpkg quitó: estaban en la referencia, ya no existen y el paquete nuevo no los trae
    for p in sorted(real):
        if p.startswith(SENTINEL + "/") and p not in ent and not os.path.lexists(real[p]):
            aceptar.append(real[p])
    # e) cachés de Python dentro de las carpetas aceptadas de /opt/sentinel
    for p in sorted(buenos):
        if ent[p]["tipo"] != "d" or not _bajo_sentinel(p):
            continue
        cache = j(p + "/__pycache__")
        try:
            st = os.lstat(cache)
        except OSError:
            continue
        if p + "/__pycache__" in ent:
            continue                                   # lo trae el paquete: ya se revisó arriba
        if not stat.S_ISDIR(st.st_mode) or (st.st_uid, st.st_gid) != tuple(dueno) or st.st_mode & 0o022:
            rechazados.append((cache, "carpeta de cachés con otro dueño o abierta a escritura"))
            continue
        aceptar.append(cache)
        try:
            nombres = sorted(os.listdir(cache))
        except OSError:
            continue
        for n in nombres:
            m = _PYC.fullmatch(n)
            ruta = os.path.join(cache, n)
            if m and p + "/" + m.group(1) + ".py" in buenos and fim.cache_verificada(ruta, dueno=dueno[0], raiz=base):
                aceptar.append(ruta)
            elif _igual_que_en_la_referencia(ruta, base_files.get(ruta)):
                # la caché que ya estaba, intacta: la de la versión anterior que Python aún no recompiló, o la de un módulo que el paquete ya
                # no trae. Ni se acepta ni es un rechazo: cuando Python la recompile, la vigilancia comprueba la nueva por su cuenta
                continue
            else:
                rechazados.append((ruta, "caché de Python que no es la compilación de su código"))
    # f) lo que hace el postinst a propósito con las unidades de systemd
    unidades = {p[len(UNIDADES):] for p, e in ent.items() if p.startswith(UNIDADES) and e["tipo"] == "f" and "/" not in p[len(UNIDADES):]}
    candidatos = {p for p in real if _WANTS.match(p) or _COPIA_VIEJA.match(p)}
    try:
        for w in os.listdir(j("/etc/systemd/system")):
            if w.endswith(".wants"):
                candidatos.update("/etc/systemd/system/" + w + "/" + n for n in os.listdir(j("/etc/systemd/system/" + w)))
    except OSError:
        pass
    for p in sorted(candidatos):
        m = _WANTS.match(p)
        if m and m.group(1) in unidades:
            if not os.path.lexists(j(p)):
                if p in real:
                    aceptar.append(j(p))               # ya no está: se acepta que no esté
                continue
            destino, st = None, None
            try:
                st = os.lstat(j(p))
                if stat.S_ISLNK(st.st_mode):
                    destino = os.path.normpath(os.path.join(os.path.dirname(p), os.readlink(j(p))))
            except OSError:
                pass
            if st is not None and destino in tuple(d + m.group(1) for d in DESTINOS_DE_UNIDAD) and (st.st_uid, st.st_gid) == tuple(dueno):
                aceptar.append(j(p))
            else:
                rechazados.append((j(p), "enlace de servicio que no apunta a la unidad del paquete"))
            continue
        c = _COPIA_VIEJA.match(p)
        if c and c.group(1) in unidades and p in real:
            if not os.path.lexists(j(p)):
                aceptar.append(j(p))                   # el postinst la borró: solo se acepta que ya no esté
            else:
                rechazados.append((j(p), "copia vieja del servicio que sigue ahí (el paquete usa la de /lib/systemd/system)"))
    return aceptar, rechazados
