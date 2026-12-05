"""¿Este archivo es exactamente el que trae su paquete? (equivalente a `debsums`, sin instalar nada).

Cuando un archivo del sistema cambia y su contenido coincide con el que publica el paquete oficial (apt lo actualizó, lo reinstaló o lo restauró), no hay nada
raro que reportar. Si el contenido NO coincide, el aviso se mantiene tal cual."""
from __future__ import annotations

import glob
import hashlib
import os

from . import core

INFO_DIR = "/var/lib/dpkg/info"
ROOTS = ("/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/opt/sentinel/")
_cache: dict = {"stamp": None, "idx": {}}


def _stamp(info_dir: str):
    try:
        return os.stat(os.path.join(info_dir, "..", "status")).st_mtime_ns
    except OSError:
        return None


def index(info_dir: str = INFO_DIR) -> dict[str, str]:
    """ruta → md5 oficial. Se arma una vez (≈1 s) y se rehace solo si apt cambió algo."""
    st = _stamp(info_dir)
    if _cache["idx"] and _cache["stamp"] == st and _cache.get("dir") == info_dir:
        return _cache["idx"]
    idx: dict[str, str] = {}
    for f in glob.glob(os.path.join(info_dir, "*.md5sums")):
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    md5, _, rel = ln.rstrip("\n").partition("  ")
                    if rel:
                        idx["/" + rel] = md5
        except OSError:
            pass
    _cache.update(stamp=st, idx=idx, dir=info_dir)
    return idx


def _md5():
    try:
        return hashlib.md5(usedforsecurity=False)          # Python 3.9+
    except TypeError:
        return hashlib.md5()                               # Python 3.8


def candidates(path: str) -> list[str]:
    """Rutas con que puede aparecer el archivo en la lista del paquete (con /usr unificado: /bin → /usr/bin, /lib → /usr/lib…)."""
    out = [path]
    for a, b in (("/usr/bin/", "/bin/"), ("/usr/sbin/", "/sbin/"), ("/usr/lib/", "/lib/"), ("/usr/lib64/", "/lib64/")):
        if path.startswith(a):
            out.append(b + path[len(a):])
        elif path.startswith(b):
            out.append(a + path[len(b):])
    return out


def pertenece(path: str, info_dir: str = INFO_DIR) -> bool:
    """¿Algún paquete instalado declara este archivo?"""
    idx = index(info_dir)
    return any(c in idx for c in candidates(path))


def paquete_instalado(testigo: str, info_dir: str = INFO_DIR) -> bool:
    """¿Está instalado como paquete lo que trae el archivo testigo? (Con la instalación desde el código no hay lista oficial.)"""
    return pertenece(testigo, info_dir)


def _md5_de(path: str) -> str | None:
    f = core.abrir_regular(path, seguir_enlaces=True)      # un tubo o un dispositivo con ese nombre no se lee
    if f is None:
        return None
    try:
        h = _md5()                                         # md5 solo porque es lo que publica dpkg; la comparación es con su lista oficial
        with f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def coincide_con_paquete(path: str, paquete: str, info_dir: str = INFO_DIR) -> bool:
    """¿Es exactamente el archivo que trae ESE paquete (su lista `<paquete>.md5sums`)? Sin lista, no: instalación por tarball, Fedora o macOS."""
    idx: dict[str, str] = {}
    try:
        with open(os.path.join(info_dir, paquete + ".md5sums"), encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                md5, _, rel = ln.rstrip("\n").partition("  ")
                if rel:
                    idx["/" + rel] = md5
    except OSError:
        return False
    want = next((idx[c] for c in candidates(path) if c in idx), None)
    return bool(want) and _md5_de(path) == want


_conf_cache: dict = {"stamp": None, "idx": None, "dir": None}


def conffiles(info_dir: str = INFO_DIR) -> dict[str, str]:
    """ruta → md5 de los archivos de configuración (conffiles) que dpkg anota en `status`, campo `Conffiles:`.

    No están en los `*.md5sums`. Se lee de corrido, línea a línea (el archivo puede pesar varios MB), y solo cuando alguien lo pide;
    se cachea con la misma marca que `index()` (la fecha de `status`) y se rehace solo si apt lo cambió. Se ignoran los
    marcados `obsolete` o `remove-on-upgrade` y los `newconffile` (aún sin md5)."""
    st = _stamp(info_dir)
    if _conf_cache["idx"] is not None and _conf_cache["stamp"] == st and _conf_cache["dir"] == info_dir:
        return _conf_cache["idx"]
    idx: dict[str, str] = {}
    try:
        with open(os.path.join(info_dir, "..", "status"), encoding="utf-8", errors="replace") as fh:
            dentro = False
            for ln in fh:
                if ln.startswith("Conffiles:"):
                    dentro = True
                elif dentro and ln[:1] in (" ", "\t"):
                    partes = ln.split()
                    if len(partes) == 2 and len(partes[1]) == 32:          # ruta + md5, sin marca de obsoleto
                        idx[partes[0]] = partes[1].lower()
                else:
                    dentro = False
    except OSError:
        pass
    _conf_cache.update(stamp=st, idx=idx, dir=info_dir)
    return idx


def coincide_con_conffile(path: str, info_dir: str = INFO_DIR) -> bool:
    """¿Es un archivo de configuración de un paquete, idéntico al que dpkg anotó en `status`? Si el usuario o alguien más lo editó, no."""
    want = conffiles(info_dir).get(path)
    return bool(want) and _md5_de(path) == want


def is_pristine(path: str, info_dir: str = INFO_DIR) -> bool:
    if not path.startswith(ROOTS):
        return False
    idx = index(info_dir)
    want = next((idx[c] for c in candidates(path) if c in idx), None)
    if not want:
        return False
    return _md5_de(path) == want
