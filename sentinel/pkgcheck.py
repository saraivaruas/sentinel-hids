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


def is_pristine(path: str, info_dir: str = INFO_DIR) -> bool:
    if not path.startswith(ROOTS):
        return False
    idx = index(info_dir)
    want = next((idx[c] for c in candidates(path) if c in idx), None)
    if not want:
        return False
    return _md5_de(path) == want
