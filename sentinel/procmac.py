"""Ruta real del programa de un proceso en macOS, sacada del sistema y no del nombre que el proceso declara.

`ps -o comm=` devuelve argv[0], que cualquier programa puede poner a su gusto (`./xmrig`, `exec -a /usr/libexec/trustd`).
`proc_pidpath` (libproc) pregunta al núcleo por el ejecutable que de verdad corre. Solo la biblioteca estándar (ctypes);
en Linux no se usa y no se carga nada."""
from __future__ import annotations

import ctypes
import ctypes.util
import sys

PROC_PIDPATHINFO_MAXSIZE = 4096
_lib = None
_intentado = False


def _cargar():
    """Carga libproc una sola vez; None si no es macOS o no se pudo."""
    global _lib, _intentado
    if _intentado:
        return _lib
    _intentado = True
    if sys.platform != "darwin":
        return None
    for ruta in ("/usr/lib/libproc.dylib", ctypes.util.find_library("proc")):
        if not ruta:
            continue
        try:
            lib = ctypes.CDLL(ruta, use_errno=True)
            lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
            lib.proc_pidpath.restype = ctypes.c_int
            _lib = lib
            break
        except (OSError, AttributeError):
            continue
    return _lib


def ruta_real(pid) -> "str | None":
    """Ruta absoluta del ejecutable del proceso, o None (sin permiso, proceso del núcleo, ya terminó, no es macOS)."""
    lib = _cargar()
    if lib is None:
        return None
    try:
        buf = ctypes.create_string_buffer(PROC_PIDPATHINFO_MAXSIZE)
        n = lib.proc_pidpath(int(pid), buf, PROC_PIDPATHINFO_MAXSIZE)
    except (OSError, ValueError, ctypes.ArgumentError):
        return None
    if n <= 0:
        return None
    ruta = buf.raw[:n].decode("utf-8", "replace")
    return ruta if ruta.startswith("/") else None
