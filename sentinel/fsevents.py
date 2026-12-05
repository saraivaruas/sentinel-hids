"""Vigilancia en vivo de archivos en macOS con FSEvents (solo biblioteca estándar: ctypes sobre CoreServices y CoreFoundation).

Es el equivalente de inotify: el sistema avisa de cada cambio en el momento, en vez de recorrer todo con stat cada pocos segundos.

- Un solo «stream» vigila todas las carpetas. FSEvents es siempre recursivo y entrega rutas REALES (/etc llega como /private/etc, la
  carpeta temporal como /private/var/folders/...); la referencia de integridad usa las rutas DECLARADAS, así que `Plan` las traduce.
- FSEvents vigila solo las carpetas raíz. Un archivo suelto NO hace vigilar su carpeta padre (sería recursivo: el HOME entero por un ~/.zshrc): se
  vigila con kqueue (sentinel/kqueue_mac.py), salvo los que ya quedan dentro de una carpeta raíz, que este stream ya cubre.
- Eventos perdidos (MustScanSubDirs, UserDropped, KernelDropped) piden revisar la raíz afectada entera; RootChanged pide relanzar.
- El callback corre en un hilo de GCD: solo decodifica y entrega, y no deja escapar ninguna excepción.

`vigilar` recibe la capa de bibliotecas (`lib`) como parámetro: las pruebas de Linux usan un falso que invoca el callback con arreglos ctypes reales.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
import time
from types import SimpleNamespace

# FSEventStreamCreateFlags
CREAR_NO_DEFER = 0x00000002
CREAR_WATCH_ROOT = 0x00000004
CREAR_FILE_EVENTS = 0x00000010
FLAGS_CREAR = CREAR_FILE_EVENTS | CREAR_NO_DEFER | CREAR_WATCH_ROOT      # sin UseCFTypes (0x1): eventPaths llega como char**

# FSEventStreamEventFlags
MUST_SCAN_SUBDIRS = 0x00000001
USER_DROPPED = 0x00000002
KERNEL_DROPPED = 0x00000004
EVENT_IDS_WRAPPED = 0x00000008
HISTORY_DONE = 0x00000010
ROOT_CHANGED = 0x00000020
PERDIDOS = MUST_SCAN_SUBDIRS | USER_DROPPED | KERNEL_DROPPED

DESDE_AHORA = 0xFFFFFFFFFFFFFFFF          # kFSEventStreamEventIdSinceNow
UTF8 = 0x08000100                         # kCFStringEncodingUTF8

RUTA_CORESERVICES = "/System/Library/Frameworks/CoreServices.framework/CoreServices"
RUTA_COREFOUNDATION = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
RUTA_LIBSYSTEM = "/usr/lib/libSystem.B.dylib"

# void callback(ConstFSEventStreamRef, void *info, size_t numEvents, void *eventPaths, const FSEventStreamEventFlags[], const FSEventStreamEventId[])
TIPO_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                                 ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint64))
# void dispatch_function_t(void *context): la tarea vacía con que se vacía la cola antes de soltar el callback
TIPO_TAREA = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
_TAREA_VACIA = TIPO_TAREA(lambda contexto: None)       # vive todo el proceso

_lib_cache: SimpleNamespace | None = None
_lib_fallo = False


def _abrir(ruta: str, nombre: str) -> ctypes.CDLL:
    return ctypes.CDLL(ruta if os.path.exists(ruta) else (ctypes.util.find_library(nombre) or ruta))


def cargar() -> SimpleNamespace:
    """Abre las bibliotecas de macOS y declara `argtypes` y `restype` de CADA función (sin `restype = c_void_p` un puntero de 64 bits
    se truncaría a int y el proceso caería). Lanza OSError si no se puede (otro sistema, o falta una función)."""
    if sys.platform != "darwin":
        raise OSError("FSEvents solo existe en macOS")
    try:
        cs, cf, sy = _abrir(RUTA_CORESERVICES, "CoreServices"), _abrir(RUTA_COREFOUNDATION, "CoreFoundation"), _abrir(RUTA_LIBSYSTEM, "System")
        vp, vpp = ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)

        def decl(lib, nombre, restype, *argtypes):
            f = getattr(lib, nombre)
            f.restype, f.argtypes = restype, list(argtypes)
            return f
        return SimpleNamespace(
            FSEventStreamCreate=decl(cs, "FSEventStreamCreate", vp, vp, TIPO_CALLBACK, vp, vp, ctypes.c_uint64, ctypes.c_double, ctypes.c_uint32),
            FSEventStreamSetDispatchQueue=decl(cs, "FSEventStreamSetDispatchQueue", None, vp, vp),
            FSEventStreamStart=decl(cs, "FSEventStreamStart", ctypes.c_ubyte, vp),
            FSEventStreamStop=decl(cs, "FSEventStreamStop", None, vp),
            FSEventStreamInvalidate=decl(cs, "FSEventStreamInvalidate", None, vp),
            FSEventStreamRelease=decl(cs, "FSEventStreamRelease", None, vp),
            CFStringCreateWithCString=decl(cf, "CFStringCreateWithCString", vp, vp, ctypes.c_char_p, ctypes.c_uint32),
            CFArrayCreate=decl(cf, "CFArrayCreate", vp, vp, vpp, ctypes.c_long, vp),
            CFRelease=decl(cf, "CFRelease", None, vp),
            dispatch_queue_create=decl(sy, "dispatch_queue_create", vp, ctypes.c_char_p, vp),
            dispatch_release=decl(sy, "dispatch_release", None, vp),
            dispatch_sync_f=decl(sy, "dispatch_sync_f", None, vp, vp, TIPO_TAREA),
            kCFTypeArrayCallBacks=ctypes.addressof(ctypes.c_byte.in_dll(cf, "kCFTypeArrayCallBacks")),      # dato exportado: se pasa su dirección
        )
    except (OSError, AttributeError, ValueError) as e:
        raise OSError(f"no se pudo cargar FSEvents ({type(e).__name__}: {e})") from e


def disponible() -> bool:
    """¿Se puede usar FSEvents en este equipo? Solo en macOS y si las bibliotecas y sus funciones se cargan."""
    global _lib_cache, _lib_fallo
    if sys.platform != "darwin" or _lib_fallo:
        return False
    if _lib_cache is None:
        try:
            _lib_cache = cargar()
        except OSError:
            _lib_fallo = True
            return False
    return True


def decodificar(n: int, rutas, flags) -> list[tuple[str, int]]:
    """Lo que entrega el callback: `rutas` es un `char**` (POINTER(c_char_p) o arreglo) y `flags` un `UInt32[]` con `n` elementos.
    Devuelve [(ruta, flags)]. Las rutas se decodifican como lo hace el sistema de archivos (con surrogateescape)."""
    out = []
    for i in range(n):
        crudo = rutas[i]
        ruta = os.fsdecode(crudo) if isinstance(crudo, (bytes, bytearray)) else ""
        out.append((ruta, int(flags[i])))
    return out


def _sin_barra(p: str) -> str:
    return p.rstrip("/") or "/"


class Plan:
    """Qué carpetas vigilar y cómo volver de las rutas reales que entrega FSEvents a las declaradas en la configuración."""

    def __init__(self, raices: list[str]):
        self.dirs: list[str] = []              # raíces declaradas que son carpetas
        self.files: set[str] = set()           # raíces declaradas que son archivos (o enlaces) sueltos
        pares: dict[tuple[str, str], None] = {}
        for r in raices:
            r = _sin_barra(r)
            if os.path.isdir(r) and not os.path.islink(r):
                self.dirs.append(r)
                pares[(_sin_barra(os.path.realpath(r)), r)] = None
            else:
                self.files.add(r)
        # (ruta real, ruta declarada), de la más larga a la más corta: gana el prefijo más específico
        reales = sorted({real for real, _ in pares}, key=lambda r: (len(r), r))
        self.vigiladas: list[str] = []          # SOLO carpetas raíz, sin las que ya quedan dentro de otra: FSEvents es recursivo y repetirlas duplicaría eventos
        for real in reales:
            if not any(real == v or real.startswith(v.rstrip("/") + "/") for v in self.vigiladas):
                self.vigiladas.append(real)
        # Un archivo suelto NO hace vigilar su carpeta padre (FSEvents es recursivo: /Users/x entero por un ~/.zshrc): va a kqueue, salvo
        # los que ya quedan dentro de una carpeta raíz, que FSEvents cubre (y cuya carpeta padre se traduce igual que el resto de esa raíz).
        self.kqueue: list[str] = []
        for f in sorted(self.files):
            padre = os.path.dirname(f) or "/"
            real = _sin_barra(os.path.realpath(padre))
            if os.path.isdir(padre) and any(real == v or real.startswith(v.rstrip("/") + "/") for v in self.vigiladas):
                pares[(real, padre)] = None
            else:
                self.kqueue.append(f)
        self.mapa = sorted(pares, key=lambda par: (-len(par[0]), par))

    def traducir(self, ruta: str) -> list[str]:
        """Ruta real del evento → rutas declaradas (casi siempre una; varias si dos raíces declaradas son la misma carpeta real)."""
        ruta = _sin_barra(ruta)
        mejor, out = -1, []
        for real, declarada in self.mapa:
            base = real.rstrip("/")
            if ruta == base or ruta.startswith(base + "/"):
                if mejor == -1:
                    mejor = len(real)
                elif len(real) != mejor:
                    break
                traducida = declarada.rstrip("/") + ruta[len(base):]
                if traducida not in out:
                    out.append(traducida or "/")
        return out

    def aplica(self, ruta: str) -> bool:
        """¿Es una ruta que se vigila? Un archivo suelto solo si es exactamente ese; una carpeta, ella y todo lo que tiene debajo."""
        return ruta in self.files or any(ruta == d or ruta.startswith(d.rstrip("/") + "/") for d in self.dirs)

    def todas(self) -> list[str]:
        return sorted(set(self.dirs) | self.files)

    def afectadas(self, rutas: list[str]) -> list[str]:
        """Qué hay que revisar entero cuando se pierden eventos en `rutas` (ya traducidas): lo que está dentro de una raíz se revisa en esa
        ruta; si la ruta es una carpeta que contiene raíces, esas raíces. Si no se sabe cuál es (ruta vacía o ajena), todas las raíces."""
        out: set[str] = set()
        for p in rutas:
            if not p:
                continue
            pre = p.rstrip("/") + "/"
            for d in self.dirs:
                if p == d or p.startswith(d.rstrip("/") + "/"):
                    out.add(p)
                elif d.startswith(pre):
                    out.add(d)
            out.update(f for f in self.files if f == p or f.startswith(pre))
        return sorted(out) or self.todas()

    def clasificar(self, eventos: list[tuple[str, int]]) -> tuple[list[str], list[str], bool]:
        """Eventos crudos → (rutas declaradas que cambiaron, raíces o partes que hay que revisar enteras, ¿hay que relanzar?)."""
        cambiadas: dict[str, None] = {}
        revisar: dict[str, None] = {}
        relanzar = False
        for ruta, flags in eventos:
            traducidas = self.traducir(ruta) if ruta else []
            if flags & ROOT_CHANGED:
                relanzar = True              # la raíz se movió o se borró: el stream ya no sirve
                revisar.update(dict.fromkeys(self.afectadas(traducidas)))
            elif flags & PERDIDOS:
                revisar.update(dict.fromkeys(self.afectadas(traducidas)))
            elif flags & (HISTORY_DONE | EVENT_IDS_WRAPPED):
                continue                      # avisos del propio stream, no cambios de archivos
            else:
                cambiadas.update(dict.fromkeys(p for p in traducidas if self.aplica(p)))
        return list(cambiadas), list(revisar), relanzar


def vigilar(rutas: list[str], entregar, seguir, latencia: float = 0.5, lib=None, listo=None, espera: float = 0.25, gracia: float = 0.5) -> None:
    """Vigila `rutas` (carpetas reales, recursivo) y BLOQUEA mientras `seguir()` sea verdadero. Cada tanda de eventos va a
    `entregar([(ruta, flags), ...])` desde un hilo de GCD; `listo()` se llama cuando el stream ya arrancó.
    Lanza OSError si no puede crear o arrancar el stream."""
    if not rutas:
        raise OSError("no hay carpetas que vigilar")
    lib = lib or cargar()
    cadenas: list[int] = []
    arreglo = cola = flujo = None
    try:
        for r in rutas:
            s = lib.CFStringCreateWithCString(None, os.fsencode(r), UTF8)
            if not s:
                raise OSError(f"no se pudo crear la cadena de CoreFoundation para {r!r}")
            cadenas.append(s)
        valores = (ctypes.c_void_p * len(cadenas))(*cadenas)
        arreglo = lib.CFArrayCreate(None, valores, len(cadenas), lib.kCFTypeArrayCallBacks)
        if not arreglo:
            raise OSError("no se pudo crear la lista de rutas de CoreFoundation")

        def callback(stream, info, n, paths, flags, ids):
            try:                              # corre en un hilo de GCD: mínimo, y nunca deja escapar una excepción
                eventos = decodificar(n, ctypes.cast(paths, ctypes.POINTER(ctypes.c_char_p)), flags)
                if eventos:
                    entregar(eventos)
            except BaseException:
                pass
        c_callback = TIPO_CALLBACK(callback)          # esta referencia debe vivir mientras exista el stream

        flujo = lib.FSEventStreamCreate(None, c_callback, None, arreglo, DESDE_AHORA, float(latencia), FLAGS_CREAR)
        if not flujo:
            raise OSError("FSEventStreamCreate no pudo crear el stream (¿rutas inexistentes o sin permiso?)")
        cola = lib.dispatch_queue_create(b"sentinel.fsevents", None)       # cola serie: los eventos llegan en orden
        if not cola:
            raise OSError("no se pudo crear la cola de despacho")
        lib.FSEventStreamSetDispatchQueue(flujo, cola)
        if not lib.FSEventStreamStart(flujo):
            lib.FSEventStreamInvalidate(flujo)
            raise OSError("FSEventStreamStart no pudo arrancar el stream")
        try:
            if listo:
                listo()
            while seguir():
                time.sleep(espera)
        finally:
            lib.FSEventStreamStop(flujo)
            lib.FSEventStreamInvalidate(flujo)
            # una tanda que el sistema ya había puesto en la cola puede estar por correr: una tarea vacía, sincrónica y en la misma cola
            # serie, vuelve recién cuando esa tanda terminó. Sin esto se liberaría el callback con una llamada en vuelo (el proceso caería)
            lib.dispatch_sync_f(cola, None, _TAREA_VACIA)
    finally:
        if flujo:
            lib.FSEventStreamRelease(flujo)
        if cola:
            lib.dispatch_release(cola)
        if arreglo:
            lib.CFRelease(arreglo)
        for s in cadenas:
            lib.CFRelease(s)
        if gracia:
            time.sleep(gracia)                # resguardo extra, además de vaciar la cola, antes de que se libere la función del callback
