"""Vigilancia en vivo de archivos sueltos en macOS con kqueue (solo biblioteca estándar: `select.kqueue`).

FSEvents es siempre recursivo: para vigilar un único archivo (~/.zshrc, /private/etc/passwd) habría que vigilar toda su carpeta (el HOME
entero con Library, cachés y proyectos) y descartar casi todo en Python. Para archivos individuales Apple recomienda kqueue: un descriptor
abierto con O_EVTONLY por archivo avisa de sus cambios sin recorrer nada más.

- Cada archivo existente se abre con O_EVTONLY|O_NOFOLLOW y se registra con KQ_FILTER_VNODE (escritura, ampliación, atributos, borrado,
  renombrado, enlaces, revocado). Un enlace simbólico no se abre (O_NOFOLLOW falla con ELOOP): lo cubre su carpeta padre, igual que inotify,
  que tampoco sigue el destino.
- kqueue va por descriptor y no por ruta, así que se entrega la ruta DECLARADA tal cual; no hay ruta real que traducir como en FSEvents.
- Un guardado atómico (el editor escribe un temporal y lo renombra encima) deja al descriptor apuntando al inodo viejo: tras DELETE, RENAME o
  REVOKE se cierra y se vuelve a abrir la ruta si existe.
- Cada carpeta padre se registra SIN recursión (solo NOTE_WRITE, DELETE, RENAME y REVOKE): ve que un archivo se crea, se borra o se reemplaza.
  Ante un evento de la carpeta se refrescan sus archivos (se abren los que aparecieron, se reabren los que cambiaron de inodo, se cierran los
  que desaparecieron) y se entregan todos los de esa carpeta (son pocos); `fim.scan` decide si de verdad cambió algo.
- Cada pocos segundos se reintenta abrir lo que no se pudo (una carpeta que aún no existía, un archivo que falló al registrarse).

`vigilar_archivos` recibe la capa de `select` como parámetro (`sel`): las pruebas de Linux usan un falso con descriptores reales.
"""
from __future__ import annotations

import errno
import os
import select
import stat
import time

O_EVTONLY = getattr(os, "O_EVTONLY", 0x8000)             # abrir solo para recibir eventos (no da acceso de lectura; en macOS vale 0x8000)
REINTENTO = 5.0                                          # cada cuántos segundos se reintenta abrir lo que falta

ARCHIVO_NOTAS = ("NOTE_WRITE", "NOTE_EXTEND", "NOTE_ATTRIB", "NOTE_DELETE", "NOTE_RENAME", "NOTE_LINK", "NOTE_REVOKE")
CARPETA_NOTAS = ("NOTE_WRITE", "NOTE_DELETE", "NOTE_RENAME", "NOTE_REVOKE")
SE_REEMPLAZA = ("NOTE_DELETE", "NOTE_RENAME", "NOTE_REVOKE")     # el descriptor ya no apunta al archivo que hay en esa ruta


def disponible() -> bool:
    """¿Hay kqueue en este equipo? (macOS y los BSD)."""
    return hasattr(select, "kqueue") and hasattr(select, "KQ_FILTER_VNODE")


def _sin_barra(p: str) -> str:
    return p.rstrip("/") or "/"


class _Vigia:
    def __init__(self, sel, archivos, entregar):
        self.sel = sel
        self.entregar_fn = entregar
        self.archivos = sorted({_sin_barra(a) for a in archivos})
        self.carpetas = sorted({os.path.dirname(a) or "/" for a in self.archivos})
        self.fd_archivo: dict[int, str] = {}              # descriptor -> ruta declarada
        self.archivo_fd: dict[str, int] = {}
        self.inodo: dict[str, tuple[int, int]] = {}       # ruta -> (dev, ino) del archivo abierto
        self.fd_carpeta: dict[int, str] = {}
        self.carpeta_fd: dict[str, int] = {}
        self.kq = None
        self.notas_archivo = self._mascara(ARCHIVO_NOTAS)
        self.notas_carpeta = self._mascara(CARPETA_NOTAS)
        self.se_reemplaza = self._mascara(SE_REEMPLAZA)

    def _mascara(self, nombres) -> int:
        m = 0
        for n in nombres:
            m |= getattr(self.sel, "KQ_" + n)
        return m

    # ---------- entrega (nunca deja escapar una excepción)
    def entregar(self, rutas) -> None:
        rutas = sorted(set(rutas))
        if not rutas:
            return
        try:
            self.entregar_fn(rutas)
        except Exception:
            pass

    # ---------- abrir y cerrar
    def _registrar(self, fd: int, notas: int) -> None:
        sel = self.sel
        self.kq.control([sel.kevent(fd, filter=sel.KQ_FILTER_VNODE, flags=sel.KQ_EV_ADD | sel.KQ_EV_CLEAR, fflags=notas)], 0, 0)

    def abrir_archivo(self, ruta: str) -> bool:
        """Abre y registra el archivo. Falso si no existe, es un enlace simbólico (lo cubre su carpeta), no es un archivo regular o no se pudo.
        O_NONBLOCK: si alguien cambia el archivo por un FIFO, abrirlo esperaría a que otro escriba y colgaría la vigilancia para siempre."""
        if ruta in self.archivo_fd:
            return True
        try:
            fd = os.open(ruta, O_EVTONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:                                   # ENOENT, ELOOP (enlace simbólico), EACCES…
            return False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):              # FIFO, dispositivo, socket o carpeta: no se abre, lo cubre su carpeta padre
                raise OSError(errno.EINVAL, "no es un archivo regular")
            self._registrar(fd, self.notas_archivo)
        except OSError:
            os.close(fd)
            return False
        self.fd_archivo[fd] = ruta
        self.archivo_fd[ruta] = fd
        self.inodo[ruta] = (st.st_dev, st.st_ino)
        return True

    def cerrar_archivo(self, ruta: str) -> None:
        fd = self.archivo_fd.pop(ruta, None)
        self.inodo.pop(ruta, None)
        if fd is not None:
            self.fd_archivo.pop(fd, None)
            try:
                os.close(fd)                              # cerrar el descriptor lo quita de kqueue
            except OSError:
                pass

    def abrir_carpeta(self, ruta: str) -> bool:
        if ruta in self.carpeta_fd:
            return True
        try:
            fd = os.open(ruta, O_EVTONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NONBLOCK)    # a la carpeta SÍ se la sigue: /etc puede ser un enlace a /private/etc
        except OSError:
            return False
        try:
            self._registrar(fd, self.notas_carpeta)
        except OSError:
            os.close(fd)
            return False
        self.fd_carpeta[fd] = ruta
        self.carpeta_fd[ruta] = fd
        return True

    def cerrar_carpeta(self, ruta: str) -> None:
        fd = self.carpeta_fd.pop(ruta, None)
        if fd is not None:
            self.fd_carpeta.pop(fd, None)
            try:
                os.close(fd)
            except OSError:
                pass

    def cerrar_todo(self) -> None:
        for r in list(self.archivo_fd):
            self.cerrar_archivo(r)
        for r in list(self.carpeta_fd):
            self.cerrar_carpeta(r)
        if self.kq is not None:
            try:
                self.kq.close()
            except OSError:
                pass

    # ---------- sincronizar con lo que hay en el disco
    def sincronizar_archivo(self, ruta: str) -> None:
        """Deja abierto exactamente lo que corresponde: el archivo regular de esa ruta, con su inodo de hoy."""
        try:
            st = os.lstat(ruta)
            existe = stat.S_ISREG(st.st_mode)
        except OSError:
            existe = False
        if not existe:                                    # no existe o es un enlace simbólico (u otra cosa): no se abre
            self.cerrar_archivo(ruta)
            return
        if ruta in self.archivo_fd and self.inodo.get(ruta) != (st.st_dev, st.st_ino):
            self.cerrar_archivo(ruta)                     # lo reemplazaron por otro inodo
        self.abrir_archivo(ruta)

    def refrescar_carpeta(self, carpeta: str) -> list[str]:
        archivos = [a for a in self.archivos if (os.path.dirname(a) or "/") == carpeta]
        for a in archivos:
            self.sincronizar_archivo(a)
        return archivos

    def reintentar(self) -> list[str]:
        """Abre lo que falta (carpetas que no existían, archivos que fallaron) y devuelve lo que se acaba de abrir para entregarlo."""
        nuevas: list[str] = []
        for c in self.carpetas:
            if c not in self.carpeta_fd and self.abrir_carpeta(c):
                nuevas.extend(self.refrescar_carpeta(c))
        for a in self.archivos:
            if a not in self.archivo_fd:
                self.sincronizar_archivo(a)
                if a in self.archivo_fd:
                    nuevas.append(a)
        return nuevas

    def arrancar(self) -> None:
        self.kq = self.sel.kqueue()
        for c in self.carpetas:
            self.abrir_carpeta(c)
        for a in self.archivos:
            self.abrir_archivo(a)

    # ---------- eventos
    def manejar(self, ev) -> list[str]:
        """Un evento de kqueue → rutas declaradas que hay que revisar."""
        fd, notas = ev.ident, ev.fflags
        ruta = self.fd_archivo.get(fd)
        if ruta is not None:
            if notas & self.se_reemplaza:
                self.cerrar_archivo(ruta)                 # el descriptor ya apunta a un inodo que dejó de estar en esa ruta
                self.sincronizar_archivo(ruta)
            return [ruta]
        carpeta = self.fd_carpeta.get(fd)
        if carpeta is not None:
            if notas & self.se_reemplaza:
                self.cerrar_carpeta(carpeta)              # la propia carpeta se borró o se movió: se vuelve a abrir si existe
                self.abrir_carpeta(carpeta)
            return self.refrescar_carpeta(carpeta)
        return []                                         # un descriptor que ya se cerró en esta misma tanda


def vigilar_archivos(archivos: list[str], entregar, seguir, listo=None, sel=None, espera: float = 0.5, reintento: float = REINTENTO) -> None:
    """Vigila los `archivos` sueltos (rutas declaradas) y BLOQUEA mientras `seguir()` sea verdadero. Cada tanda de cambios va a
    `entregar([ruta, ...])` (rutas declaradas, sin repetir) desde este mismo hilo; `listo()` se llama cuando ya se registró todo lo que existe.
    Lanza OSError si no se puede crear la cola de kqueue. Cierra todos los descriptores al salir."""
    sel = sel or select
    if not archivos:
        raise OSError("no hay archivos que vigilar")
    v = _Vigia(sel, archivos, entregar)
    try:
        v.arrancar()
        if listo:
            listo()
        proximo = time.monotonic() + reintento
        while seguir():
            try:
                eventos = v.kq.control(None, 64, espera)
            except InterruptedError:
                continue
            rutas: list[str] = []
            for ev in eventos:
                rutas.extend(v.manejar(ev))
            if time.monotonic() >= proximo:
                proximo = time.monotonic() + reintento
                rutas.extend(v.reintentar())
            v.entregar(rutas)
    finally:
        v.cerrar_todo()
